// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Building the layout: collecting chunks, grouping them into output
//! sections and assigning addresses.

use oxld_coff::consts::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_LNK_COMDAT, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use crate::arch::Arch;
use crate::bail;
use crate::error::Lnk;
use crate::error::Result;
use crate::exports::ExportTable;
use crate::ids::{ChunkId, IndexVec, SymId};
use crate::imports::ImportTables;
use crate::resolve::Linker;
use crate::symtab::SymKind;

use super::rules::{
    add_u32, align_u32, headers_size, output_characteristics, output_section_name, section_rank,
};
use super::{Chunk, ChunkSource, FILE_ALIGN, Layout, OutputSection, SECTION_ALIGN};

pub fn layout<A: Arch>(lk: &mut Linker, referenced: &IndexVec<SymId, bool>) -> Result<Layout> {
    let imports = ImportTables::build::<A>(lk, referenced)?;
    let mut chunks: IndexVec<ChunkId, Chunk> = IndexVec::new();

    // 1. Collect chunks.
    for (fi, f) in lk.files.iter_enumerated_mut() {
        for (si, sec) in f.sections.iter_mut().enumerate() {
            if !sec.live {
                continue;
            }
            sec.chunk = chunks.next_id();
            chunks.push(Chunk {
                // Section counts come from a u32/u16 header field, so `as u32` is exact.
                source: ChunkSource::Section {
                    file: fi,
                    index: si as u32,
                },
                name: sec.name,
                size: sec.size,
                align: sec.align,
                characteristics: sec.characteristics,
                rva: 0,
                file_off: 0,
            });
        }
    }
    // Sections folded by /OPT:ICF share the chunk of the copy that was kept,
    // so their symbols get its address.
    for &((f, s), (kf, ks)) in &lk.icf_folds {
        let chunk = lk.files[kf].sections[ks as usize].chunk;
        lk.files[f].sections[s as usize].chunk = chunk;
    }
    for id in lk.symtab.syms.indices() {
        let sym = lk.symtab.get(id);
        if let SymKind::Common { size, .. } = sym.kind {
            if !referenced[id] {
                continue;
            }
            // Common alignment: the size rounded up to a power of two, capped at 32
            // (same heuristic as lld). `checked_next_power_of_two` returns `None`
            // for sizes > 2^31; those are capped to 32 anyway.
            let align = size.checked_next_power_of_two().unwrap_or(32).min(32);
            lk.symtab.get_mut(id).chunk = chunks.next_id();
            chunks.push(Chunk {
                source: ChunkSource::Common(id),
                name: ".bss",
                size,
                align,
                characteristics: IMAGE_SCN_CNT_UNINITIALIZED_DATA
                    | IMAGE_SCN_MEM_READ
                    | IMAGE_SCN_MEM_WRITE,
                rva: 0,
                file_off: 0,
            });
        }
    }
    let mut thunks_chunk = ChunkId::NONE;
    if imports.thunks_size > 0 {
        thunks_chunk = chunks.push(Chunk {
            source: ChunkSource::Thunks,
            name: ".text$zz", // after compiler-generated code
            size: imports.thunks_size,
            align: 16,
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            rva: 0,
            file_off: 0,
        });
    }
    let mut idata_chunk = ChunkId::NONE;
    if imports.size > 0 {
        idata_chunk = chunks.push(Chunk {
            source: ChunkSource::ImportTables,
            name: ".idata",
            size: imports.size,
            align: 8,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            rva: 0,
            file_off: 0,
        });
    }

    let mut delay_chunks = [ChunkId::NONE; 4];
    if !imports.delay.is_empty() {
        let d = &imports.delay;
        let data = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
        let code = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE;
        // The IAT is written by the helper at run time: `.data`, not `.rdata`.
        let parts = [
            (
                ChunkSource::DelayRdata,
                ".rdata$didat",
                d.rdata_size,
                8,
                data,
            ),
            (
                ChunkSource::DelayData,
                ".data$didat",
                d.data_size,
                8,
                data | IMAGE_SCN_MEM_WRITE,
            ),
            (ChunkSource::DelayCode, ".text$zy", d.code_size, 16, code),
            (
                ChunkSource::DelayPdata,
                ".pdata$didat",
                d.pdata_size(),
                4,
                data,
            ),
        ];
        for (slot, (source, name, size, align, characteristics)) in
            delay_chunks.iter_mut().zip(parts)
        {
            *slot = chunks.push(Chunk {
                source,
                name,
                size,
                align,
                characteristics,
                rva: 0,
                file_off: 0,
            });
        }
    }

    let dll_name = lk
        .config
        .out
        .as_deref()
        .map(crate::exports::dll_name)
        .unwrap_or_default();
    let exports = ExportTable::build(&lk.exports, &dll_name)?;
    let mut edata_chunk = ChunkId::NONE;
    if let Some(t) = &exports {
        edata_chunk = chunks.push(Chunk {
            source: ChunkSource::Exports,
            name: ".edata", // merged into .rdata, like link.exe
            size: t.size,
            align: 4,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            rva: 0,
            file_off: 0,
        });
    }

    let resources = lk.resource_table.take();
    if let Some(t) = &resources {
        // A `.rsrc` from an object (made by cvtres.exe) cannot be combined with
        // the tree built here: there would be two root directories.
        if let Some(f) = lk.files.iter().find(|f| {
            f.sections
                .iter()
                .any(|s| s.live && output_section_name(s.name, &[]) == ".rsrc")
        }) {
            bail!(
                f.name,
                Lnk::CoffConversionFailed,
                "resources in an object file (.rsrc) cannot be combined with .res files or /MANIFEST:EMBED"
            );
        }
        chunks.push(Chunk {
            source: ChunkSource::Resources,
            name: ".rsrc",
            size: t.size(),
            align: 8,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            rva: 0,
            file_off: 0,
        });
    }

    let debug_dir = crate::pdb::DebugDirectory::for_link(lk);
    let mut debug_chunk = ChunkId::NONE;
    if let Some(d) = &debug_dir {
        debug_chunk = chunks.push(Chunk {
            source: ChunkSource::DebugDirectory,
            name: ".rdata$zzzdbg", // after other read-only data, like link.exe
            size: d.size(),
            align: 4,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            rva: 0,
            file_off: 0,
        });
    }

    let mut guard = lk.guard.take();
    if let Some(g) = &mut guard {
        for table in crate::guard::Table::ALL {
            // Delay-load thunks join the function table after layout.
            let extra = if table == crate::guard::Table::Fids && lk.config.guard.cf {
                imports.delay.load_thunk_offsets().count()
            } else {
                0
            };
            let size = g.max_size(table, extra);
            if size == 0 {
                continue;
            }
            g.chunks[table as usize] = chunks.push(Chunk {
                source: ChunkSource::GuardTable(table),
                name: table.chunk_name(),
                size,
                align: 4,
                characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                rva: 0,
                file_off: 0,
            });
        }
        crate::guard::define_table_symbols(lk, g);
    }

    // 2. Group chunks into output sections.
    let mut merges = lk.merges.clone();
    for (from, to) in [
        (".idata", ".rdata"),
        (".didat", ".rdata"),
        (".edata", ".rdata"),
        (".xdata", ".rdata"),
        (".00cfg", ".rdata"),
        (".bss", ".data"),
    ] {
        if !merges.iter().any(|(f, _)| f == from) {
            merges.push((from.into(), to.into()));
        }
    }
    let mut sections: Vec<OutputSection> = Vec::new();
    let mut index: FxHashMap<String, usize> = FxHashMap::default();
    // Cache: input section name (e.g. `.text$mn`) -> output section index. Many
    // thousands of chunks share a handful of names, so this avoids recomputing
    // the merge rules and allocating a `String` per chunk.
    let mut by_input_name: FxHashMap<&'static str, usize> = FxHashMap::default();
    let mut or_chars: Vec<u32> = Vec::new();
    for (ci, c) in chunks.iter_enumerated() {
        if let Some(&si) = by_input_name.get(c.name) {
            sections[si].chunks.push(ci);
            or_chars[si] |= c.characteristics;
            continue;
        }
        let name = output_section_name(c.name, &merges);
        let si = *index.entry(name.to_string()).or_insert_with(|| {
            sections.push(OutputSection {
                name: name.to_string(),
                characteristics: 0,
                chunks: Vec::new(),
                rva: 0,
                virtual_size: 0,
                file_off: 0,
                raw_size: 0,
                synthetic_data: None,
            });
            or_chars.push(0);
            // Just pushed, so len >= 1: `wrapping_sub` never wraps.
            sections.len().wrapping_sub(1)
        });
        by_input_name.insert(c.name, si);
        sections[si].chunks.push(ci);
        or_chars[si] |= c.characteristics;
    }
    for (s, &c) in sections.iter_mut().zip(&or_chars) {
        s.characteristics = output_characteristics(&s.name, c);
    }
    // 3. Sort: initialized before uninitialized, then by full input section name.
    // Stable sort keeps command-line order for equal names. Sections sort in parallel.
    sections.par_iter_mut().for_each(|s| {
        s.chunks.sort_by_key(|&ci| {
            let c = &chunks[ci];
            (c.is_uninit(), c.name)
        });
    });
    // Drop empty sections, then order sections like link.exe.
    sections.retain(|s| s.chunks.iter().any(|&ci| chunks[ci].size > 0));
    sections.sort_by_key(|s| section_rank(&s.name, s.characteristics)); // stable

    // 3. Assign addresses. Reserve one extra header slot for `.reloc`.
    // `saturating`: a section count near u32::MAX is impossible (each needs a
    // distinct name), and saturating just yields a huge size that fails `align_u32`.
    let headers_size = headers_size((sections.len() as u32).saturating_add(1));
    let mut rva = align_u32(headers_size, SECTION_ALIGN)?;
    let mut file_off = headers_size;
    let pad = lk.config.function_pad_min;
    for s in &mut sections {
        s.rva = rva;
        s.file_off = file_off;
        let mut off = 0u32;
        let mut init_end = 0u32;
        for &ci in &s.chunks {
            let c = &mut chunks[ci];
            // `/FUNCTIONPADMIN`: hot-patch room (filled with `int3` like all
            // code padding) before each function in its own COMDAT.
            if pad > 0
                && c.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_LNK_COMDAT)
                    == IMAGE_SCN_CNT_CODE | IMAGE_SCN_LNK_COMDAT
            {
                off = add_u32(off, pad)?;
            }
            off = align_u32(off, c.align)?;
            c.rva = add_u32(rva, off)?;
            c.file_off = add_u32(file_off, off)?;
            off = add_u32(off, c.size)?;
            if !c.is_uninit() {
                init_end = off;
            }
        }
        s.virtual_size = off;
        s.raw_size = align_u32(init_end, FILE_ALIGN)?;
        if s.raw_size == 0 {
            s.file_off = 0; // spec: PointerToRawData = 0 for sections without data
        }
        rva = align_u32(add_u32(rva, off)?, SECTION_ALIGN)?;
        file_off = add_u32(file_off, s.raw_size)?;
    }

    let image_base = lk.config.image_base.unwrap_or(if lk.config.dll {
        0x1_8000_0000
    } else {
        0x1_4000_0000
    });
    Ok(Layout {
        chunks,
        sections,
        imports,
        idata_chunk,
        thunks_chunk,
        delay_chunks,
        exports,
        edata_chunk,
        resources,
        debug_dir,
        debug_chunk,
        guard,
        timestamp: if lk.config.brepro {
            0
        } else {
            // Seconds since 1970 as u32 (overflows in 2106).
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as u32)
        },
        headers_size,
        image_size: rva,
        file_size: file_off,
        image_base,
    })
}

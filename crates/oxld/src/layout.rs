// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Turning input sections into output sections and assigning addresses.
//!
//! # From input sections to output sections
//!
//! Each object contributes many small sections; the image has a handful of big
//! ones. Grouping rule (PE spec "Grouped Sections"):
//!
//! 1. Drop the `$` suffix: `.text$mn`, `.text$x` => `.text`; `.CRT$XCU` => `.CRT`.
//! 2. Apply `/MERGE` rules: `.xdata` => `.rdata`, `.bss` => `.data`, ...
//! 3. Inside one output section, order the pieces by their *full* name
//!    (stable, so equal names keep command-line order).
//!
//! Rule 3 is how the C runtime builds tables of constructor pointers: it puts a
//! start marker in `.CRT$XCA`, each global constructor pointer in `.CRT$XCU`,
//! and an end marker in `.CRT$XCZ`; sorting places all `XCU` entries between the
//! markers.
//!
//! # Addresses
//!
//! ```text
//! file offset 0      [ headers ......... ] RVA 0
//!             0x400  [ .text  raw data  ] RVA 0x1000   (sections start on 4 KiB pages in memory,
//!             0x600  [ .rdata raw data  ] RVA 0x2000    512-byte "file alignment" on disk)
//! ```
//!
//! *RVA* (relative virtual address) = offset from where the image is loaded.
//! *VA* = `ImageBase + RVA`. *Raw data* is what is stored in the file;
//! `.bss`-like data has a virtual size but no raw data (the loader zero-fills it).
//!
//! Section grouping and ordering heuristics follow lld's `Writer.cpp`.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: lld/COFF/Writer.cpp)

use oxld_coff::consts::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_LNK_COMDAT, IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE, IMAGE_SCN_OBJECT_ONLY_MASK,
};
use rustc_hash::FxHashMap;

use crate::arch::Arch;
use crate::error::Lnk;
use crate::error::Result;
use crate::exports::ExportTable;
use crate::ids::{ChunkId, FileId, Idx, ImportId, IndexVec, SectionNumber, SymId};
use crate::imports::ImportTables;
use crate::imports::NO_OFFSET;
use crate::resolve::{Linker, ObjSym};
use crate::symtab::SymKind;
use crate::{bail, err};
use rayon::prelude::*;

/// Memory page size: sections start on a page boundary in memory (`SectionAlignment`).
pub const SECTION_ALIGN: u32 = 0x1000;
/// Sector size: section data starts on a 512-byte boundary in the file (`FileAlignment`).
pub const FILE_ALIGN: u32 = 0x200;
/// Largest image we allow. x64 code reaches other code/data with signed 32-bit
/// PC-relative displacements (+-2 GiB), so a larger image could not be linked anyway.
pub const MAX_IMAGE_SIZE: u64 = 0x8000_0000;

/// Where a chunk's bytes come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkSource {
    /// An input section: `files[file].sections[index]` (0-based index into the section table).
    Section {
        file: FileId,
        index: u32,
    },
    /// Zero-filled storage for a common symbol.
    Common(SymId),
    /// All import thunks.
    Thunks,
    /// All import tables (`.idata`).
    ImportTables,
    /// The export table (`.edata`) of a DLL.
    Exports,
    /// The resource tree built from `.res` inputs and the manifest (`.rsrc`).
    Resources,
    /// The debug directory and CodeView record pointing at the PDB (`/DEBUG`).
    DebugDirectory,
    /// `/DELAYLOAD` tables (see [`crate::delayimp`]): read-only part
    /// (descriptors, names), writable part (module handles, IATs), code
    /// (load thunks, tail merges) and the tail merges' `.pdata` entries.
    DelayRdata,
    DelayData,
    DelayCode,
    DelayPdata,
    /// A Control Flow Guard table (see [`crate::guard`]).
    GuardTable(crate::guard::Table),
}

/// The unit of layout: a contiguous block placed in an output section.
#[derive(Debug)]
pub struct Chunk {
    pub source: ChunkSource,
    /// Name used for grouping/sorting, e.g. `.text$mn`.
    pub name: &'static str,
    pub size: u32,
    /// Power of two, 1..=8192.
    pub align: u32,
    pub characteristics: u32,
    /// Assigned RVA.
    pub rva: u32,
    /// Assigned file offset (meaningless for uninitialized chunks).
    pub file_off: u32,
}

impl Chunk {
    /// Uninitialized data (`.bss`): occupies memory but not file space.
    pub fn is_uninit(&self) -> bool {
        self.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
            && self.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA == 0
    }
}

#[derive(Debug)]
pub struct OutputSection {
    /// e.g. `.text`. At most 8 bytes are written to the section header.
    pub name: String,
    /// Image section characteristics (object-only bits removed).
    pub characteristics: u32,
    pub chunks: Vec<ChunkId>,
    pub rva: u32,
    /// Size in memory (`VirtualSize`).
    pub virtual_size: u32,
    pub file_off: u32,
    /// Size in file (`SizeOfRawData`), a multiple of `FILE_ALIGN`.
    pub raw_size: u32,
    /// Generated contents for sections that are not made of chunks (`.reloc`).
    pub synthetic_data: Option<Vec<u8>>,
}

/// Result of layout.
pub struct Layout {
    pub chunks: IndexVec<ChunkId, Chunk>,
    pub sections: Vec<OutputSection>,
    pub imports: ImportTables,
    /// Chunks holding the import tables / thunks, or `ChunkId::NONE`.
    pub idata_chunk: ChunkId,
    pub thunks_chunk: ChunkId,
    /// `/DELAYLOAD` chunks (`ChunkId::NONE` without delay imports), in the
    /// order of the [`ChunkSource`] variants: read-only, data, code, pdata.
    pub delay_chunks: [ChunkId; 4],
    /// Export table layout and its chunk (`ChunkId::NONE` without exports).
    pub exports: Option<ExportTable>,
    pub edata_chunk: ChunkId,
    /// Resource tree (`.rsrc`), if there are `.res` inputs or an embedded manifest.
    pub resources: Option<crate::resources::ResourceTable>,
    /// Debug directory (PDB name and GUID) and its chunk, with `/DEBUG`.
    pub debug_dir: Option<crate::pdb::DebugDirectory>,
    pub debug_chunk: ChunkId,
    /// `/GUARD:CF` tables.
    pub guard: Option<crate::guard::GuardTables>,
    /// `TimeDateStamp` of the image: seconds since 1970, or 0 with `/Brepro`.
    pub timestamp: u32,
    /// Size of all headers, rounded to `FILE_ALIGN`.
    pub headers_size: u32,
    pub image_size: u32,
    pub file_size: u32,
    pub image_base: u64,
}

/// A resolved symbol address.
#[derive(Debug, Clone, Copy)]
pub enum Addr {
    /// Relative to the image base; needs a base relocation if stored as a VA.
    Rva(u32),
    /// Absolute value, never relocated.
    Abs(u64),
    /// Undefined (already reported as an error, or tolerated with `/FORCE`).
    Undefined,
}

// ---------------------------------------------------------------------------
// Reference scan
// ---------------------------------------------------------------------------

/// Marks every global symbol referenced by a relocation in a live section, and
/// reports undefined ones (LNK2019 / LNK2001).
///
/// Returns `referenced[sym_id]`.
pub fn scan_references(lk: &mut Linker) -> Result<IndexVec<SymId, bool>> {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    // Files are scanned in parallel; "referenced" flags are set with atomic
    // stores (any thread may mark any symbol, and `true` is the only value
    // ever written, so `Relaxed` ordering is enough).
    let flags: Vec<AtomicBool> = (0..lk.symtab.syms.len())
        .map(|_| AtomicBool::new(false))
        .collect();
    let is_undef = |id: SymId| {
        matches!(
            lk.symtab.get(id).kind,
            SymKind::Undefined | SymKind::Lazy { .. }
        )
    };

    let per_file: Vec<Vec<(SymId, FileId)>> = lk
        .files
        .as_slice()
        .par_iter()
        .enumerate()
        .map(|(fi, f)| -> Result<Vec<(SymId, FileId)>> {
            let fi = FileId::from_usize(fi);
            let mut undefined = Vec::new();
            for (si, sec) in f.sections.iter().enumerate() {
                if !sec.live {
                    continue;
                }
                let hdr = &f.obj.sections[si];
                let relocs = f.obj.relocations(hdr).map_err(|e| {
                    err!(
                        f.name,
                        Lnk::InvalidOrCorruptFile,
                        "invalid or corrupt file: {e}"
                    )
                })?;
                for r in relocs {
                    let Some(ObjSym::Global(id)) = f.syms.get(r.symbol_index as usize).copied()
                    else {
                        continue;
                    };
                    let target = lk.symtab.resolve_alias(id);
                    flags[id.index()].store(true, Relaxed);
                    flags[target.index()].store(true, Relaxed);
                    if is_undef(target) {
                        undefined.push((id, fi));
                    }
                }
            }
            Ok(undefined)
        })
        .collect::<Result<_>>()?;

    let mut referenced: IndexVec<SymId, bool> =
        IndexVec::from_vec(flags.into_iter().map(AtomicBool::into_inner).collect());
    // First referencing file per undefined symbol (`NONE` = a root), for the error message.
    // Iterating files in order keeps the message deterministic.
    let mut undefined: FxHashMap<SymId, FileId> = FxHashMap::default();
    for (id, fi) in per_file.into_iter().flatten() {
        undefined.entry(id).or_insert(fi);
    }
    for &id in &lk.roots {
        let target = lk.symtab.resolve_alias(id);
        referenced[id] = true;
        referenced[target] = true;
        if matches!(
            lk.symtab.get(target).kind,
            SymKind::Undefined | SymKind::Lazy { .. }
        ) {
            undefined.entry(id).or_insert(FileId::NONE);
        }
    }

    if !undefined.is_empty() {
        let mut list: Vec<_> = undefined.into_iter().collect();
        list.sort_unstable();
        for &(id, file) in &list {
            let name = lk.symtab.get(id).name;
            let e = if file.is_none() {
                err!(
                    "LINK",
                    Lnk::UnresolvedExternal,
                    "unresolved external symbol {name}"
                )
            } else {
                err!(
                    lk.files[file].name,
                    Lnk::UnresolvedExternalReferenced,
                    "unresolved external symbol {name} referenced"
                )
            };
            // Reported as an error even with /FORCE (like link.exe), which
            // only lets the link continue and adds LNK4088 at the end.
            lk.config.diag.error(&e);
        }
        if lk.config.force {
            lk.forced = true;
        } else {
            bail!(
                "LINK",
                Lnk::UnresolvedExternals,
                "{} unresolved externals",
                list.len()
            );
        }
    }
    Ok(referenced)
}

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

/// Output section name for an input section name: strip `$...`, then follow `/MERGE` rules.
///
/// e.g. `.xdata$x` => `.xdata` => (`.xdata=.rdata`) => `.rdata`.
fn output_section_name<'a>(name: &'a str, merges: &'a [(String, String)]) -> &'a str {
    let mut cur = name.split_once('$').map_or(name, |(base, _)| base);
    // Bounded loop guards against cycles like `/MERGE:.a=.b /MERGE:.b=.a`.
    for _ in 0..16 {
        match merges.iter().find(|(from, _)| from == cur) {
            Some((_, to)) if to != cur => cur = to,
            _ => break,
        }
    }
    cur
}

/// Preferred position of well-known sections, mimicking link.exe's output order.
/// Unknown sections go between `.pdata` and `.rsrc`, in first-seen order.
fn section_rank(name: &str, characteristics: u32) -> u32 {
    match name {
        ".text" => 0,
        ".rdata" => 1,
        ".data" => 2,
        ".pdata" => 3,
        ".tls" => 5,
        ".rsrc" => 6,
        _ if characteristics & IMAGE_SCN_MEM_DISCARDABLE != 0 => 7,
        _ => 4,
    }
}

/// Image characteristics of an output section, from the OR of its chunks.
fn output_characteristics(name: &str, or_of_chunks: u32) -> u32 {
    let mut c = or_of_chunks & !IMAGE_SCN_OBJECT_ONLY_MASK;
    // Initialized data wins over uninitialized when both were merged (e.g. `.data` + `.bss`).
    if c & (IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_CODE) != 0 {
        c &= !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
    }
    // link.exe treats `.CRT` as read-only data (lld/COFF/Writer.cpp does the same).
    if name == ".CRT" {
        c = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    }
    if c & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE) == 0 {
        c |= IMAGE_SCN_MEM_READ;
    }
    c
}

/// Rounds up to a power-of-two alignment, failing (instead of wrapping) on overflow.
fn align_u32(v: u32, align: u32) -> Result<u32> {
    match oxld_coff::bytes::align_to(v as u64, align as u64) {
        Some(x) if x < MAX_IMAGE_SIZE => Ok(x as u32),
        _ => bail!(
            "LINK",
            Lnk::ImageTooLarge,
            "image size exceeds maximum allowable size ({MAX_IMAGE_SIZE:#x})"
        ),
    }
}

/// `a + b` for image offsets/RVAs; fails with LNK1248 instead of wrapping.
fn add_u32(a: u32, b: u32) -> Result<u32> {
    match a.checked_add(b) {
        Some(x) if (x as u64) < MAX_IMAGE_SIZE => Ok(x),
        _ => bail!(
            "LINK",
            Lnk::ImageTooLarge,
            "image size exceeds maximum allowable size ({MAX_IMAGE_SIZE:#x})"
        ),
    }
}

/// Size of everything before the first section's data:
/// DOS header + stub (0x80) + "PE\0\0" (4) + COFF header (20) + optional header (240)
/// + 40 bytes per section header.
pub fn headers_size(num_sections: u32) -> u32 {
    // Small constants only (num_sections <= 96 by spec), cannot overflow.
    let raw = 0x80u32
        .wrapping_add(4)
        .wrapping_add(20)
        .wrapping_add(240)
        .wrapping_add(num_sections.wrapping_mul(40));
    // align: `raw` is tiny, so `checked`/`wrapping` distinctions do not matter here.
    raw.wrapping_add(FILE_ALIGN - 1) & !(FILE_ALIGN - 1)
}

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

impl Layout {
    /// RVA where the next section would start (after the current last one).
    fn next_rva(&self) -> u32 {
        self.image_size
    }

    /// 1-based index of the output section containing `rva` and that section's
    /// RVA, e.g. for `SECTION`/`SECREL` relocations and PDB addresses.
    /// Binary search: sections are sorted by RVA.
    pub fn section_of(&self, rva: u32) -> Option<(u16, u32)> {
        let i = self
            .sections
            .partition_point(|s| s.rva <= rva)
            .checked_sub(1)?;
        let s = &self.sections[i];
        // `rva >= s.rva` by the partition point, so the subtraction cannot wrap.
        (rva.wrapping_sub(s.rva) < s.virtual_size.max(1))
            .then(|| ((i as u16).wrapping_add(1), s.rva))
    }

    /// Resolves a global symbol to an address.
    pub fn global_addr(&self, lk: &Linker, id: SymId) -> Addr {
        let id = lk.symtab.resolve_alias(id);
        let sym = lk.symtab.get(id);
        match sym.kind {
            SymKind::Defined {
                file,
                section,
                value,
                ..
            } => self.section_addr(lk, file, section, value),
            SymKind::Absolute { value, .. } => Addr::Abs(value),
            SymKind::Common { .. } if !sym.chunk.is_none() => Addr::Rva(self.chunks[sym.chunk].rva),
            SymKind::Import(i) => self.iat_slot_rva(i).map_or(Addr::Undefined, Addr::Rva),
            SymKind::Thunk(i)
                if !self.thunks_chunk.is_none() && self.imports.thunk_off[i] != NO_OFFSET =>
            {
                let off = self.imports.thunk_off[i];
                Addr::Rva(self.chunks[self.thunks_chunk].rva.wrapping_add(off))
            }
            SymKind::ImageBase => Addr::Rva(0),
            SymKind::LinkerChunk if !sym.chunk.is_none() => Addr::Rva(self.chunks[sym.chunk].rva),
            _ => Addr::Undefined,
        }
    }

    /// RVAs of the `/DELAYLOAD` load thunks.
    pub fn delay_load_thunk_rvas(&self) -> Vec<u32> {
        let Some(code) = self.delay_chunks[2].get() else {
            return Vec::new();
        };
        let rva = self.chunks[code].rva;
        // Chunk RVA + in-chunk offset: both < image size, no overflow.
        self.imports
            .delay
            .load_thunk_offsets()
            .map(|off| rva.wrapping_add(off))
            .collect()
    }

    /// RVA of import `i`'s IAT slot (`__imp_X`): in the delay IAT for a
    /// `/DELAYLOAD` DLL, else in `.idata`. `None` if the import is unused.
    pub fn iat_slot_rva(&self, i: ImportId) -> Option<u32> {
        // Chunk RVA + in-chunk offset: both < image size (< 2 GiB), no overflow.
        let delay = self.imports.delay.slot[i];
        if delay != NO_OFFSET && !self.delay_chunks[1].is_none() {
            return Some(self.chunks[self.delay_chunks[1]].rva.wrapping_add(delay));
        }
        let slot = self.imports.iat_slot[i];
        (slot != NO_OFFSET && !self.idata_chunk.is_none())
            .then(|| self.chunks[self.idata_chunk].rva.wrapping_add(slot))
    }

    /// Address of `value` bytes into `section` of `file`.
    pub fn section_addr(
        &self,
        lk: &Linker,
        file: FileId,
        section: SectionNumber,
        value: u32,
    ) -> Addr {
        // `to_index` rejects the invalid section number 0.
        let sec = section
            .to_index()
            .and_then(|s| lk.files[file].sections.get(s));
        match sec {
            Some(s) if !s.chunk.is_none() => {
                // wrapping: `value` is a file-derived offset, normally < section size.
                // A corrupt value yields a bogus address but cannot cause UB; the
                // displacement range checks in the writer catch most such cases.
                Addr::Rva(self.chunks[s.chunk].rva.wrapping_add(value))
            }
            _ => Addr::Undefined,
        }
    }

    /// Appends the `.reloc` section (base relocations) if `blocks` is non-empty.
    pub fn add_reloc_section(&mut self, data: Vec<u8>) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let size = u32::try_from(data.len())
            .map_err(|_| err!("LINK", Lnk::ImageTooLarge, ".reloc too large"))?;
        let rva = self.next_rva();
        let raw_size = align_u32(size, FILE_ALIGN)?;
        self.sections.push(OutputSection {
            name: ".reloc".into(),
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_DISCARDABLE,
            chunks: Vec::new(),
            rva,
            virtual_size: size,
            file_off: self.file_size,
            raw_size,
            synthetic_data: Some(data),
        });
        self.image_size = align_u32(add_u32(rva, size)?, SECTION_ALIGN)?;
        self.file_size = add_u32(self.file_size, raw_size)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouping_rules() {
        let merges = vec![
            (".xdata".to_string(), ".rdata".to_string()),
            (".rdata".into(), ".text".into()),
        ];
        assert_eq!(output_section_name(".text$mn", &[]), ".text");
        assert_eq!(output_section_name(".CRT$XCU", &[]), ".CRT");
        assert_eq!(
            output_section_name(".xdata$x", &merges),
            ".text",
            "merge chains are followed"
        );
        let cyclic = vec![
            (".a".to_string(), ".b".to_string()),
            (".b".into(), ".a".into()),
        ];
        let _ = output_section_name(".a", &cyclic); // must terminate
    }

    #[test]
    fn characteristics_rules() {
        let data_bss = IMAGE_SCN_CNT_INITIALIZED_DATA
            | IMAGE_SCN_CNT_UNINITIALIZED_DATA
            | IMAGE_SCN_MEM_READ
            | 0x0030_0000;
        let c = output_characteristics(".data", data_bss);
        assert_eq!(
            c,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            "align bits removed, init wins"
        );
        assert_eq!(
            output_characteristics(".CRT", IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_WRITE),
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            ".CRT is read-only"
        );
    }

    #[test]
    fn headers_fit_file_alignment() {
        assert_eq!(headers_size(1), 0x200);
        assert_eq!(headers_size(5), 0x400); // 0x188 + 5*40 = 0x250 => 0x400
        assert_eq!(headers_size(5) % FILE_ALIGN, 0);
    }

    #[test]
    fn section_order() {
        let mut names = [".reloc", ".data", ".pdata", ".foo", ".text", ".rdata"];
        names.sort_by_key(|n| {
            let c = if *n == ".reloc" {
                IMAGE_SCN_MEM_DISCARDABLE
            } else {
                0
            };
            section_rank(n, c)
        });
        assert_eq!(
            names,
            [".text", ".rdata", ".data", ".pdata", ".foo", ".reloc"]
        );
    }

    #[test]
    fn align_overflow_is_error() {
        assert_eq!(align_u32(0x1001, 0x1000).unwrap(), 0x2000);
        assert!(align_u32(u32::MAX, 0x1000).is_err());
        assert!(add_u32(0x7fff_ffff, 1).is_err());
    }
}

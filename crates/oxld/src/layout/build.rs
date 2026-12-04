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
use crate::guard::{GuardTables, Table};
use crate::ids::{ChunkId, IndexVec, SymId};
use crate::imports::ImportTables;
use crate::resolve::Linker;
use crate::safeseh::SafeSeh;
use crate::symtab::SymKind;

use super::rules::{
    add_u32, align_u32, headers_size, output_characteristics, output_section_name, section_rank,
};
use super::{Chunk, ChunkSource, FILE_ALIGN, Layout, OutputSection, SECTION_ALIGN};

/// Characteristics of linker-made read-only data chunks.
const RDATA: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
/// Characteristics of linker-made code chunks.
const CODE: u32 = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE;

/// Section merges that always apply (unless `/MERGE` already names the
/// source): e.g. the import tables live in `.rdata`, like with link.exe.
const DEFAULT_MERGES: [(&str, &str); 6] = [
    (".idata", ".rdata"),
    (".didat", ".rdata"),
    (".edata", ".rdata"),
    (".xdata", ".rdata"),
    (".00cfg", ".rdata"),
    (".bss", ".data"),
];

/// Lays out the image: every live piece of the output becomes a chunk, chunks
/// are grouped into output sections, and each gets an RVA and a file offset.
pub fn layout<A: Arch>(lk: &mut Linker, referenced: &IndexVec<SymId, bool>) -> Result<Layout> {
    let imports = ImportTables::build::<A>(lk, referenced)?;
    let mut chunks: IndexVec<ChunkId, Chunk> = IndexVec::new();

    // 1. Collect chunks: input sections first, then the linker's own.
    push_input_chunks(lk, referenced, &mut chunks);
    let thunks_chunk = push_if(&mut chunks, imports.thunks_size > 0, || {
        // `.text$zz`: after compiler-generated code.
        new_chunk(
            ChunkSource::Thunks,
            ".text$zz",
            imports.thunks_size,
            16,
            CODE,
        )
    });
    let idata_chunk = push_if(&mut chunks, imports.size > 0, || {
        new_chunk(ChunkSource::ImportTables, ".idata", imports.size, 8, RDATA)
    });
    // `/GUARD:CF`: the delay IAT gets its own section (see `push_delay_chunks`).
    let own_didat = lk.guard.is_some() && lk.config.guard.cf;
    let delay_chunks = push_delay_chunks(&imports, &mut chunks, own_didat);

    let dll_name = lk
        .config
        .out
        .as_deref()
        .map(crate::exports::dll_name)
        .unwrap_or_default();
    let exports = ExportTable::build(&lk.exports, &dll_name)?;
    let edata_chunk = match &exports {
        // `.edata` is merged into `.rdata`, like link.exe.
        Some(t) => chunks.push(new_chunk(ChunkSource::Exports, ".edata", t.size, 4, RDATA)),
        None => ChunkId::NONE,
    };

    let resources = lk.resource_table.take();
    if let Some(t) = &resources {
        check_no_object_resources(lk)?;
        chunks.push(new_chunk(
            ChunkSource::Resources,
            ".rsrc",
            t.size(),
            8,
            RDATA,
        ));
    }

    let debug_dir = crate::pdb::DebugDirectory::for_link(lk);
    let debug_chunk = match &debug_dir {
        // `.rdata$zzzdbg`: after other read-only data, like link.exe.
        Some(d) => chunks.push(new_chunk(
            ChunkSource::DebugDirectory,
            ".rdata$zzzdbg",
            d.size(),
            4,
            RDATA,
        )),
        None => ChunkId::NONE,
    };

    let mut guard = lk.guard.take();
    if let Some(g) = &mut guard {
        push_guard_chunks(lk, &imports, g, &mut chunks);
    }
    let mut safeseh = lk.safeseh.take();
    if let Some(s) = &mut safeseh {
        push_safeseh_chunk(lk, s, &mut chunks);
    }
    let mut volatile = lk.volatile.take();
    if let Some(v) = &mut volatile {
        v.chunk = chunks.push(new_chunk(
            ChunkSource::VolatileMetadata,
            crate::volatile::CHUNK_NAME,
            // The final size is known after `group_sections`; not 0 until
            // then, or `group_sections` drops `.rdata` if nothing else is in it.
            crate::volatile::HEADER_SIZE,
            4,
            RDATA,
        ));
        crate::volatile::define_symbol(lk, v);
    }

    // 2. Group chunks into output sections, in link.exe's order.
    let mut sections = group_sections(&lk.merges, &chunks, own_didat);
    apply_section_options(lk, &mut sections);
    if let Some(v) = &mut volatile {
        chunks[v.chunk].size = v.size(lk, &sections, &chunks);
    }

    // 3. Assign addresses.
    let extent = assign_addresses(
        &mut sections,
        &mut chunks,
        lk.config.function_pad_min,
        crate::arch::opt_header_size::<A>(),
    )?;

    let image_base = lk.config.image_base.unwrap_or(if lk.config.dll {
        A::DEFAULT_BASE_DLL
    } else {
        A::DEFAULT_BASE_EXE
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
        safeseh,
        volatile,
        timestamp: if lk.config.brepro {
            0
        } else {
            // Seconds since 1970 as u32 (overflows in 2106).
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as u32)
        },
        headers_size: extent.headers_size,
        image_size: extent.image_size,
        file_size: extent.file_size,
        image_base,
    })
}

/// A chunk not placed yet.
fn new_chunk(
    source: ChunkSource,
    name: &'static str,
    size: u32,
    align: u32,
    characteristics: u32,
) -> Chunk {
    Chunk {
        source,
        name,
        size,
        align,
        characteristics,
        rva: 0,
        file_off: 0,
    }
}

/// Pushes the chunk `make` returns if `cond` holds; else `ChunkId::NONE`.
fn push_if(
    chunks: &mut IndexVec<ChunkId, Chunk>,
    cond: bool,
    make: impl FnOnce() -> Chunk,
) -> ChunkId {
    if cond {
        chunks.push(make())
    } else {
        ChunkId::NONE
    }
}

/// Chunks of the input: every live section, and each referenced common
/// symbol (a `.bss` variable that no object defines with storage).
fn push_input_chunks(
    lk: &mut Linker,
    referenced: &IndexVec<SymId, bool>,
    chunks: &mut IndexVec<ChunkId, Chunk>,
) {
    for (fi, f) in lk.files.iter_enumerated_mut() {
        for (si, sec) in f.sections.iter_mut().enumerate() {
            if !sec.live {
                continue;
            }
            // Section counts come from a u32/u16 header field, so `as u32` is exact.
            let source = ChunkSource::Section {
                file: fi,
                index: si as u32,
            };
            sec.chunk = chunks.push(new_chunk(
                source,
                sec.name,
                sec.size,
                sec.align,
                sec.characteristics,
            ));
        }
    }
    // Sections folded by /OPT:ICF share the chunk of the copy that was kept,
    // so their symbols get its address.
    for &((f, s), (kf, ks)) in &lk.icf_folds {
        let chunk = lk.files[kf].sections[ks as usize].chunk;
        lk.files[f].sections[s as usize].chunk = chunk;
    }
    for id in lk.symtab.syms.indices() {
        let SymKind::Common { size, .. } = lk.symtab.get(id).kind else {
            continue;
        };
        if !referenced[id] {
            continue;
        }
        // Common alignment: the size rounded up to a power of two, capped at 32
        // (same heuristic as lld). `checked_next_power_of_two` returns `None`
        // for sizes > 2^31; those are capped to 32 anyway.
        let align = size.checked_next_power_of_two().unwrap_or(32).min(32);
        let bss = IMAGE_SCN_CNT_UNINITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
        lk.symtab.get_mut(id).chunk =
            chunks.push(new_chunk(ChunkSource::Common(id), ".bss", size, align, bss));
    }
}

/// `/DELAYLOAD` chunks, in the order of [`Layout::delay_chunks`]; all
/// `ChunkId::NONE` without delay imports.
///
/// `own_didat`: put the IAT alone in a `.didat` section, like link.exe with
/// `/GUARD:CF`. The image then says so in its guard flags, and the loader
/// keeps the IAT read-only except while the delay-load helper writes it:
/// e.g. a memory-corruption bug cannot redirect a delay-loaded call.
fn push_delay_chunks(
    imports: &ImportTables,
    chunks: &mut IndexVec<ChunkId, Chunk>,
    own_didat: bool,
) -> [ChunkId; 5] {
    let d = &imports.delay;
    if d.is_empty() {
        return [ChunkId::NONE; 5];
    }
    // The IATs and module handles are written by the helper at run time:
    // `.data`, not `.rdata`. The handles stay in `.data` even when the IATs
    // move to `.didat`, which is read-only while the helper is not running.
    [
        new_chunk(
            ChunkSource::DelayRdata,
            ".rdata$didat",
            d.rdata_size,
            8,
            RDATA,
        ),
        new_chunk(
            ChunkSource::DelayData,
            if own_didat { ".didat$5" } else { ".data$didat" },
            d.data_size,
            8,
            RDATA | IMAGE_SCN_MEM_WRITE,
        ),
        new_chunk(ChunkSource::DelayCode, ".text$zy", d.code_size, 16, CODE),
        new_chunk(
            ChunkSource::DelayPdata,
            ".pdata$didat",
            d.pdata_size(),
            4,
            RDATA,
        ),
        new_chunk(
            ChunkSource::DelayHandles,
            ".data$didat",
            d.handles_size,
            8,
            RDATA | IMAGE_SCN_MEM_WRITE,
        ),
    ]
    .map(|c| chunks.push(c))
}

/// A `.rsrc` from an object (made by cvtres.exe) cannot be combined with the
/// resource tree the linker builds: there would be two root directories.
fn check_no_object_resources(lk: &Linker) -> Result<()> {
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
    Ok(())
}

/// `/GUARD` table chunks (sized for the worst case; filled after layout),
/// and the symbols that point at them.
fn push_guard_chunks(
    lk: &mut Linker,
    imports: &ImportTables,
    g: &mut GuardTables,
    chunks: &mut IndexVec<ChunkId, Chunk>,
) {
    for table in Table::ALL {
        // Delay-load thunks join the function table after layout.
        let extra = if table == Table::Fids && lk.config.guard.cf {
            imports.delay.load_thunk_offsets().count()
        } else {
            0
        };
        let size = g.max_size(table, extra);
        if size == 0 {
            continue;
        }
        g.chunks[table as usize] = chunks.push(new_chunk(
            ChunkSource::GuardTable(table),
            table.chunk_name(),
            size,
            4,
            RDATA,
        ));
    }
    crate::guard::define_table_symbols(lk, g);
}

/// The SafeSEH table chunk (sized before ICF folding; filled after layout),
/// and the symbol that points at it.
fn push_safeseh_chunk(lk: &mut Linker, s: &mut SafeSeh, chunks: &mut IndexVec<ChunkId, Chunk>) {
    let size = s.max_size();
    if size != 0 {
        s.chunk = chunks.push(new_chunk(
            ChunkSource::SafeSehTable,
            crate::safeseh::CHUNK_NAME,
            size,
            4,
            RDATA,
        ));
    }
    crate::safeseh::define_table_symbol(lk, s);
}

/// Applies `/SECTION` options to the output sections, in order (see
/// [`crate::config::SectionAttrs`]).
fn apply_section_options(lk: &Linker, sections: &mut [OutputSection]) {
    for opt in &lk.config.sections {
        // Exact, case-sensitive name, like link.exe.
        let Some(s) = sections.iter_mut().find(|s| s.name == opt.name) else {
            lk.config.diag.warn(
                "LINK",
                Lnk::SectionNotFound,
                format_args!(
                    "section '{}' specified with /SECTION option does not exist",
                    opt.name
                ),
            );
            continue;
        };
        s.characteristics = opt.apply(s.characteristics);
        if opt.sets_shared() && s.characteristics & IMAGE_SCN_MEM_WRITE == 0 {
            lk.config.diag.warn(
                "LINK",
                Lnk::SharedWithoutWrite,
                format_args!(
                    "the SHARED (S) attribute specified for section '{}' is ineffective without the WRITE (W) attribute",
                    opt.name
                ),
            );
        }
    }
}

/// Groups chunks into output sections by name (after `/MERGE` and the
/// default merges), sorts the chunks of each section, and orders the
/// sections like link.exe. Empty sections are dropped.
///
/// `own_didat`: keep `.didat` (the delay IAT, see [`push_delay_chunks`]) out
/// of `.rdata`, unless `/MERGE` says otherwise.
fn group_sections(
    user_merges: &[(String, String)],
    chunks: &IndexVec<ChunkId, Chunk>,
    own_didat: bool,
) -> Vec<OutputSection> {
    let mut merges = user_merges.to_vec();
    if own_didat && !merges.iter().any(|(f, _)| f == ".didat") {
        // Merging a section into itself stops the merge chain.
        merges.push((".didat".into(), ".didat".into()));
    }
    for (from, to) in DEFAULT_MERGES {
        if !merges.iter().any(|(f, _)| f == from) {
            merges.push((from.into(), to.into()));
        }
    }

    let mut sections: Vec<OutputSection> = Vec::new();
    // OR of the characteristics of each section's chunks.
    let mut or_chars: Vec<u32> = Vec::new();
    {
        let mut index: FxHashMap<String, usize> = FxHashMap::default();
        // Cache: input section name (e.g. `.text$mn`) -> output section index. Many
        // thousands of chunks share a handful of names, so this avoids recomputing
        // the merge rules and allocating a `String` per chunk.
        let mut by_input_name: FxHashMap<&'static str, usize> = FxHashMap::default();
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
    }
    for (s, &c) in sections.iter_mut().zip(&or_chars) {
        s.characteristics = output_characteristics(&s.name, c);
    }

    // Initialized before uninitialized, then by full input section name.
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
    sections
}

/// Where the image ends, after [`assign_addresses`].
struct Extent {
    headers_size: u32,
    image_size: u32,
    file_size: u32,
}

/// Gives each section and chunk its RVA and file offset. `pad` is
/// `/FUNCTIONPADMIN`, `opt_size` the optional header size. Reserves one extra
/// section header slot for `.reloc`, which is added after layout.
fn assign_addresses(
    sections: &mut [OutputSection],
    chunks: &mut IndexVec<ChunkId, Chunk>,
    pad: u32,
    opt_size: u32,
) -> Result<Extent> {
    // `saturating`: a section count near u32::MAX is impossible (each needs a
    // distinct name), and saturating just yields a huge size that fails `align_u32`.
    let headers_size = headers_size((sections.len() as u32).saturating_add(1), opt_size);
    let mut rva = align_u32(headers_size, SECTION_ALIGN)?;
    let mut file_off = headers_size;
    for s in sections {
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
    Ok(Extent {
        headers_size,
        image_size: rva,
        file_size: file_off,
    })
}

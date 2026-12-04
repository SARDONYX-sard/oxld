//! Control Flow Guard (`/GUARD:CF`): the tables of valid indirect-call targets.
//!
//! # What CFG does
//!
//! A program compiled with `cl /guard:cf` checks the target of every indirect
//! call before making it:
//!
//! ```text
//! mov  rax, [rbx+8]                    ; a function pointer, e.g. from a vtable
//! call [__guard_dispatch_icall_fptr]   ; Windows checks rax, then jumps to it
//! ```
//!
//! Windows builds a bitmap of allowed targets from a table in the image: the
//! RVA of every function whose address is taken somewhere (e.g. `&f`, a
//! vtable entry, a callback passed to `qsort`). A call to anything else (an
//! attacker's overwritten pointer into the middle of a function) terminates the
//! process with `STATUS_STACK_BUFFER_OVERRUN` (0xC0000409).
//!
//! # Where the linker finds the targets
//!
//! - Objects compiled with `/guard:cf` say so in `@feat.00` (bit 0x800) and
//!   list the address-taken functions themselves, as symbol-table indices in
//!   their `.gfids$y` section. Likewise `.giats$y` (imported functions whose
//!   address is taken, e.g. `&ExitProcess`), `.gljmp$y` (the places `setjmp`
//!   returns to, the only valid `longjmp` targets) and `.gehcont$y` (where
//!   C++ exception handling may resume, with `/guard:ehcont`).
//! - Other objects (e.g. assembly, or code compiled without `/guard:cf`) are
//!   assumed to take the address of every function they refer to, e.g. a
//!   `lea rcx, [f]`: any relocation to a function symbol counts.
//! - The entry point and exported functions are called from outside the image.
//!
//! The load config structure from the C runtime (`_load_config_used`) refers to
//! `__guard_fids_table`, `__guard_fids_count`, `__guard_flags` etc.; the
//! linker defines those to point at the tables it builds (sorted RVAs, each
//! followed by a flag byte if any entry has flags).
//!
//! Follows lld's `Writer::createGuardCFTables`.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: lld/COFF/Writer.cpp)

use oxld_coff::consts::{IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, Machine, i386};
use rustc_hash::FxHashSet;

use crate::arch::c_symbol;
use crate::ids::{ChunkId, FileId, SymId};
use crate::layout::Layout;
use crate::resolve::{Linker, ObjSym};
use crate::rva_table::{Target, set_absolute};
use crate::symtab::{SymKind, leak};

/// `@feat.00` bit: the object was compiled with `/guard:cf`.
const FEAT_GUARD_CF: u32 = 0x800;
/// `@feat.00` bit: the object was compiled with `/guard:ehcont`.
const FEAT_GUARD_EHCONT: u32 = 0x4000;

// `GuardFlags` of the load config structure (winnt.h `IMAGE_GUARD_*`).
/// The image checks indirect calls.
const CF_INSTRUMENTED: u32 = 0x100;
/// `GuardCFFunctionTable` is valid.
const CF_FUNCTION_TABLE_PRESENT: u32 = 0x400;
/// `GuardLongJumpTargetTable` is valid.
const CF_LONGJUMP_TABLE_PRESENT: u32 = 0x1_0000;
/// `GuardEHContinuationTable` is valid.
const EH_CONTINUATION_TABLE_PRESENT: u32 = 0x40_0000;
/// The loader may keep the `/DELAYLOAD` IAT read-only.
const PROTECT_DELAYLOAD_IAT: u32 = 0x1000;
/// The `/DELAYLOAD` IAT is alone in its section (`.didat`).
const DELAYLOAD_IAT_IN_ITS_OWN_SECTION: u32 = 0x2000;
/// The function table's flag bytes can say "export suppressed".
const CF_EXPORT_SUPPRESSION_INFO_PRESENT: u32 = 0x4000;
/// Bits 28..31: extra bytes after each RVA in every table (the "stride").
const CF_FUNCTION_TABLE_SIZE_SHIFT: u32 = 28;

/// Bytes per table entry when an input has a `/GUARDSYM` directive (as
/// link.exe does, even if that function is not in a table): the RVA, then
/// one flag byte. e.g. `20 1e 00 00 01` = RVA 0x1e20, suppressed.
/// Otherwise entries are 4-byte RVAs.
const FLAGGED_ENTRY_SIZE: usize = 5;
/// Entry flag (`IMAGE_GUARD_FLAG_FID_SUPPRESSED`): not a valid indirect
/// call target, although its address is taken (dumpbin shows `S`).
pub const FID_SUPPRESSED: u8 = 0x1;

/// One table: its section name in objects, and the symbols the load config
/// structure uses for its address and length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    /// Address-taken functions (`.gfids$y`).
    Fids = 0,
    /// IAT slots of address-taken imports (`.giats$y`).
    Iat = 1,
    /// `longjmp` targets (`.gljmp$y`).
    LongJmp = 2,
    /// Exception-handling continuations (`.gehcont$y`).
    EhCont = 3,
}

impl Table {
    pub const ALL: [Table; 4] = [Table::Fids, Table::Iat, Table::LongJmp, Table::EhCont];

    fn section(self) -> &'static str {
        match self {
            Table::Fids => ".gfids$y",
            Table::Iat => ".giats$y",
            Table::LongJmp => ".gljmp$y",
            Table::EhCont => ".gehcont$y",
        }
    }

    fn table_symbol(self) -> &'static str {
        match self {
            Table::Fids => "__guard_fids_table",
            Table::Iat => "__guard_iat_table",
            Table::LongJmp => "__guard_longjmp_table",
            Table::EhCont => "__guard_eh_cont_table",
        }
    }

    fn count_symbol(self) -> &'static str {
        match self {
            Table::Fids => "__guard_fids_count",
            Table::Iat => "__guard_iat_count",
            Table::LongJmp => "__guard_longjmp_count",
            Table::EhCont => "__guard_eh_cont_count",
        }
    }

    /// Name of the chunk in the image (sorted into `.rdata`).
    pub fn chunk_name(self) -> &'static str {
        match self {
            Table::Fids => ".rdata$gfids",
            Table::Iat => ".rdata$giats",
            Table::LongJmp => ".rdata$gljmp",
            Table::EhCont => ".rdata$gehcont",
        }
    }
}

/// The tables of one link: targets collected before layout, RVAs after.
#[derive(Debug)]
pub struct GuardTables {
    targets: [Vec<Target>; 4],
    /// Chunk of each table (`ChunkId::NONE` if empty), set by layout.
    pub chunks: [ChunkId; 4],
    /// Sorted, unique RVAs of each table, set by [`finalize`].
    pub rvas: [Vec<u32>; 4],
    /// Sorted RVAs of the function table marked [`FID_SUPPRESSED`], set by [`finalize`].
    pub suppressed: Vec<u32>,
    /// Bytes per entry of every table (4, or 5 with flag bytes), set by [`finalize`].
    pub entry_size: usize,
}

impl GuardTables {
    /// Upper bound of the size of `table` in bytes, for layout: flags are
    /// only known after layout, so this assumes 5-byte entries.
    /// `extra`: entries added after layout (delay-load thunks).
    pub fn max_size(&self, table: Table, extra: usize) -> u32 {
        // A table has at most one entry per relocation or symbol of the
        // inputs, far below 2^30; saturate instead of wrapping regardless.
        let n = self.targets[table as usize].len().saturating_add(extra);
        u32::try_from(n)
            .unwrap_or(u32::MAX)
            .saturating_mul(FLAGGED_ENTRY_SIZE as u32)
    }

    /// The flag byte of entry `rva` of `table`.
    pub fn flags(&self, table: Table, rva: u32) -> u8 {
        if table == Table::Fids && self.suppressed.binary_search(&rva).is_ok() {
            FID_SUPPRESSED
        } else {
            0
        }
    }
}

/// Collects the targets of each table (before layout, after `/OPT:REF`).
///
/// Without `/GUARD:CF` returns `None`; if an input was compiled with
/// `/guard:cf` anyway, `__guard_flags` still says "instrumented" (like
/// link.exe, which marks the whole image).
pub fn collect(lk: &mut Linker) -> Option<GuardTables> {
    let guard = lk.config.guard;
    let loaded = |f: &crate::resolve::ObjFile| f.sections.iter().any(|s| s.live);
    if !guard.enabled() {
        if lk
            .files
            .iter()
            .any(|f| f.feat00 & FEAT_GUARD_CF != 0 && loaded(f))
        {
            set_absolute(lk, "__guard_flags", u64::from(CF_INSTRUMENTED));
        }
        return None;
    }

    let mut t = GuardTables {
        targets: Default::default(),
        chunks: [ChunkId::NONE; 4],
        rvas: Default::default(),
        suppressed: Vec::new(),
        entry_size: 4,
    };
    let wanted = |table: Table| match table {
        Table::Fids | Table::Iat => guard.cf,
        Table::LongJmp => guard.longjmp,
        Table::EhCont => guard.ehcont,
    };
    let functions = defined_functions(lk);
    for (fi, f) in lk.files.iter_enumerated() {
        if !loaded(f) {
            continue;
        }
        let target = |index: u32| Target::of(f, fi, index);

        // Instrumented: the compiler listed the targets. The two bits are
        // separate: e.g. the x64 CRT's assembly objects have only
        // `/guard:ehcont` (`@feat.00` = 0x4010), so their function
        // references must still be scanned below.
        let cf = f.feat00 & FEAT_GUARD_CF != 0;
        let ehcont = f.feat00 & FEAT_GUARD_EHCONT != 0;
        for sec in &f.sections {
            let Some(table) = Table::ALL.into_iter().find(|t| t.section() == sec.name) else {
                continue;
            };
            let listed = match table {
                Table::EhCont => ehcont,
                Table::Fids | Table::Iat | Table::LongJmp => cf,
            };
            // A table section of an inline function is an associative
            // COMDAT: it only counts if the function was kept.
            let parent_live = sec.assoc_parent == u32::MAX
                || f.sections
                    .get(sec.assoc_parent as usize)
                    .is_some_and(|p| p.live);
            if !listed || !wanted(table) || !parent_live {
                continue;
            }
            let (indices, _) = sec.data.as_chunks::<4>();
            t.targets[table as usize].extend(
                indices
                    .iter()
                    .filter_map(|b| target(u32::from_le_bytes(*b))),
            );
        }

        // Not instrumented (e.g. assembly): every function it refers to may
        // be called indirectly.
        if cf || !guard.cf {
            continue;
        }
        // Static functions of this object: symbol-table indices typed
        // "function" (`typ` 0x20, the "complex type" in bits 4..6 = 2).
        let mut is_function = vec![false; f.syms.len()];
        for s in f.obj.symbols().flatten() {
            if s.typ & 0x30 == 0x20
                && let Some(slot) = is_function.get_mut(s.index as usize)
            {
                *slot = true;
            }
        }
        for (sec, h) in f.sections.iter().zip(&f.obj.sections) {
            // `.pdata` (unwind info) points at every function of the object
            // without calling it: link.exe ignores it. Data still counts:
            // e.g. a table of function pointers in `.data` (x86 `87tran.obj`).
            if !sec.live || sec.name == ".pdata" {
                continue;
            }
            let Ok(relocs) = f.obj.relocations(h) else {
                continue; // reported as corrupt when the section is written
            };
            for r in relocs {
                // x86: a `call f`/`jmp f` (REL32) does not take an address;
                // on x64 REL32 also computes addresses (`lea rcx, [rip+f]`).
                if lk.machine == Machine::I386 && r.kind == i386::REL32 {
                    continue;
                }
                let Some(target) = target(r.symbol_index) else {
                    continue;
                };
                // A global counts if the object *defining* it typed it as a
                // function (an assembly `extern f:proc` has no type), or if it
                // is an import thunk; e.g. `lea rcx, [f]`.
                let taken = match target {
                    Target::Local { .. } => is_function[r.symbol_index as usize],
                    Target::Global(id) => {
                        let id = lk.symtab.resolve_alias(id);
                        matches!(lk.symtab.get(id).kind, SymKind::Thunk(_))
                            || functions.contains(&id)
                    }
                };
                if taken {
                    t.targets[Table::Fids as usize].push(target);
                }
            }
        }
    }

    // Called from outside the image: the entry point and exports.
    if guard.cf {
        let fids = &mut t.targets[Table::Fids as usize];
        fids.extend(lk.entry.map(Target::Global));
        fids.extend(
            lk.exports
                .iter()
                .filter(|e| !e.sym.is_none())
                .map(|e| Target::Global(e.sym)),
        );
    }

    // Only functions (code) belong in the function table: e.g. an exported
    // variable or a relocation to a data symbol typed as a function is dropped.
    let is_code = |lk: &Linker, target: Target| -> bool {
        let (file, section) = match target {
            Target::Local { file, section, .. } => (file, section),
            Target::Global(id) => match lk.symtab.get(lk.symtab.resolve_alias(id)).kind {
                SymKind::Defined { file, section, .. } => (file, section),
                // An import thunk (`jmp [__imp_f]`): the address of `f` for
                // code that does not declare it `__declspec(dllimport)`.
                SymKind::Thunk(_) => return true,
                _ => return false,
            },
        };
        section
            .to_index()
            .and_then(|s| lk.files[file].sections.get(s))
            .is_some_and(|s| s.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE) != 0)
    };
    for table in Table::ALL {
        let v = &mut t.targets[table as usize];
        v.sort_unstable();
        v.dedup();
        if table == Table::Fids {
            v.retain(|&target| is_code(lk, target));
            // The bitmap Windows builds has one entry per 16 bytes: a
            // 16-byte-aligned function start needs no extra bits (lld does the same).
            for &target in v.iter() {
                if let Some((file, section)) = defining_section(lk, target)
                    && let Some(s) = lk.files[file].sections.get_mut(section)
                {
                    s.align = s.align.max(16);
                }
            }
        }
    }
    Some(t)
}

/// Global symbols that the object defining them typed as functions (`typ`
/// 0x20). Like lld's `maybeAddAddressTakenFunction`, which looks at the
/// definition, not at the referencing object's declaration.
fn defined_functions(lk: &Linker) -> FxHashSet<SymId> {
    let mut out = FxHashSet::default();
    for (fi, f) in lk.files.iter_enumerated() {
        for s in f.obj.symbols().flatten() {
            if s.typ & 0x30 != 0x20 || s.section_number <= 0 {
                continue;
            }
            if let Some(&ObjSym::Global(id)) = f.syms.get(s.index as usize)
                && matches!(lk.symtab.get(id).kind, SymKind::Defined { file, .. } if file == fi)
            {
                out.insert(id);
            }
        }
    }
    out
}

/// The (file, 0-based section index) a target is in, if defined in a section.
fn defining_section(lk: &Linker, target: Target) -> Option<(FileId, usize)> {
    match target {
        Target::Local { file, section, .. } => Some((file, section.to_index()?)),
        Target::Global(id) => match lk.symtab.get(lk.symtab.resolve_alias(id)).kind {
            SymKind::Defined { file, section, .. } => Some((file, section.to_index()?)),
            _ => None,
        },
    }
}

/// Points `__guard_<table>_table` at the table's chunk (from layout).
pub fn define_table_symbols(lk: &mut Linker, t: &GuardTables) {
    for table in Table::ALL {
        let chunk = t.chunks[table as usize];
        if chunk.is_none() {
            continue; // empty: stays 0
        }
        // A C name: `___guard_fids_table` on x86.
        let (id, _) = lk
            .symtab
            .intern(leak(c_symbol(lk.machine, table.table_symbol())));
        let sym = lk.symtab.get_mut(id);
        sym.kind = SymKind::LinkerChunk;
        sym.chunk = chunk;
    }
}

/// After layout: resolves the targets to sorted RVAs and sets
/// `__guard_<table>_count` and `__guard_flags`.
///
/// `delay_thunks`: RVAs of the `/DELAYLOAD` load thunks. A delay-loaded
/// function is first called through its load thunk, so each one is a valid target.
pub fn finalize(lk: &mut Linker, layout: &Layout, t: &mut GuardTables, delay_thunks: &[u32]) {
    for table in Table::ALL {
        let mut rvas: Vec<u32> = t.targets[table as usize]
            .iter()
            .filter_map(|&target| target.rva(lk, layout))
            .collect();
        if table == Table::Fids && lk.config.guard.cf {
            rvas.extend_from_slice(delay_thunks);
        }
        // `/OPT:ICF` can fold two functions into one address.
        rvas.sort_unstable();
        rvas.dedup();
        set_absolute(lk, table.count_symbol(), rvas.len() as u64);
        t.rvas[table as usize] = rvas;
    }

    // `/GUARDSYM:f,S` directives (e.g. the CRT's for `longjmp` and the
    // exception handlers, which only the system calls): `f` is suppressed
    // if its address is taken anyway, e.g. x86 `push offset
    // __except_handler4` in the CRT's `_SEH_prolog4`.
    let fids = &t.rvas[Table::Fids as usize];
    let mut suppressed: Vec<u32> = lk
        .guard_syms
        .iter()
        .filter(|&&(_, suppressed)| suppressed)
        .filter_map(|&(id, _)| Target::Global(id).rva(lk, layout))
        .filter(|rva| fids.binary_search(rva).is_ok())
        .collect();
    suppressed.sort_unstable();
    suppressed.dedup();
    t.suppressed = suppressed;

    let guard = lk.config.guard;
    // With `/GUARDSYM` flags, every table gets a flag byte after each RVA.
    t.entry_size = if lk.guard_syms.is_empty() {
        4
    } else {
        FLAGGED_ENTRY_SIZE
    };
    // entry_size is 4 or 5: no underflow.
    let mut flags = ((t.entry_size - 4) as u32) << CF_FUNCTION_TABLE_SIZE_SHIFT;
    if guard.cf {
        // link.exe sets the last three even without delay imports or exports;
        // the delay IAT is then in `.didat` (see `layout::build`).
        flags |= CF_INSTRUMENTED
            | CF_FUNCTION_TABLE_PRESENT
            | PROTECT_DELAYLOAD_IAT
            | DELAYLOAD_IAT_IN_ITS_OWN_SECTION
            | CF_EXPORT_SUPPRESSION_INFO_PRESENT;
    }
    if guard.longjmp {
        flags |= CF_LONGJUMP_TABLE_PRESENT;
    }
    if guard.ehcont {
        flags |= EH_CONTINUATION_TABLE_PRESENT;
    }
    set_absolute(lk, "__guard_flags", u64::from(flags));
}

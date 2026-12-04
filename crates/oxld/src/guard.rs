// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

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
//! linker defines those to point at the tables it builds (sorted RVAs).
//!
//! Follows lld's `Writer::createGuardCFTables`.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: lld/COFF/Writer.cpp)

use oxld_coff::consts::{IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE};

use crate::ids::{ChunkId, FileId, SectionNumber, SymId};
use crate::layout::{Addr, Layout};
use crate::resolve::{Linker, ObjSym};
use crate::symtab::SymKind;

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

/// An address that goes into a table, resolved to an RVA after layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Target {
    /// `value` bytes into `section` of `file` (a file-local symbol).
    Local {
        file: FileId,
        section: SectionNumber,
        value: u32,
    },
    /// A global symbol, e.g. a function or (in `.giats$y`) `__imp_f`.
    Global(SymId),
}

/// The tables of one link: targets collected before layout, RVAs after.
#[derive(Debug)]
pub struct GuardTables {
    targets: [Vec<Target>; 4],
    /// Chunk of each table (`ChunkId::NONE` if empty), set by layout.
    pub chunks: [ChunkId; 4],
    /// Sorted, unique RVAs of each table, set by [`finalize`].
    pub rvas: [Vec<u32>; 4],
}

impl GuardTables {
    /// Upper bound of the size of `table` in bytes (4 per RVA), for layout.
    /// `extra`: entries added after layout (delay-load thunks).
    pub fn max_size(&self, table: Table, extra: usize) -> u32 {
        // A table has at most one entry per relocation or symbol of the
        // inputs, far below 2^30; saturate instead of wrapping regardless.
        let n = self.targets[table as usize].len().saturating_add(extra);
        u32::try_from(n).unwrap_or(u32::MAX).saturating_mul(4)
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
    };
    let wanted = |table: Table| match table {
        Table::Fids | Table::Iat => guard.cf,
        Table::LongJmp => guard.longjmp,
        Table::EhCont => guard.ehcont,
    };
    for (fi, f) in lk.files.iter_enumerated() {
        if !loaded(f) {
            continue;
        }
        let target = |index: u32| match f.syms.get(index as usize) {
            Some(&ObjSym::Local { section, value }) => Some(Target::Local {
                file: fi,
                section,
                value,
            }),
            Some(&ObjSym::Global(id)) => Some(Target::Global(id)),
            _ => None,
        };

        // Instrumented: the compiler listed the targets.
        if f.feat00 & (FEAT_GUARD_CF | FEAT_GUARD_EHCONT) != 0 {
            for sec in &f.sections {
                let Some(table) = Table::ALL.into_iter().find(|t| t.section() == sec.name) else {
                    continue;
                };
                // A table section of an inline function is an associative
                // COMDAT: it only counts if the function was kept.
                let parent_live = sec.assoc_parent == u32::MAX
                    || f.sections
                        .get(sec.assoc_parent as usize)
                        .is_some_and(|p| p.live);
                if !wanted(table) || !parent_live {
                    continue;
                }
                let (indices, _) = sec.data.as_chunks::<4>();
                t.targets[table as usize].extend(
                    indices
                        .iter()
                        .filter_map(|b| target(u32::from_le_bytes(*b))),
                );
            }
            continue;
        }

        // Not instrumented: every function it refers to may be called indirectly.
        if !guard.cf {
            continue;
        }
        // Per symbol-table index: whether it is a function (`typ` 0x20, the
        // "complex type" in bits 4..6 = 2), e.g. `f` in `lea rcx, [f]`.
        let mut is_function = vec![false; f.syms.len()];
        for s in f.obj.symbols().flatten() {
            if s.typ & 0x30 == 0x20
                && let Some(slot) = is_function.get_mut(s.index as usize)
            {
                *slot = true;
            }
        }
        for (sec, h) in f.sections.iter().zip(&f.obj.sections) {
            if !sec.live {
                continue;
            }
            let Ok(relocs) = f.obj.relocations(h) else {
                continue; // reported as corrupt when the section is written
            };
            for r in relocs {
                if is_function.get(r.symbol_index as usize) == Some(&true)
                    && let Some(target) = target(r.symbol_index)
                {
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
        let (id, _) = lk.symtab.intern(table.table_symbol());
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
            .filter_map(|&target| {
                let addr = match target {
                    Target::Local {
                        file,
                        section,
                        value,
                    } => layout.section_addr(lk, file, section, value),
                    Target::Global(id) => layout.global_addr(lk, id),
                };
                match addr {
                    Addr::Rva(rva) => Some(rva),
                    _ => None,
                }
            })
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

    let guard = lk.config.guard;
    let mut flags = 0;
    if guard.cf {
        flags |= CF_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT;
    }
    if guard.longjmp {
        flags |= CF_LONGJUMP_TABLE_PRESENT;
    }
    if guard.ehcont {
        flags |= EH_CONTINUATION_TABLE_PRESENT;
    }
    set_absolute(lk, "__guard_flags", u64::from(flags));
}

/// Gives a linker-defined absolute symbol (e.g. `__guard_flags`) its value.
fn set_absolute(lk: &mut Linker, name: &'static str, value: u64) {
    // A C name: `___guard_flags` on x86.
    let name = crate::symtab::leak(crate::arch::c_symbol(lk.machine, name));
    let (id, _) = lk.symtab.intern(name);
    let sym = lk.symtab.get_mut(id);
    if let SymKind::Absolute {
        linker_defined: true,
        ..
    } = sym.kind
    {
        sym.kind = SymKind::Absolute {
            value,
            linker_defined: true,
        };
    }
}

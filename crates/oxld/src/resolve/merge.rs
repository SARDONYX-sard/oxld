//! Merging a parsed input into the link: defining and referencing symbols,
//! imports and the machine type check.

use oxld_coff::consts::{
    IMAGE_SCN_LNK_COMDAT, IMAGE_SYM_ABSOLUTE, Machine, comdat_select, sym_class,
};
use oxld_coff::import::{ImportKind, ImportObject};
use rustc_hash::FxHashMap;

use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{ArchiveId, Idx, SectionNumber, SymId};
use crate::symtab::{SymKind, leak};
use crate::{bail, err};

use super::parse::ParsedObject;
use super::{Import, Linker, ObjFile, ObjSym};

impl Linker {
    /// Marks a symbol as referenced; if it is lazy, schedules its member for loading.
    ///
    /// If several archives define the symbol, the one chosen is the first
    /// met by link.exe, which searches the libraries one at a time, in
    /// order, starting over until nothing new is found: a member loaded
    /// from library L references a symbol that is then looked up in L
    /// itself, then the libraries after L, then (next pass) from the first.
    /// e.g. `_guard_check_icall` is in both `LIBCMT.lib(checkcfg.obj)` and
    /// `libucrt.lib(checkcfg.obj)`, and LIBCMT.lib comes first, but:
    /// - x64: `libucrt.lib(qsort.obj)` references it => libucrt's;
    /// - x86: `libvcruntime.lib(trnsctrl.obj)` references it => libucrt's
    ///   too, the next library after libvcruntime.lib.
    ///
    /// A reference from an object file (not from an archive) takes the
    /// first archive.
    pub(super) fn reference(&mut self, id: SymId) {
        let name = self.symtab.get(id).name;
        if let SymKind::Lazy { archive, member } = self.symtab.get(id).kind {
            let (archive, member) = match (self.loading_from, self.lazy_alternatives.get(&id)) {
                (Some(cur), Some(others)) => {
                    // Distance from `cur` in search order, wrapping around.
                    // e.g. 5 archives, cur = 3: 3 -> 0, 4 -> 1, 0 -> 2.
                    // Indices < n (n > 0, as `cur` exists): no overflow.
                    let n = self.archives.len();
                    let distance =
                        |a: ArchiveId| a.index().wrapping_add(n).wrapping_sub(cur.index()) % n;
                    std::iter::once((archive, member))
                        .chain(others.iter().copied())
                        .min_by_key(|&(a, _)| distance(a))
                        .unwrap_or((archive, member))
                }
                _ => (archive, member),
            };
            self.symtab.get_mut(id).kind = SymKind::Undefined;
            // A function override hook, e.g. the x64 CRT's `memcpy` calls
            // `memcpy_$fo$`, with `/ALTERNATENAME:memcpy_$fo$=memcpy_$fo_default$`.
            // The library's `overrides.obj` defines it (and pulls in every
            // CPU-specific `memcpy` variant), but link.exe only loads it with
            // `/FUNCOVERRIDE`: otherwise the alternate name is used.
            if !name.ends_with("_$fo$") {
                self.queue.push_back((archive, member));
            }
        }
    }

    /// Defines a regular symbol, reporting duplicates (LNK2005).
    pub(super) fn define(&mut self, id: SymId, kind: SymKind, file_name: &str) {
        let sym = self.symtab.get_mut(id);
        match sym.kind {
            SymKind::Undefined
            | SymKind::Lazy { .. }
            | SymKind::Common { .. }
            | SymKind::Absolute {
                linker_defined: true,
                ..
            } => sym.kind = kind,
            SymKind::Defined { comdat: true, .. }
                if matches!(kind, SymKind::Defined { comdat: true, .. }) => {}
            // A weak bitcode definition (C++ inline function) yields to any
            // definition, and is ignored when one already exists: all copies
            // are equivalent (C++'s one-definition rule).
            SymKind::Defined { .. } | SymKind::Absolute { .. } | SymKind::Bitcode { .. }
                if matches!(kind, SymKind::Bitcode { weak: true, .. }) => {}
            SymKind::Bitcode { weak: true, .. } => sym.kind = kind,
            existing => {
                let name = sym.name;
                // link.exe names the object of the first definition.
                let first = match existing {
                    SymKind::Defined { file, .. } | SymKind::Common { file, .. } => {
                        self.files.get(file).map(|f| f.name.as_str())
                    }
                    SymKind::Bitcode { module, .. } => {
                        self.bitcode.get(module).map(|m| m.name.as_str())
                    }
                    _ => None,
                }
                .unwrap_or("another object");
                if self.config.force {
                    self.forced = true;
                    self.config.diag.warn(
                        file_name,
                        Lnk::AlreadyDefinedIgnored,
                        format_args!(
                            "{name} already defined in {first}; second definition ignored"
                        ),
                    );
                } else {
                    self.errors.push(err!(
                        file_name,
                        Lnk::AlreadyDefined,
                        "{name} already defined in {first}"
                    ));
                }
            }
        }
    }

    /// Adds a parsed short import object (member of an import library).
    pub(super) fn merge_import(&mut self, display: &str, imp: ImportObject<'static>) -> Result<()> {
        self.check_machine(display, imp.machine)?;

        let import_id = self.imports.next_id();
        // `__imp_ExitProcess` -> IAT slot.
        let (imp_sym, _) = self
            .symtab
            .intern(leak(format!("__imp_{}", imp.symbol_name)));
        if matches!(
            self.symtab.get(imp_sym).kind,
            SymKind::Undefined | SymKind::Lazy { .. }
        ) {
            self.symtab.get_mut(imp_sym).kind = SymKind::Import(import_id);
        }
        // `ExitProcess` -> `jmp [__imp_ExitProcess]` thunk (functions only).
        let mut thunk_sym = None;
        if imp.kind == ImportKind::Code {
            let (id, _) = self.symtab.intern(imp.symbol_name);
            if matches!(
                self.symtab.get(id).kind,
                SymKind::Undefined | SymKind::Lazy { .. }
            ) {
                self.symtab.get_mut(id).kind = SymKind::Thunk(import_id);
                thunk_sym = Some(id);
            }
        }
        self.imports.push(Import {
            dll: imp.dll_name,
            name: imp.export_name(),
            ordinal_or_hint: imp.ordinal_or_hint,
            kind: imp.kind,
            imp_sym,
            thunk_sym,
            source: display.to_string(),
        });
        Ok(())
    }

    pub(super) fn check_machine(&mut self, display: &str, m: Machine) -> Result<()> {
        if m == Machine::Unknown {
            return Ok(());
        }
        if self.machine == Machine::Unknown {
            if !matches!(m, Machine::Amd64 | Machine::I386) {
                bail!(
                    display,
                    Lnk::MachineConflict,
                    "machine type {} is not supported yet (only X64 and X86)",
                    m.name()
                );
            }
            self.machine = m;
        } else if self.machine != m {
            bail!(
                display,
                Lnk::MachineConflict,
                "module machine type '{}' conflicts with target machine type '{}'",
                m.name(),
                self.machine.name()
            );
        }
        Ok(())
    }

    /// Merges a parsed object into the link: COMDAT decisions, symbols, directives.
    ///
    /// This is the sequential half of loading an object (it mutates the global
    /// symbol table); the expensive parsing half is [`parse_object`], which runs
    /// in parallel. Objects are merged in a deterministic order (command-line
    /// order, then archive-load order), so the output does not depend on thread timing.
    pub(super) fn merge_object(&mut self, p: ParsedObject) -> Result<()> {
        let ParsedObject {
            name,
            obj,
            mut sections,
            mut obj_syms,
            externals,
            selection,
            assoc,
            leader,
            directives,
            feat00,
            vol_md,
        } = p;
        self.check_machine(&name, obj.machine)?;
        let file_id = self.files.next_id();
        let corrupt = |e: oxld_coff::ParseError| {
            err!(
                name,
                Lnk::InvalidOrCorruptFile,
                "invalid or corrupt file: {e}"
            )
        };
        let nsec = sections.len();

        // --- Pass B: decide which COMDAT sections survive --------------------
        let mut comdat_leader_of = FxHashMap::default(); // symbol index -> section
        for sec in 0..nsec {
            let sel = selection[sec];
            if sel == 0 || sel == comdat_select::ASSOCIATIVE || leader[sec] == u32::MAX {
                continue;
            }
            let s = obj.symbol(leader[sec]).map_err(corrupt)?;
            if s.storage_class != sym_class::EXTERNAL {
                continue; // file-local COMDAT: always kept
            }
            comdat_leader_of.insert(s.index, sec);
            let (id, _) = self.symtab.intern(s.name);
            match self.symtab.get(id).kind {
                SymKind::Defined { .. }
                | SymKind::Bitcode { .. }
                | SymKind::Absolute {
                    linker_defined: false,
                    ..
                } => {
                    if sel == comdat_select::NODUPLICATES {
                        self.errors.push(err!(
                            name,
                            Lnk::AlreadyDefined,
                            "{} already defined in another object",
                            s.name
                        ));
                    }
                    // Another object already provided this COMDAT: drop our copy.
                    sections[sec].live = false;
                }
                _ => {
                    self.symtab.get_mut(id).kind = SymKind::Defined {
                        file: file_id,
                        section: SectionNumber::from_index(sec),
                        value: s.value,
                        comdat: true,
                    };
                }
            }
        }

        // --- Pass C: associative COMDATs follow their parent -----------------
        //
        // e.g. `.pdata` (unwind info) of an inline function is ASSOCIATIVE to the
        // function's `.text$mn`; if the function copy is dropped, so is its `.pdata`.
        for sec in 0..nsec {
            if selection[sec] != comdat_select::ASSOCIATIVE {
                continue;
            }
            let mut parent = assoc[sec] as usize;
            // `parent` is a 1-based, file-derived section index; `checked_sub` maps the
            // invalid value 0 to `None` and the bound check rejects too-large values.
            let idx = |p: usize| p.checked_sub(1).filter(|&i| i < nsec);
            for _ in 0..16 {
                match idx(parent) {
                    Some(i) if selection[i] == comdat_select::ASSOCIATIVE => {
                        parent = assoc[i] as usize
                    }
                    _ => break,
                }
            }
            if idx(parent).is_some_and(|i| !sections[i].live) {
                sections[sec].live = false;
            }
        }

        // --- Pass D: external symbols -----------------------------------------
        //
        // Local symbols were already resolved into `obj_syms` by `parse_object`
        // (in parallel); only names visible to other files are handled here.
        for e in &externals {
            let (id, _) = self.symtab.intern_hashed(e.name, e.hash);
            obj_syms[e.index as usize] = ObjSym::Global(id);
            match (e.storage_class, e.section_number) {
                (sym_class::EXTERNAL, n) if n > 0 => {
                    // `n > 0` by the match guard: no wrap.
                    let sec = (n as usize).wrapping_sub(1);
                    if comdat_leader_of.contains_key(&e.index) || sec >= nsec || !sections[sec].live
                    {
                        continue;
                    }
                    let comdat = sections[sec].characteristics & IMAGE_SCN_LNK_COMDAT != 0;
                    // `n > 0` (match guard), so the `as u32` cast is exact.
                    let kind = SymKind::Defined {
                        file: file_id,
                        section: SectionNumber(n as u32),
                        value: e.value,
                        comdat,
                    };
                    self.define(id, kind, &name);
                }
                (sym_class::EXTERNAL, 0) if e.value > 0 => {
                    // Common symbol: value = size. The largest size wins.
                    let sym = self.symtab.get_mut(id);
                    match sym.kind {
                        SymKind::Undefined | SymKind::Lazy { .. } => {
                            sym.kind = SymKind::Common {
                                file: file_id,
                                size: e.value,
                            }
                        }
                        SymKind::Common { size, .. } if size < e.value => {
                            sym.kind = SymKind::Common {
                                file: file_id,
                                size: e.value,
                            }
                        }
                        _ => {}
                    }
                }
                (sym_class::EXTERNAL, 0) => self.reference(id),
                (sym_class::EXTERNAL, IMAGE_SYM_ABSOLUTE) => {
                    let kind = SymKind::Absolute {
                        value: e.value as u64,
                        linker_defined: false,
                    };
                    self.define(id, kind, &name);
                }
                (sym_class::WEAK_EXTERNAL, _) => {
                    // "Use `e.name` if someone defines it, else the tag symbol."
                    let sym = self.symtab.get_mut(id);
                    if sym.alias.is_none() {
                        sym.alias = e.weak_tag;
                    }
                }
                _ => {}
            }
        }

        self.files.push(ObjFile {
            name: name.clone(),
            obj,
            sections,
            syms: obj_syms,
            feat00,
            vol_md,
        });

        if let Some(d) = directives {
            self.apply_directives(&name, d)?;
        }
        Ok(())
    }
}

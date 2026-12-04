// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared parts of the linker-built RVA tables (`/GUARD:CF`, SafeSEH).
//!
//! Such a table lists addresses the loader must know about, e.g. every valid
//! exception handler. Objects name the entries by symbol-table index (e.g. in
//! `.sxdata`); the linker turns each into an RVA after layout, sorts them and
//! points a linker-defined symbol (e.g. `___safe_se_handler_table`) at them.

use crate::arch::c_symbol;
use crate::ids::{FileId, SectionNumber, SymId};
use crate::layout::{Addr, Layout};
use crate::resolve::{Linker, ObjFile, ObjSym};
use crate::symtab::{SymKind, leak};

/// An address that goes into a table, resolved to an RVA after layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Target {
    /// `value` bytes into `section` of `file` (a file-local symbol).
    Local {
        file: FileId,
        section: SectionNumber,
        value: u32,
    },
    /// A global symbol, e.g. a function or (in `.giats$y`) `__imp_f`.
    Global(SymId),
}

impl Target {
    /// The target named by symbol-table `index` of `f` (whose id is `file`),
    /// or `None` if that symbol is not in a section and not global (e.g. an
    /// absolute symbol, or an index past the table in a corrupt object).
    pub(crate) fn of(f: &ObjFile, file: FileId, index: u32) -> Option<Self> {
        match f.syms.get(index as usize) {
            Some(&ObjSym::Local { section, value }) => Some(Self::Local {
                file,
                section,
                value,
            }),
            Some(&ObjSym::Global(id)) => Some(Self::Global(id)),
            _ => None,
        }
    }

    /// The RVA after layout, or `None` if the target is not in the image
    /// (e.g. in a section removed by `/OPT:REF`).
    pub(crate) fn rva(self, lk: &Linker, layout: &Layout) -> Option<u32> {
        let addr = match self {
            Self::Local {
                file,
                section,
                value,
            } => layout.section_addr(lk, file, section, value),
            Self::Global(id) => layout.global_addr(lk, id),
        };
        match addr {
            Addr::Rva(rva) => Some(rva),
            _ => None,
        }
    }
}

/// Gives a linker-defined absolute symbol (e.g. `__guard_flags`) its value.
///
/// `name` is the C name; on x86 the symbol is `_`-prefixed (`___guard_flags`).
/// A symbol an object defined itself is left alone.
pub(crate) fn set_absolute(lk: &mut Linker, name: &str, value: u64) {
    let name = leak(c_symbol(lk.machine, name));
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

// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The global symbol table.
//!
//! # Symbol resolution in a nutshell
//!
//! Every *external* (non-`static`) name in every object file goes into one global
//! table keyed by name. Each entry is in one of a few states, and seeing the
//! same name again moves it between states:
//!
//! ```text
//!   (absent) --reference--> Undefined --archive index has it--> member loaded --> Defined
//!   (absent) --archive index--> Lazy --reference--> member loaded --> Defined
//!   Defined + another Defined => LNK2005 "already defined" (unless both are COMDAT)
//! ```
//!
//! e.g. linking `hello.obj kernel32.lib`:
//! 1. `hello.obj` defines `mainCRTStartup` and references `__imp_ExitProcess` -> Undefined.
//! 2. `kernel32.lib`'s index lists `__imp_ExitProcess` -> its member is loaded.
//! 3. The member is an import object -> `__imp_ExitProcess` becomes an `Import`.
//!
//! Anything still `Undefined` and referenced at the end is LNK2019/LNK2001.
//!
//! Leaking input data for the life of the process follows mold and lld.
//! SPDX-License-Identifier: MIT (mold)
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: lld)

use hashbrown::HashTable;

use crate::ids::{ArchiveId, BitcodeId, ChunkId, FileId, ImportId, IndexVec, SectionNumber, SymId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymKind {
    /// Referenced but not (yet) defined.
    Undefined,
    /// Not referenced yet; `member` (header offset) of archive `archive` defines it.
    /// `member` is the byte offset of the member header inside the archive file.
    Lazy { archive: ArchiveId, member: u32 },
    /// Defined in section `section` of object `file`, at byte offset `value` within it.
    Defined {
        file: FileId,
        section: SectionNumber,
        value: u32,
        comdat: bool,
    },
    /// Absolute value; not relocated. e.g. linker-defined `__guard_flags` = 0.
    Absolute { value: u64, linker_defined: bool },
    /// A "common" symbol: tentative definition of zero-initialized data of `size` bytes.
    /// e.g. old-style C `int buf[100];` at file scope in several objects.
    /// The linker allocates one copy (the largest) in `.bss`.
    Common { file: FileId, size: u32 },
    /// `__imp_X`: the IAT slot (8-byte pointer) holding the address of an imported function/variable.
    Import(ImportId),
    /// `X` for an imported function: a 6-byte `jmp [__imp_X]` thunk in `.text`.
    Thunk(ImportId),
    /// `__ImageBase`: the address of the image's own DOS header (RVA 0).
    ImageBase,
    /// Data the linker generates, at the start of chunk [`Symbol::chunk`].
    /// e.g. `__guard_fids_table` with `/GUARD:CF`.
    LinkerChunk,
    /// Defined in LLVM bitcode module `module`, which has no machine code yet.
    /// Only exists until LTO (see [`crate::lto`]) replaces it with the
    /// definition from the compiled object. `weak`: a C++ inline function or
    /// template (any copy will do), which yields to other definitions.
    Bitcode { module: BitcodeId, weak: bool },
}

#[derive(Debug, Clone)]
pub struct Symbol {
    pub name: &'static str,
    pub kind: SymKind,
    /// Fallback if the symbol stays undefined: set by weak externals and `/ALTERNATENAME`.
    /// e.g. `/ALTERNATENAME:__pfnDliNotifyHook2=__pfnDliNotifyHook2Default`.
    pub alias: Option<&'static str>,
    /// For `Common` and `LinkerChunk`: the chunk allocated for it during
    /// layout; otherwise `NONE`.
    pub chunk: ChunkId,
}

/// Hashes a symbol name. Exposed so that hashes can be computed ahead of time
/// on worker threads (see [`SymbolTable::intern_hashed`]).
#[inline]
pub fn hash_name(name: &str) -> u64 {
    use core::hash::BuildHasher;
    rustc_hash::FxBuildHasher.hash_one(name)
}

#[derive(Debug, Default)]
pub struct SymbolTable {
    pub syms: IndexVec<SymId, Symbol>,
    /// name -> id. A `HashTable` (instead of a `HashMap`) lets callers pass a
    /// precomputed hash, so the expensive string hashing happens in parallel
    /// while only the cheap probe runs on the main thread.
    map: HashTable<SymId>,
}

impl SymbolTable {
    /// Returns the ID for `name`, inserting an `Undefined` entry if absent.
    /// The `bool` is `true` if the entry was newly created.
    pub fn intern(&mut self, name: &'static str) -> (SymId, bool) {
        self.intern_hashed(name, hash_name(name))
    }

    /// Like [`Self::intern`] with `hash == hash_name(name)` already computed.
    pub fn intern_hashed(&mut self, name: &'static str, hash: u64) -> (SymId, bool) {
        let syms = &self.syms;
        if let Some(&id) = self.map.find(hash, |&id| syms[id].name == name) {
            return (id, false);
        }
        let id = self.syms.push(Symbol {
            name,
            kind: SymKind::Undefined,
            alias: None,
            chunk: ChunkId::NONE,
        });
        let syms = &self.syms;
        self.map
            .insert_unique(hash, id, |&id| hash_name(syms[id].name));
        (id, true)
    }

    pub fn find(&self, name: &str) -> Option<SymId> {
        self.map
            .find(hash_name(name), |&id| self.syms[id].name == name)
            .copied()
    }

    #[inline]
    pub fn get(&self, id: SymId) -> &Symbol {
        &self.syms[id]
    }

    #[inline]
    pub fn get_mut(&mut self, id: SymId) -> &mut Symbol {
        &mut self.syms[id]
    }

    /// Follows weak/alternate-name aliases of an undefined symbol to its final target.
    ///
    /// e.g. `A` (undefined, alias `B`), `B` (undefined, alias `C`), `C` (defined) => `C`.
    /// Returns `id` itself if it is defined or has no usable alias.
    pub fn resolve_alias(&self, id: SymId) -> SymId {
        let mut cur = id;
        for _ in 0..32 {
            let s = self.get(cur);
            if !matches!(s.kind, SymKind::Undefined | SymKind::Lazy { .. }) {
                return cur;
            }
            match s.alias.and_then(|a| self.find(a)) {
                Some(next) if next != cur => cur = next,
                _ => return cur,
            }
        }
        cur
    }
}

/// Leaks a `String` to get a `&'static str`.
///
/// The linker is a short-lived process; keeping every name alive until exit is
/// both simpler and faster than reference counting (mold and lld do the same).
pub fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

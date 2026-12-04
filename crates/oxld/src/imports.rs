// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Import tables (`.idata`) and import thunks.
//!
//! # How calling a DLL function works
//!
//! Source: `ExitProcess(0);` with `ExitProcess` declared `__declspec(dllimport)`
//! (as `windows.h` does) compiles to an *indirect* call through a pointer:
//!
//! ```text
//! call qword ptr [__imp_ExitProcess]     ; FF 15 <rel32 to __imp_ExitProcess>
//! ```
//!
//! `__imp_ExitProcess` is an 8-byte slot in the **Import Address Table (IAT)**.
//! When Windows loads the EXE, it reads the **import directory**, loads
//! `KERNEL32.dll`, looks up `ExitProcess` by name and writes its real address
//! into that slot. So the linker must build these tables:
//!
//! ```text
//! Import Directory Table (one 20-byte entry per DLL, zero entry terminates)
//!   { OriginalFirstThunk = RVA of ILT, TimeDateStamp = 0, ForwarderChain = 0,
//!     Name = RVA of "KERNEL32.dll", FirstThunk = RVA of IAT }
//! Import Lookup Table (ILT, per DLL, zero-terminated, 8 bytes per entry on x64)
//!   entry = RVA of a Hint/Name entry, or (1 << 63) | ordinal
//! Import Address Table (IAT, same shape as the ILT; the loader overwrites it)
//! Hint/Name Table
//!   { u16 hint; "ExitProcess\0"; padding to even size }
//! DLL names
//!   "KERNEL32.dll\0"
//! ```
//!
//! If the caller was *not* compiled with `dllimport`, it emits a direct
//! `call ExitProcess` (E8 rel32). For that case the linker synthesizes a tiny
//! **thunk** named `ExitProcess`: `jmp qword ptr [rip + __imp_ExitProcess]`.
//!
//! Layout design follows LLVM lld (`lld/COFF/DLL.cpp`).
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! (Design reference only; no code copied.)

use oxld_coff::bytes::{put_u32, put_u64};

use crate::arch::{Arch, fill_code};
use crate::delayimp::DelayTables;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{ImportId, IndexVec, SymId};
use crate::resolve::Linker;
use crate::symtab::SymKind;

/// "No offset" marker for per-import offset tables (offsets are not IDs, so
/// they do not get a newtype; `u32::MAX` can never be a valid in-chunk offset).
pub const NO_OFFSET: u32 = u32::MAX;

/// Size of one Import Directory Table entry.
const IDT_ENTRY: u32 = 20;

/// Imports grouped by DLL plus all offsets *within the `.idata` chunk*.
#[derive(Debug, Default)]
pub struct ImportTables {
    pub dlls: Vec<DllImports>,
    /// Total size of the `.idata` chunk.
    pub size: u32,
    /// Offset/size of the whole IAT (all DLLs; for the IAT data directory).
    pub iat_off: u32,
    pub iat_size: u32,
    /// Offset/size of the Import Directory Table (for the IMPORT data directory).
    pub idt_off: u32,
    pub idt_size: u32,
    /// Per import: offset of its IAT slot in the `.idata` chunk, or [`NO_OFFSET`] if unused.
    pub iat_slot: IndexVec<ImportId, u32>,
    /// Per import: offset of its thunk within the thunk chunk, or [`NO_OFFSET`].
    pub thunk_off: IndexVec<ImportId, u32>,
    /// Total size of the thunk chunk.
    pub thunks_size: u32,
    /// Size of one IAT/ILT entry: the target's pointer size (8 or 4).
    pub ptr_size: u32,
    /// Imports of `/DELAYLOAD` DLLs (not in the tables above, except for
    /// their `jmp [__imp_X]` thunks).
    pub delay: DelayTables,
}

#[derive(Debug)]
pub struct DllImports {
    pub name: &'static str,
    pub imports: Vec<ImportId>,
    /// Offsets of this DLL's ILT, IAT and name string within the `.idata` chunk.
    ilt_off: u32,
    iat_off: u32,
    name_off: u32,
    /// Offset of each import's hint/name entry (parallel to `imports`), [`NO_OFFSET`] for ordinals.
    hint_name_off: Vec<u32>,
}

impl ImportTables {
    /// The names that import libraries give these tables, with their offsets
    /// in the `.idata` chunk, for the PDB's public symbols (link.exe lists
    /// them; debuggers show them for addresses in the tables).
    /// - `__IMPORT_DESCRIPTOR_KERNEL32`: KERNEL32.dll's import directory entry.
    /// - `__NULL_IMPORT_DESCRIPTOR`: the terminating entry.
    /// - `KERNEL32_NULL_THUNK_DATA`: the null entry ending KERNEL32.dll's IAT.
    pub fn table_symbols(&self) -> Vec<(String, u32)> {
        let mut v = Vec::with_capacity(self.dlls.len().saturating_mul(2).saturating_add(1));
        // Offsets: within `size`, as laid out by `build` (no wrap).
        let idt_entry = |k: usize| {
            self.idt_off
                .wrapping_add((k as u32).wrapping_mul(IDT_ENTRY))
        };
        for (k, d) in self.dlls.iter().enumerate() {
            // `KERNEL32.dll` -> `KERNEL32`.
            let stem = d.name.rsplit_once('.').map_or(d.name, |(s, _)| s);
            v.push((format!("__IMPORT_DESCRIPTOR_{stem}"), idt_entry(k)));
            let null = d
                .iat_off
                .wrapping_add((d.imports.len() as u32).wrapping_mul(self.ptr_size));
            v.push((format!("{stem}_NULL_THUNK_DATA"), null));
        }
        if !self.dlls.is_empty() {
            v.push((
                "__NULL_IMPORT_DESCRIPTOR".to_string(),
                idt_entry(self.dlls.len()),
            ));
        }
        v
    }

    /// Groups the *used* imports by DLL and computes the table layout.
    ///
    /// `referenced[sym]` says whether a symbol is the target of some relocation.
    pub fn build<A: Arch>(lk: &Linker, referenced: &IndexVec<SymId, bool>) -> Result<Self> {
        let n = lk.imports.len();
        let mut t = Self {
            iat_slot: IndexVec::from_vec(vec![NO_OFFSET; n]),
            thunk_off: IndexVec::from_vec(vec![NO_OFFSET; n]),
            ptr_size: A::PTR_SIZE,
            ..Self::default()
        };

        // Which imports are used, and does each need a thunk?
        let mut delayed: Vec<ImportId> = Vec::new();
        let is_delayed = |dll: &str| {
            lk.config
                .delay_loads
                .iter()
                .any(|d| d.eq_ignore_ascii_case(dll))
        };
        let is_ref = |id: SymId| referenced.get(id).copied().unwrap_or(false);
        for (i, imp) in lk.imports.iter_enumerated() {
            // The symbol table may have been resolved to something else (e.g. a
            // later object defined the same name); only count it if it still
            // points at this import.
            let imp_used =
                is_ref(imp.imp_sym) && lk.symtab.get(imp.imp_sym).kind == SymKind::Import(i);
            let thunk_used = imp
                .thunk_sym
                .is_some_and(|s| is_ref(s) && lk.symtab.get(s).kind == SymKind::Thunk(i));
            if !imp_used && !thunk_used {
                continue;
            }
            if thunk_used {
                t.thunk_off[i] = t.thunks_size;
                // Cannot overflow in practice: 2^29 thunks would be needed;
                // `saturating_add` keeps a hypothetical overflow from wrapping to a small offset.
                t.thunks_size = t.thunks_size.saturating_add(A::THUNK_SIZE);
            }
            if is_delayed(imp.dll) {
                delayed.push(i);
                continue;
            }
            // Group by DLL name, case-insensitively (`kernel32.dll` == `KERNEL32.dll`).
            match t
                .dlls
                .iter_mut()
                .find(|d| d.name.eq_ignore_ascii_case(imp.dll))
            {
                Some(d) => d.imports.push(i),
                None => t.dlls.push(DllImports {
                    name: imp.dll,
                    imports: vec![i],
                    ilt_off: 0,
                    iat_off: 0,
                    name_off: 0,
                    hint_name_off: Vec::new(),
                }),
            }
        }
        t.delay = DelayTables::build(lk, &delayed, A::DELAY_CODE, A::PTR_SIZE)?;
        // link.exe: LNK4199 for a /DELAYLOAD DLL nothing imports from.
        for d in &lk.config.delay_loads {
            if !t.delay.dlls.iter().any(|x| x.name.eq_ignore_ascii_case(d)) {
                lk.config.diag.warn(
                    "LINK",
                    Lnk::DelayloadNoImports,
                    format_args!("/DELAYLOAD:{d} ignored; no imports found from {d}"),
                );
            }
        }
        if t.dlls.is_empty() {
            return Ok(t);
        }

        // Layout (all offsets relative to the chunk start). The IAT comes
        // first, like link.exe, so it starts the `.rdata` section.
        //
        // Sizes are bounded by the number of imports (< 2^32 / 8 in any real
        // program), so plain `u32` arithmetic is safe; `saturating_*` is used
        // so that a pathological input produces a too-large size that fails a
        // later bound check instead of wrapping to a small, overlapping layout.
        let ptr = t.ptr_size;
        let mut off = 0u32;
        let entries = |d: &DllImports| (d.imports.len() as u32).saturating_add(1); // + null terminator
        t.iat_off = off;
        for d in &mut t.dlls {
            d.iat_off = off;
            off = off.saturating_add(entries(d).saturating_mul(ptr));
        }
        t.iat_size = off.saturating_sub(t.iat_off);

        t.idt_off = off;
        t.idt_size = (t.dlls.len() as u32)
            .saturating_add(1)
            .saturating_mul(IDT_ENTRY);
        off = off.saturating_add(t.idt_size);

        for d in &mut t.dlls {
            d.ilt_off = off;
            off = off.saturating_add(entries(d).saturating_mul(ptr));
        }

        // Hint/Name entries: u16 hint + name + NUL, padded to an even size.
        for d in &mut t.dlls {
            for &i in &d.imports {
                match lk.imports[i].name {
                    Some(name) => {
                        d.hint_name_off.push(off);
                        let len = 2u32.saturating_add(name.len() as u32).saturating_add(1);
                        off = off.saturating_add(len.saturating_add(len & 1));
                    }
                    None => d.hint_name_off.push(NO_OFFSET),
                }
            }
        }
        for d in &mut t.dlls {
            d.name_off = off;
            off = off.saturating_add(d.name.len() as u32).saturating_add(1);
        }
        t.size = off;

        // IAT slot offsets per import.
        for d in &t.dlls {
            for (k, &i) in d.imports.iter().enumerate() {
                // `k < imports.len()`, and the IAT layout above fit in u32, so no overflow.
                t.iat_slot[i] = d.iat_off.wrapping_add((k as u32).wrapping_mul(ptr));
            }
        }
        Ok(t)
    }

    /// Fills the `.idata` chunk. `buf` is exactly [`Self::size`] bytes; `rva` is its RVA.
    pub fn write_idata(&self, lk: &Linker, buf: &mut [u8], rva: u32) {
        // RVAs: `rva + off` where both are < SizeOfImage (u32), checked at layout time.
        let at = |off: u32| rva.wrapping_add(off);
        for (k, d) in self.dlls.iter().enumerate() {
            // Import Directory Table entry.
            // Offsets were laid out by `build` to fit in `size`, so `wrapping_*` never wraps.
            // Field offsets are then constants inside a 20-byte sub-slice (no arithmetic).
            let e = self
                .idt_off
                .wrapping_add((k as u32).wrapping_mul(IDT_ENTRY)) as usize;
            let ent = &mut buf[e..][..IDT_ENTRY as usize];
            put_u32(ent, 0, at(d.ilt_off)); // OriginalFirstThunk
            put_u32(ent, 4, 0); // TimeDateStamp (0 = not bound)
            put_u32(ent, 8, 0); // ForwarderChain
            put_u32(ent, 12, at(d.name_off)); // Name
            put_u32(ent, 16, at(d.iat_off)); // FirstThunk

            for (j, &i) in d.imports.iter().enumerate() {
                let imp = &lk.imports[i];
                // Import by ordinal: the top bit of the entry is set.
                let ordinal_flag = 1u64 << (self.ptr_size * 8 - 1);
                let entry: u64 = match d.hint_name_off[j] {
                    NO_OFFSET => ordinal_flag | imp.ordinal_or_hint as u64,
                    hn => {
                        let name = imp.name.unwrap_or_default().as_bytes();
                        let (hint, rest) = buf[hn as usize..].split_at_mut(2);
                        hint.copy_from_slice(&imp.ordinal_or_hint.to_le_bytes());
                        rest[..name.len()].copy_from_slice(name);
                        at(hn) as u64
                    }
                };
                // Before loading, the IAT holds the same values as the ILT.
                let slot = (j as u32).wrapping_mul(self.ptr_size);
                for table in [d.ilt_off, d.iat_off] {
                    let at = table.wrapping_add(slot) as usize;
                    if self.ptr_size == 8 {
                        put_u64(buf, at, entry);
                    } else {
                        // PE32: the ordinal flag is bit 31 and RVAs fit in 32 bits.
                        put_u32(buf, at, entry as u32);
                    }
                }
            }
            let n = d.name_off as usize;
            buf[n..][..d.name.len()].copy_from_slice(d.name.as_bytes());
        }
    }

    /// Fills the thunk chunk (`buf` = [`Self::thunks_size`] bytes at `thunks_rva`)
    /// with one [`Arch::write_import_thunk`] per used code import, e.g. x64
    /// `jmp qword ptr [rip + disp32]` to its IAT slot.
    /// `slot_rva(i)` is the RVA of import `i`'s IAT slot (normal or delay).
    pub fn write_thunks<A: Arch>(
        &self,
        buf: &mut [u8],
        thunks_rva: u32,
        image_base: u64,
        slot_rva: impl Fn(ImportId) -> u32,
    ) {
        fill_code::<A>(buf);
        for (i, &off) in self.thunk_off.iter_enumerated() {
            if off == NO_OFFSET {
                continue;
            }
            // In-chunk offset: the chunk is part of the image (< 2 GiB), no wrap.
            let thunk_rva = thunks_rva.wrapping_add(off);
            let t = &mut buf[off as usize..][..A::THUNK_SIZE as usize];
            A::write_import_thunk(t, thunk_rva, slot_rva(i), image_base);
        }
    }

    /// Base relocation sites in the thunk chunk at `thunks_rva`: one per
    /// thunk on machines whose thunk stores an absolute address (x86
    /// `jmp [slot VA]`), none on x64.
    pub fn thunk_base_reloc_sites<A: Arch>(&self, thunks_rva: u32) -> Vec<(u32, u16)> {
        let Some(at) = A::THUNK_ABS_OFFSET else {
            return Vec::new();
        };
        self.thunk_off
            .iter()
            .filter(|&&off| off != NO_OFFSET)
            // In-image offsets (< 2 GiB): no wrap.
            .map(|&off| {
                let rva = thunks_rva.wrapping_add(off).wrapping_add(at);
                (rva, oxld_coff::consts::base_reloc::HIGHLOW)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::Idx;

    #[test]
    fn table_symbol_names_and_offsets() {
        let dll = |name: &'static str, n: usize, iat_off: u32| DllImports {
            name,
            imports: vec![ImportId::from_usize(0); n],
            ilt_off: 0,
            iat_off,
            name_off: 0,
            hint_name_off: Vec::new(),
        };
        // KERNEL32: 2 imports, IAT at 0 (null entry at 16); ucrtbase: 1
        // import, IAT at 24 (null entry at 32). Directory at 40.
        let t = ImportTables {
            dlls: vec![dll("KERNEL32.dll", 2, 0), dll("ucrtbase.dll", 1, 24)],
            idt_off: 40,
            ptr_size: 8,
            ..ImportTables::default()
        };
        let names: Vec<(String, u32)> = t.table_symbols();
        let expect = [
            ("__IMPORT_DESCRIPTOR_KERNEL32", 40),
            ("KERNEL32_NULL_THUNK_DATA", 16),
            ("__IMPORT_DESCRIPTOR_ucrtbase", 60),
            ("ucrtbase_NULL_THUNK_DATA", 32),
            ("__NULL_IMPORT_DESCRIPTOR", 80),
        ];
        let expect: Vec<(String, u32)> = expect.iter().map(|&(n, o)| (n.to_string(), o)).collect();
        assert_eq!(names, expect);
        assert!(ImportTables::default().table_symbols().is_empty());
    }
}

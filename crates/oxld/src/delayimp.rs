// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Delay-loaded imports (`/DELAYLOAD:x.dll`).
//!
//! # What delay loading is
//!
//! A normal import makes Windows load `x.dll` before the program starts
//! (see [`crate::imports`]). With `/DELAYLOAD:x.dll`, the DLL is loaded only
//! when one of its functions is first called: startup is faster, and the
//! program can run without the DLL as long as it never calls into it.
//!
//! The linker makes this work by pointing every IAT slot of the DLL at a
//! small stub first:
//!
//! ```text
//! call [__imp_f]          ; the program, unchanged
//!   -> __imp_f initially holds the address of the "load thunk" of f:
//! load thunk f:   lea rax, [__imp_f]          ; which slot to fix
//!                 jmp __tailMerge_x_dll
//! tail merge:     save argument registers rcx, rdx, r8, r9, xmm0-3
//!                 rdx = rax; rcx = &delay import descriptor of x.dll
//!                 call __delayLoadHelper2      ; from delayimp.lib:
//!                                              ;   LoadLibrary + GetProcAddress,
//!                                              ;   stores f's address in __imp_f
//!                 restore registers; jmp rax   ; continue into f
//! ```
//!
//! Later calls go straight to `f` through the patched slot.
//!
//! # Tables (the "delay import directory", data directory 13)
//!
//! ```text
//! descriptor (32 bytes per DLL, zero entry terminates), RVA-based (Attributes = 1)
//!   { Attributes, DllNameRVA, ModuleHandleRVA, ImportAddressTableRVA,
//!     ImportNameTableRVA, BoundImportAddressTableRVA = 0,
//!     UnloadInformationTableRVA = 0, TimeDateStamp = 0 }
//! module handle (8 bytes, written by the helper)     } writable: `.data`
//! delay IAT (8 bytes per import + null)              }
//! import name table (like the ILT: hint/name RVAs or ordinals)
//! hint/name entries and the DLL name
//! ```
//!
//! The delay IAT holds absolute addresses (of the load thunks), so each
//! entry needs a base relocation. The tail merge calls a function, so it
//! gets a `.pdata` entry and unwind info, so that a C++ exception (or a
//! crash dump) can unwind through it.
//!
//! The program must link `delayimp.lib`, which defines `__delayLoadHelper2`.
//!
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! The thunk and tail merge code bytes and their unwind info are from LLVM
//! lld (`lld/COFF/DLL.cpp`, Copyright (c) LLVM Project contributors).

use oxld_coff::bytes::{put_u32, put_u64};
use oxld_coff::consts::base_reloc;

use crate::bail;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{ImportId, IndexVec};
use crate::imports::NO_OFFSET;
use crate::resolve::Linker;

/// The helper in `delayimp.lib` that loads the DLL and resolves one import.
pub const HELPER: &str = "__delayLoadHelper2";

/// Size of one delay import descriptor.
const DESC: u32 = 32;
/// Size of one IAT / import name table entry.
const PTR: u32 = 8;

/// Load thunk (x64): `lea rax, [rip + __imp_f]; jmp __tailMerge_<dll>`.
/// The two rel32 operands are at offsets 3 and 8.
const THUNK_CODE: [u8; 12] = [
    0x48, 0x8D, 0x05, 0, 0, 0, 0, // lea rax, [__imp_<FUNCNAME>]
    0xE9, 0, 0, 0, 0, // jmp __tailMerge_<lib>
];
/// Space per load thunk: the code padded to 16 bytes with `int3`.
const THUNK_SLOT: u32 = 16;

/// Tail merge (x64), shared by the thunks of one DLL. rel32 operands: the
/// descriptor at offset 54 (`lea rcx`), the helper at 59 (`call`).
const TAIL_MERGE: [u8; 119] = [
    0x48, 0x89, 0x4C, 0x24, 0x08, // mov    qword ptr [rsp+8], rcx
    0x48, 0x89, 0x54, 0x24, 0x10, // mov    qword ptr [rsp+10h], rdx
    0x4C, 0x89, 0x44, 0x24, 0x18, // mov    qword ptr [rsp+18h], r8
    0x4C, 0x89, 0x4C, 0x24, 0x20, // mov    qword ptr [rsp+20h], r9
    0x48, 0x83, 0xEC, 0x68, // sub    rsp, 68h
    0x66, 0x0F, 0x7F, 0x44, 0x24, 0x20, // movdqa xmmword ptr [rsp+20h], xmm0
    0x66, 0x0F, 0x7F, 0x4C, 0x24, 0x30, // movdqa xmmword ptr [rsp+30h], xmm1
    0x66, 0x0F, 0x7F, 0x54, 0x24, 0x40, // movdqa xmmword ptr [rsp+40h], xmm2
    0x66, 0x0F, 0x7F, 0x5C, 0x24, 0x50, // movdqa xmmword ptr [rsp+50h], xmm3
    0x48, 0x8B, 0xD0, // mov    rdx, rax
    0x48, 0x8D, 0x0D, 0, 0, 0, 0, // lea    rcx, [___DELAY_IMPORT_...]
    0xE8, 0, 0, 0, 0, // call   __delayLoadHelper2
    0x66, 0x0F, 0x6F, 0x44, 0x24, 0x20, // movdqa xmm0, xmmword ptr [rsp+20h]
    0x66, 0x0F, 0x6F, 0x4C, 0x24, 0x30, // movdqa xmm1, xmmword ptr [rsp+30h]
    0x66, 0x0F, 0x6F, 0x54, 0x24, 0x40, // movdqa xmm2, xmmword ptr [rsp+40h]
    0x66, 0x0F, 0x6F, 0x5C, 0x24, 0x50, // movdqa xmm3, xmmword ptr [rsp+50h]
    0x48, 0x8B, 0x4C, 0x24, 0x70, // mov    rcx, qword ptr [rsp+70h]
    0x48, 0x8B, 0x54, 0x24, 0x78, // mov    rdx, qword ptr [rsp+78h]
    0x4C, 0x8B, 0x84, 0x24, 0x80, 0, 0, 0, // mov    r8, qword ptr [rsp+80h]
    0x4C, 0x8B, 0x8C, 0x24, 0x88, 0, 0, 0, // mov    r9, qword ptr [rsp+88h]
    0x48, 0x83, 0xC4, 0x68, // add    rsp, 68h
    0xFF, 0xE0, // jmp    rax
];
/// Space per tail merge: the code padded to a multiple of 16.
const TAIL_SLOT: u32 = 128;

/// Unwind info of the tail merge: a 0x18-byte prolog that allocates 0x68
/// bytes of stack (the register stores into the caller's home area need no
/// unwind code).
const UNWIND_INFO: [u8; 8] = [
    0x01, // Version=1, Flags=UNW_FLAG_NHANDLER
    0x18, // Size of prolog
    0x01, // Count of unwind codes
    0x00, // No frame register
    0x18, 0xC2, // Offset 0x18: UWOP_ALLOC_SMALL(0x68)
    0x00, 0x00, // Padding to align on 32-bits
];

/// Size of one `.pdata` entry (`RUNTIME_FUNCTION`).
pub const PDATA_ENTRY: u32 = 12;

/// The delay-load tables of one DLL; offsets are within the chunk named.
#[derive(Debug)]
pub struct DelayDll {
    pub name: &'static str,
    pub imports: Vec<ImportId>,
    /// Read-only chunk: import name table, hint/name entries (parallel to
    /// `imports`; [`NO_OFFSET`] for ordinals), DLL name.
    int_off: u32,
    hint_name_off: Vec<u32>,
    name_off: u32,
    /// Writable chunk: module handle and IAT.
    handle_off: u32,
    iat_off: u32,
    /// Code chunk: first load thunk; the tail merge follows the thunks.
    code_off: u32,
}

impl DelayDll {
    fn tail_merge_off(&self) -> u32 {
        // Within `code_size`, laid out by `build`: no overflow.
        self.code_off
            .wrapping_add((self.imports.len() as u32).wrapping_mul(THUNK_SLOT))
    }
}

/// All delay-load tables, laid out in three chunks (read-only data,
/// writable data, code) plus `.pdata` entries.
#[derive(Debug, Default)]
pub struct DelayTables {
    pub dlls: Vec<DelayDll>,
    /// Read-only chunk: the descriptors come first (`dir_size` bytes,
    /// including the zero terminator), then the unwind info, then per-DLL
    /// names.
    pub rdata_size: u32,
    pub dir_size: u32,
    unwind_off: u32,
    /// Writable chunk size.
    pub data_size: u32,
    /// Code chunk size.
    pub code_size: u32,
    /// Per import: offset of its IAT slot in the writable chunk, or
    /// [`NO_OFFSET`] if it is not delay-loaded.
    pub slot: IndexVec<ImportId, u32>,
}

impl DelayTables {
    /// Lays out the tables for the `used` imports whose DLL is named by
    /// `/DELAYLOAD` (the caller selects them).
    pub fn build(lk: &Linker, used: &[ImportId]) -> Result<Self> {
        let mut t = Self {
            slot: IndexVec::from_vec(vec![NO_OFFSET; lk.imports.len()]),
            ..Self::default()
        };
        for &i in used {
            let imp = &lk.imports[i];
            match t
                .dlls
                .iter_mut()
                .find(|d| d.name.eq_ignore_ascii_case(imp.dll))
            {
                Some(d) => d.imports.push(i),
                None => t.dlls.push(DelayDll {
                    name: imp.dll,
                    imports: vec![i],
                    int_off: 0,
                    hint_name_off: Vec::new(),
                    name_off: 0,
                    handle_off: 0,
                    iat_off: 0,
                    code_off: 0,
                }),
            }
            // A variable cannot be reached through a load thunk (the program
            // reads it, it does not call it). Same error as link.exe.
            if imp.kind != oxld_coff::import::ImportKind::Code {
                bail!(
                    "LINK",
                    Lnk::DelayLoadData,
                    "cannot delay-load '{}' due to import of data symbol '__imp_{}'; link without /DELAYLOAD:{}",
                    imp.dll,
                    imp.name.unwrap_or_default(),
                    imp.dll
                );
            }
        }
        if t.dlls.is_empty() {
            return Ok(t);
        }

        // Sizes grow with the number of imports (< 2^32 / 16 in any real
        // program); `saturating_*` turns a pathological count into a size
        // that fails layout's bound checks instead of wrapping.
        let entries = |d: &DelayDll| (d.imports.len() as u32).saturating_add(1); // + null
        // Read-only chunk.
        t.dir_size = (t.dlls.len() as u32).saturating_add(1).saturating_mul(DESC);
        let mut off = t.dir_size;
        t.unwind_off = off;
        off = off.saturating_add(UNWIND_INFO.len() as u32);
        for d in &mut t.dlls {
            d.int_off = off;
            off = off.saturating_add(entries(d).saturating_mul(PTR));
        }
        for d in &mut t.dlls {
            for &i in &d.imports {
                match lk.imports[i].name {
                    Some(name) => {
                        d.hint_name_off.push(off);
                        // u16 hint + name + NUL, padded to an even size.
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
        t.rdata_size = off;

        // Writable chunk: handles, then IATs.
        let mut off = 0u32;
        for d in &mut t.dlls {
            d.handle_off = off;
            off = off.saturating_add(PTR);
        }
        for d in &mut t.dlls {
            d.iat_off = off;
            for (k, &i) in d.imports.iter().enumerate() {
                // Within this DLL's IAT, sized above: no overflow.
                t.slot[i] = off.wrapping_add((k as u32).wrapping_mul(PTR));
            }
            off = off.saturating_add(entries(d).saturating_mul(PTR));
        }
        t.data_size = off;

        // Code chunk: per DLL, the load thunks then the tail merge.
        let mut off = 0u32;
        for d in &mut t.dlls {
            d.code_off = off;
            off = off
                .saturating_add((d.imports.len() as u32).saturating_mul(THUNK_SLOT))
                .saturating_add(TAIL_SLOT);
        }
        t.code_size = off;
        Ok(t)
    }

    pub fn is_empty(&self) -> bool {
        self.dlls.is_empty()
    }

    /// Size of the `.pdata` entries (one per tail merge).
    pub fn pdata_size(&self) -> u32 {
        // Fewer DLLs than 2^28: no overflow.
        (self.dlls.len() as u32).wrapping_mul(PDATA_ENTRY)
    }

    /// Fills the read-only chunk (`buf` = [`Self::rdata_size`] bytes at
    /// `rva`). `data_rva` is the writable chunk's RVA.
    pub fn write_rdata(&self, lk: &Linker, buf: &mut [u8], rva: u32, data_rva: u32) {
        // All offsets were laid out by `build` within the chunks, and chunk
        // RVAs are < SizeOfImage (u32): `wrapping_*` never wraps.
        let at = |off: u32| rva.wrapping_add(off);
        buf.fill(0);
        let u = self.unwind_off as usize;
        buf[u..u + UNWIND_INFO.len()].copy_from_slice(&UNWIND_INFO);
        for (k, d) in self.dlls.iter().enumerate() {
            let e = (k as u32).wrapping_mul(DESC) as usize;
            let desc = &mut buf[e..][..DESC as usize];
            put_u32(desc, 0, 1); // Attributes: RVA-based
            put_u32(desc, 4, at(d.name_off)); // DllNameRVA
            put_u32(desc, 8, data_rva.wrapping_add(d.handle_off)); // ModuleHandleRVA
            put_u32(desc, 12, data_rva.wrapping_add(d.iat_off)); // ImportAddressTableRVA
            put_u32(desc, 16, at(d.int_off)); // ImportNameTableRVA
            // Bound IAT, unload information table, time stamp: 0 (none).
            for (j, &i) in d.imports.iter().enumerate() {
                let imp = &lk.imports[i];
                let entry: u64 = match d.hint_name_off[j] {
                    NO_OFFSET => (1u64 << 63) | u64::from(imp.ordinal_or_hint),
                    hn => {
                        let name = imp.name.unwrap_or_default().as_bytes();
                        let (hint, rest) = buf[hn as usize..].split_at_mut(2);
                        hint.copy_from_slice(&imp.ordinal_or_hint.to_le_bytes());
                        rest[..name.len()].copy_from_slice(name);
                        u64::from(at(hn))
                    }
                };
                let slot = d.int_off.wrapping_add((j as u32).wrapping_mul(PTR));
                put_u64(buf, slot as usize, entry);
            }
            let n = d.name_off as usize;
            buf[n..][..d.name.len()].copy_from_slice(d.name.as_bytes());
        }
    }

    /// Offsets of all load thunks within the code chunk.
    pub fn load_thunk_offsets(&self) -> impl Iterator<Item = u32> + '_ {
        self.dlls.iter().flat_map(|d| {
            // In-image offsets (see `write_rdata`).
            (0..d.imports.len() as u32).map(|k| d.code_off.wrapping_add(k.wrapping_mul(THUNK_SLOT)))
        })
    }

    /// Fills the writable chunk: module handles 0, and each IAT slot the
    /// absolute address of its load thunk (code chunk at `code_rva`).
    pub fn write_data(&self, buf: &mut [u8], code_rva: u32, image_base: u64) {
        buf.fill(0);
        for d in &self.dlls {
            for (k, &i) in d.imports.iter().enumerate() {
                // In-image offsets (see `write_rdata`).
                let thunk = code_rva
                    .wrapping_add(d.code_off)
                    .wrapping_add((k as u32).wrapping_mul(THUNK_SLOT));
                put_u64(
                    buf,
                    self.slot[i] as usize,
                    image_base.wrapping_add(u64::from(thunk)),
                );
            }
        }
    }

    /// Fills the code chunk (at `rva`): load thunks and tail merges.
    /// `helper_rva` is the address of [`HELPER`].
    pub fn write_code(
        &self,
        buf: &mut [u8],
        rva: u32,
        rdata_rva: u32,
        data_rva: u32,
        helper_rva: u32,
    ) {
        buf.fill(0xCC); // int3 padding
        // rel32 from the end of an instruction (`next`) to `target`.
        // Two's complement: wrapping is the intended encoding.
        let rel = |target: u32, next: u32| target.wrapping_sub(next);
        for (k, d) in self.dlls.iter().enumerate() {
            let tm = d.tail_merge_off();
            let tm_rva = rva.wrapping_add(tm);
            for (j, &i) in d.imports.iter().enumerate() {
                let off = d.code_off.wrapping_add((j as u32).wrapping_mul(THUNK_SLOT));
                let t_rva = rva.wrapping_add(off);
                let code = &mut buf[off as usize..][..THUNK_CODE.len()];
                code.copy_from_slice(&THUNK_CODE);
                let slot_rva = data_rva.wrapping_add(self.slot[i]);
                put_u32(code, 3, rel(slot_rva, t_rva.wrapping_add(7)));
                put_u32(code, 8, rel(tm_rva, t_rva.wrapping_add(12)));
            }
            let code = &mut buf[tm as usize..][..TAIL_MERGE.len()];
            code.copy_from_slice(&TAIL_MERGE);
            let desc_rva = rdata_rva.wrapping_add((k as u32).wrapping_mul(DESC));
            put_u32(code, 54, rel(desc_rva, tm_rva.wrapping_add(58)));
            put_u32(code, 59, rel(helper_rva, tm_rva.wrapping_add(63)));
        }
    }

    /// Fills the `.pdata` entries: { start, end, unwind info } of each tail merge.
    pub fn write_pdata(&self, buf: &mut [u8], code_rva: u32, rdata_rva: u32) {
        for (k, d) in self.dlls.iter().enumerate() {
            let start = code_rva.wrapping_add(d.tail_merge_off());
            let e =
                &mut buf[(k as u32).wrapping_mul(PDATA_ENTRY) as usize..][..PDATA_ENTRY as usize];
            put_u32(e, 0, start);
            put_u32(e, 4, start.wrapping_add(TAIL_MERGE.len() as u32));
            put_u32(e, 8, rdata_rva.wrapping_add(self.unwind_off));
        }
    }

    /// Base relocation sites: every non-null delay IAT entry holds an
    /// absolute address.
    pub fn base_reloc_sites(&self, data_rva: u32) -> Vec<(u32, u16)> {
        self.slot
            .iter()
            .filter(|&&s| s != NO_OFFSET)
            .map(|&s| (data_rva.wrapping_add(s), base_reloc::DIR64))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_templates_match_their_operand_offsets() {
        // The rel32 placeholders are where the writer patches them.
        assert_eq!(&THUNK_CODE[3..7], &[0; 4]);
        assert_eq!(THUNK_CODE[7], 0xE9); // jmp rel32
        assert_eq!(&TAIL_MERGE[51..54], &[0x48, 0x8D, 0x0D]); // lea rcx, [rip+rel32]
        assert_eq!(TAIL_MERGE[58], 0xE8); // call rel32
        assert_eq!(&TAIL_MERGE[117..], &[0xFF, 0xE0]); // jmp rax
        assert!(TAIL_SLOT as usize >= TAIL_MERGE.len() && TAIL_SLOT.is_multiple_of(16));
        // The prolog (unwind info byte 1) ends right after `sub rsp, 68h`.
        assert_eq!(&TAIL_MERGE[20..24], &[0x48, 0x83, 0xEC, 0x68]);
        assert_eq!(UNWIND_INFO[1], 24);
    }
}

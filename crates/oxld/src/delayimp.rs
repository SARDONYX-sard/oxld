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
//! The program must link `delayimp.lib`, which defines `__delayLoadHelper2`
//! (`___delayLoadHelper2@8` on x86).
//!
//! # x86
//!
//! Same tables with 4-byte entries. The stubs pass the arguments on the
//! stack and use absolute addresses (no RIP-relative addressing), each of
//! which needs a base relocation; x86 has no `.pdata`:
//!
//! ```text
//! load thunk f:   mov eax, offset __imp_f
//!                 jmp __tailMerge_x_dll
//! tail merge:     push ecx; push edx               ; save argument registers
//!                 push eax                         ; the slot
//!                 push offset <descriptor of x.dll>
//!                 call ___delayLoadHelper2@8       ; stdcall: pops both arguments
//!                 pop edx; pop ecx; jmp eax
//! ```
//!
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! The thunk and tail merge code bytes and their unwind info are from LLVM
//! lld (`lld/COFF/DLL.cpp`, Copyright (c) LLVM Project contributors).

use oxld_coff::bytes::{put_u32, put_u64};
use oxld_coff::consts::{Machine, base_reloc};

use crate::bail;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{ImportId, IndexVec};
use crate::imports::NO_OFFSET;
use crate::resolve::Linker;

/// The helper in `delayimp.lib` that loads the DLL and resolves one import.
/// e.g. x64 `__delayLoadHelper2`; x86 `___delayLoadHelper2@8` (a stdcall
/// function with two pointer arguments).
pub fn helper(machine: Machine) -> &'static str {
    match machine {
        Machine::I386 => "___delayLoadHelper2@8",
        _ => "__delayLoadHelper2",
    }
}

/// Size of one delay import descriptor.
const DESC: u32 = 32;

/// The load thunk and tail merge of one machine, as code templates plus the
/// operands the linker fills in.
#[derive(Debug)]
pub struct DelayCode {
    thunk: &'static [u8],
    /// Space per load thunk: the code padded with `int3`.
    thunk_slot: u32,
    thunk_fixups: &'static [Fixup],
    tail_merge: &'static [u8],
    /// Space per tail merge: the code padded to a multiple of 16.
    tail_slot: u32,
    tail_fixups: &'static [Fixup],
    /// Unwind info of the tail merge, for its `.pdata` entry (x64 only).
    unwind: Option<&'static [u8]>,
}

/// One 4-byte operand of a stub.
#[derive(Debug)]
struct Fixup {
    /// Offset in the stub.
    at: u32,
    kind: FixupKind,
    target: FixupTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixupKind {
    /// `target - (P + 4)`: a jump, call, or RIP-relative address.
    Rel32,
    /// The target's VA (`ImageBase + RVA`): needs a `HIGHLOW` base relocation.
    Abs32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixupTarget {
    /// The import's delay IAT slot (load thunk only).
    Slot,
    /// The DLL's tail merge (load thunk only).
    TailMerge,
    /// The DLL's delay import descriptor (tail merge only).
    Descriptor,
    /// [`helper`] (tail merge only).
    Helper,
}

/// x64 stubs.
pub const X64_CODE: DelayCode = DelayCode {
    thunk: &X64_THUNK,
    thunk_slot: 16,
    thunk_fixups: &[
        Fixup {
            at: 3,
            kind: FixupKind::Rel32,
            target: FixupTarget::Slot,
        },
        Fixup {
            at: 8,
            kind: FixupKind::Rel32,
            target: FixupTarget::TailMerge,
        },
    ],
    tail_merge: &X64_TAIL_MERGE,
    tail_slot: 128,
    tail_fixups: &[
        Fixup {
            at: 54,
            kind: FixupKind::Rel32,
            target: FixupTarget::Descriptor,
        },
        Fixup {
            at: 59,
            kind: FixupKind::Rel32,
            target: FixupTarget::Helper,
        },
    ],
    unwind: Some(&X64_UNWIND_INFO),
};

/// x86 stubs.
pub const X86_CODE: DelayCode = DelayCode {
    thunk: &X86_THUNK,
    thunk_slot: 16,
    thunk_fixups: &[
        Fixup {
            at: 1,
            kind: FixupKind::Abs32,
            target: FixupTarget::Slot,
        },
        Fixup {
            at: 6,
            kind: FixupKind::Rel32,
            target: FixupTarget::TailMerge,
        },
    ],
    tail_merge: &X86_TAIL_MERGE,
    tail_slot: 32,
    tail_fixups: &[
        Fixup {
            at: 4,
            kind: FixupKind::Abs32,
            target: FixupTarget::Descriptor,
        },
        Fixup {
            at: 9,
            kind: FixupKind::Rel32,
            target: FixupTarget::Helper,
        },
    ],
    unwind: None,
};

/// Load thunk (x64): `lea rax, [rip + __imp_f]; jmp __tailMerge_<dll>`.
const X64_THUNK: [u8; 12] = [
    0x48, 0x8D, 0x05, 0, 0, 0, 0, // lea rax, [__imp_<FUNCNAME>]
    0xE9, 0, 0, 0, 0, // jmp __tailMerge_<lib>
];

/// Load thunk (x86): `mov eax, offset __imp_f; jmp __tailMerge_<dll>`.
const X86_THUNK: [u8; 10] = [
    0xB8, 0, 0, 0, 0, // mov   eax, offset ___imp__<FUNCNAME>
    0xE9, 0, 0, 0, 0, // jmp   __tailMerge_<lib>
];

/// Tail merge (x86).
const X86_TAIL_MERGE: [u8; 17] = [
    0x51, // push  ecx
    0x52, // push  edx
    0x50, // push  eax
    0x68, 0, 0, 0, 0, // push  offset ___DELAY_IMPORT_DESCRIPTOR_<DLLNAME>_dll
    0xE8, 0, 0, 0, 0,    // call  ___delayLoadHelper2@8
    0x5A, // pop   edx
    0x59, // pop   ecx
    0xFF, 0xE0, // jmp   eax
];

/// Tail merge (x64), shared by the thunks of one DLL.
const X64_TAIL_MERGE: [u8; 119] = [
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
/// Unwind info of the x64 tail merge: a 0x18-byte prolog that allocates 0x68
/// bytes of stack (the register stores into the caller's home area need no
/// unwind code).
const X64_UNWIND_INFO: [u8; 8] = [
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

/// All delay-load tables, laid out in three chunks (read-only data,
/// writable data, code) plus `.pdata` entries.
#[derive(Debug)]
pub struct DelayTables {
    /// The stubs of the target machine.
    code: &'static DelayCode,
    /// Size of one IAT / import name table entry (and module handle).
    ptr: u32,
    pub dlls: Vec<DelayDll>,
    /// Read-only chunk: the descriptors come first (`dir_size` bytes,
    /// including the zero terminator), then the unwind info, then per-DLL
    /// names.
    pub rdata_size: u32,
    pub dir_size: u32,
    unwind_off: u32,
    /// IAT chunk size (writable).
    pub data_size: u32,
    /// Module handle chunk size (writable).
    pub handles_size: u32,
    /// Code chunk size.
    pub code_size: u32,
    /// Per import: offset of its IAT slot in the writable chunk, or
    /// [`NO_OFFSET`] if it is not delay-loaded.
    pub slot: IndexVec<ImportId, u32>,
}

impl Default for DelayTables {
    fn default() -> Self {
        Self {
            code: &X64_CODE,
            ptr: 8,
            dlls: Vec::new(),
            rdata_size: 0,
            dir_size: 0,
            unwind_off: 0,
            data_size: 0,
            handles_size: 0,
            code_size: 0,
            slot: IndexVec::default(),
        }
    }
}

impl DelayTables {
    /// Lays out the tables for the `used` imports whose DLL is named by
    /// `/DELAYLOAD` (the caller selects them), for stubs `code` and
    /// `ptr`-byte table entries.
    pub fn build(
        lk: &Linker,
        used: &[ImportId],
        code: &'static DelayCode,
        ptr: u32,
    ) -> Result<Self> {
        let mut t = Self {
            code,
            ptr,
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
        off = off.saturating_add(code.unwind.map_or(0, |u| u.len() as u32));
        for d in &mut t.dlls {
            d.int_off = off;
            off = off.saturating_add(entries(d).saturating_mul(ptr));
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

        // Writable chunks: the module handles, and the IATs.
        let mut off = 0u32;
        for d in &mut t.dlls {
            d.handle_off = off;
            off = off.saturating_add(ptr);
        }
        t.handles_size = off;
        let mut off = 0u32;
        for d in &mut t.dlls {
            d.iat_off = off;
            for (k, &i) in d.imports.iter().enumerate() {
                // Within this DLL's IAT, sized above: no overflow.
                t.slot[i] = off.wrapping_add((k as u32).wrapping_mul(ptr));
            }
            off = off.saturating_add(entries(d).saturating_mul(ptr));
        }
        t.data_size = off;

        // Code chunk: per DLL, the load thunks then the tail merge.
        let mut off = 0u32;
        for d in &mut t.dlls {
            d.code_off = off;
            off = off
                .saturating_add((d.imports.len() as u32).saturating_mul(code.thunk_slot))
                .saturating_add(code.tail_slot);
        }
        t.code_size = off;
        Ok(t)
    }

    pub fn is_empty(&self) -> bool {
        self.dlls.is_empty()
    }

    /// Size of the `.pdata` entries (one per tail merge; none on x86).
    pub fn pdata_size(&self) -> u32 {
        if self.code.unwind.is_none() {
            return 0;
        }
        // Fewer DLLs than 2^28: no overflow.
        (self.dlls.len() as u32).wrapping_mul(PDATA_ENTRY)
    }

    /// Offset of the `k`-th load thunk of `d` in the code chunk.
    fn thunk_off(&self, d: &DelayDll, k: usize) -> u32 {
        // Within `code_size`, laid out by `build`: no overflow.
        d.code_off
            .wrapping_add((k as u32).wrapping_mul(self.code.thunk_slot))
    }

    /// Offset of the tail merge of `d` in the code chunk (after its thunks).
    fn tail_merge_off(&self, d: &DelayDll) -> u32 {
        self.thunk_off(d, d.imports.len())
    }

    /// Writes an entry of `self.ptr` bytes.
    fn put_ptr(&self, buf: &mut [u8], off: u32, v: u64) {
        if self.ptr == 8 {
            put_u64(buf, off as usize, v);
        } else {
            // PE32: addresses and ordinal entries fit in 32 bits.
            put_u32(buf, off as usize, v as u32);
        }
    }

    /// Fills the read-only chunk (`buf` = [`Self::rdata_size`] bytes at
    /// `rva`). `data_rva` and `handles_rva` are the IAT and module handle
    /// chunks' RVAs.
    pub fn write_rdata(
        &self,
        lk: &Linker,
        buf: &mut [u8],
        rva: u32,
        data_rva: u32,
        handles_rva: u32,
    ) {
        // All offsets were laid out by `build` within the chunks, and chunk
        // RVAs are < SizeOfImage (u32): `wrapping_*` never wraps.
        let at = |off: u32| rva.wrapping_add(off);
        buf.fill(0);
        if let Some(unwind) = self.code.unwind {
            let u = self.unwind_off as usize;
            buf[u..u + unwind.len()].copy_from_slice(unwind);
        }
        // The "import by ordinal" flag is the entry's top bit.
        let ordinal_flag = 1u64 << (self.ptr * 8 - 1);
        for (k, d) in self.dlls.iter().enumerate() {
            let e = (k as u32).wrapping_mul(DESC) as usize;
            let desc = &mut buf[e..][..DESC as usize];
            put_u32(desc, 0, 1); // Attributes: RVA-based
            put_u32(desc, 4, at(d.name_off)); // DllNameRVA
            put_u32(desc, 8, handles_rva.wrapping_add(d.handle_off)); // ModuleHandleRVA
            put_u32(desc, 12, data_rva.wrapping_add(d.iat_off)); // ImportAddressTableRVA
            put_u32(desc, 16, at(d.int_off)); // ImportNameTableRVA
            // Bound IAT, unload information table, time stamp: 0 (none).
            for (j, &i) in d.imports.iter().enumerate() {
                let imp = &lk.imports[i];
                let entry: u64 = match d.hint_name_off[j] {
                    NO_OFFSET => ordinal_flag | u64::from(imp.ordinal_or_hint),
                    hn => {
                        let name = imp.name.unwrap_or_default().as_bytes();
                        let (hint, rest) = buf[hn as usize..].split_at_mut(2);
                        hint.copy_from_slice(&imp.ordinal_or_hint.to_le_bytes());
                        rest[..name.len()].copy_from_slice(name);
                        u64::from(at(hn))
                    }
                };
                let slot = d.int_off.wrapping_add((j as u32).wrapping_mul(self.ptr));
                self.put_ptr(buf, slot, entry);
            }
            let n = d.name_off as usize;
            buf[n..][..d.name.len()].copy_from_slice(d.name.as_bytes());
        }
    }

    /// Offsets of all load thunks within the code chunk.
    pub fn load_thunk_offsets(&self) -> impl Iterator<Item = u32> + '_ {
        self.dlls
            .iter()
            .flat_map(move |d| (0..d.imports.len()).map(move |k| self.thunk_off(d, k)))
    }

    /// Fills the IAT chunk: each slot holds the absolute address of its
    /// load thunk (code chunk at `code_rva`).
    pub fn write_data(&self, buf: &mut [u8], code_rva: u32, image_base: u64) {
        buf.fill(0);
        for d in &self.dlls {
            for (k, &i) in d.imports.iter().enumerate() {
                // In-image offsets (see `write_rdata`).
                let thunk = code_rva.wrapping_add(self.thunk_off(d, k));
                let va = image_base.wrapping_add(u64::from(thunk));
                self.put_ptr(buf, self.slot[i], va);
            }
        }
    }

    /// Fills the code chunk (at `rva`): load thunks and tail merges.
    /// `helper_rva` is the address of [`helper`].
    pub fn write_code(
        &self,
        buf: &mut [u8],
        rva: u32,
        rdata_rva: u32,
        data_rva: u32,
        helper_rva: u32,
        image_base: u64,
    ) {
        buf.fill(0xCC); // int3 padding
        let code = self.code;
        for (k, d) in self.dlls.iter().enumerate() {
            let tm = self.tail_merge_off(d);
            let tm_rva = rva.wrapping_add(tm);
            let desc_rva = rdata_rva.wrapping_add((k as u32).wrapping_mul(DESC));
            for (j, &i) in d.imports.iter().enumerate() {
                let off = self.thunk_off(d, j);
                let slot_rva = data_rva.wrapping_add(self.slot[i]);
                let targets = |t: FixupTarget| match t {
                    FixupTarget::Slot => slot_rva,
                    FixupTarget::TailMerge => tm_rva,
                    _ => unreachable!("not used by load thunks"),
                };
                let out = &mut buf[off as usize..][..code.thunk.len()];
                patch(
                    out,
                    code.thunk,
                    code.thunk_fixups,
                    rva.wrapping_add(off),
                    image_base,
                    targets,
                );
            }
            let targets = |t: FixupTarget| match t {
                FixupTarget::Descriptor => desc_rva,
                FixupTarget::Helper => helper_rva,
                _ => unreachable!("not used by tail merges"),
            };
            let out = &mut buf[tm as usize..][..code.tail_merge.len()];
            patch(
                out,
                code.tail_merge,
                code.tail_fixups,
                tm_rva,
                image_base,
                targets,
            );
        }
    }

    /// Fills the `.pdata` entries: { start, end, unwind info } of each tail merge.
    pub fn write_pdata(&self, buf: &mut [u8], code_rva: u32, rdata_rva: u32) {
        let Some(_) = self.code.unwind else {
            return; // no `.pdata` (x86)
        };
        for (k, d) in self.dlls.iter().enumerate() {
            let start = code_rva.wrapping_add(self.tail_merge_off(d));
            let e =
                &mut buf[(k as u32).wrapping_mul(PDATA_ENTRY) as usize..][..PDATA_ENTRY as usize];
            put_u32(e, 0, start);
            put_u32(e, 4, start.wrapping_add(self.code.tail_merge.len() as u32));
            put_u32(e, 8, rdata_rva.wrapping_add(self.unwind_off));
        }
    }

    /// Base relocation sites: every non-null delay IAT entry holds an
    /// absolute address, and so does each `Abs32` stub operand (x86).
    pub fn base_reloc_sites(&self, data_rva: u32, code_rva: u32) -> Vec<(u32, u16)> {
        let slot_type = if self.ptr == 8 {
            base_reloc::DIR64
        } else {
            base_reloc::HIGHLOW
        };
        let mut sites: Vec<(u32, u16)> = self
            .slot
            .iter()
            .filter(|&&s| s != NO_OFFSET)
            .map(|&s| (data_rva.wrapping_add(s), slot_type))
            .collect();
        let abs = |fixups: &'static [Fixup]| {
            fixups
                .iter()
                .filter(|f| f.kind == FixupKind::Abs32)
                .map(|f| f.at)
        };
        for d in &self.dlls {
            for k in 0..d.imports.len() {
                let base = code_rva.wrapping_add(self.thunk_off(d, k));
                sites.extend(
                    abs(self.code.thunk_fixups)
                        .map(|at| (base.wrapping_add(at), base_reloc::HIGHLOW)),
                );
            }
            let base = code_rva.wrapping_add(self.tail_merge_off(d));
            sites.extend(
                abs(self.code.tail_fixups).map(|at| (base.wrapping_add(at), base_reloc::HIGHLOW)),
            );
        }
        sites
    }
}

/// Copies the stub `template` into `out` (at `rva`) and fills its operands;
/// `target` gives the RVA of each [`FixupTarget`].
fn patch(
    out: &mut [u8],
    template: &[u8],
    fixups: &[Fixup],
    rva: u32,
    image_base: u64,
    target: impl Fn(FixupTarget) -> u32,
) {
    out.copy_from_slice(template);
    for f in fixups {
        let t = target(f.target);
        // RVA/VA arithmetic in a < 4 GiB image: wrapping is two's complement
        // encoding for rel32, and a PE32 VA fits in u32.
        let v = match f.kind {
            FixupKind::Rel32 => t.wrapping_sub(rva.wrapping_add(f.at).wrapping_add(4)),
            FixupKind::Abs32 => (image_base as u32).wrapping_add(t),
        };
        put_u32(out, f.at as usize, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_templates_match_their_operand_offsets() {
        for code in [&X64_CODE, &X86_CODE] {
            // Every operand is a zeroed placeholder inside its stub.
            for (stub, fixups) in [
                (code.thunk, code.thunk_fixups),
                (code.tail_merge, code.tail_fixups),
            ] {
                for f in fixups {
                    assert_eq!(&stub[f.at as usize..][..4], &[0; 4], "{code:?}");
                }
            }
            assert!(code.thunk_slot as usize >= code.thunk.len());
            assert!(
                code.tail_slot as usize >= code.tail_merge.len()
                    && code.tail_slot.is_multiple_of(16)
            );
        }
        // x64: `jmp rel32`, `lea rcx, [rip+rel32]`, `call rel32`, `jmp rax`.
        assert_eq!(X64_THUNK[7], 0xE9);
        assert_eq!(&X64_TAIL_MERGE[51..54], &[0x48, 0x8D, 0x0D]);
        assert_eq!(X64_TAIL_MERGE[58], 0xE8);
        assert_eq!(&X64_TAIL_MERGE[117..], &[0xFF, 0xE0]);
        // The prolog (unwind info byte 1) ends right after `sub rsp, 68h`.
        assert_eq!(&X64_TAIL_MERGE[20..24], &[0x48, 0x83, 0xEC, 0x68]);
        assert_eq!(X64_UNWIND_INFO[1], 24);
        // x86: `mov eax, imm32`, `push imm32`, `call rel32`.
        assert_eq!((X86_THUNK[0], X86_THUNK[5]), (0xB8, 0xE9));
        assert_eq!((X86_TAIL_MERGE[3], X86_TAIL_MERGE[8]), (0x68, 0xE8));
    }

    #[test]
    fn x86_stub_operands() {
        // Thunk at RVA 0x1000, slot at 0x3000, tail merge at 0x1010, base 0x400000.
        let mut out = [0u8; 10];
        let target = |t: FixupTarget| match t {
            FixupTarget::Slot => 0x3000,
            _ => 0x1010,
        };
        patch(
            &mut out,
            &X86_THUNK,
            X86_CODE.thunk_fixups,
            0x1000,
            0x40_0000,
            target,
        );
        // mov eax, 0x403000; jmp +6 (0x1010 - 0x100a).
        assert_eq!(out, [0xB8, 0x00, 0x30, 0x40, 0x00, 0xE9, 6, 0, 0, 0]);
    }
}

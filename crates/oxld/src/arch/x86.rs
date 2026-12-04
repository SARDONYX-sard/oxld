// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! x86 (i386): relocations and the import thunk.
//!
//! Differences from x64 that matter to the linker:
//! - Images are PE32: pointers, IAT entries and `ImageBase` are 32 bits.
//! - There is no RIP-relative addressing. Code reaches globals through their
//!   absolute address, e.g. `mov eax, [0x00403000]` = `A1 00 30 40 00`, so
//!   most relocations are `DIR32` and each one needs a base relocation
//!   (`HIGHLOW`) in case the image is loaded elsewhere.
//! - C symbol names carry a `_` prefix (see [`super::c_symbol`]).

use oxld_coff::bytes::put_u32;
use oxld_coff::consts::{Machine, base_reloc, i386};

use crate::delayimp::DelayCode;

use super::{Arch, RelocError, RelocInput, rd32};

/// x86 (i386), machine type `0x14c`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct X86;

impl Arch for X86 {
    const MACHINE: Machine = Machine::I386;
    const CODE_PAD: &'static [u8] = &[0xcc]; // int3
    /// `FF 25 <abs32>` (6 bytes), padded to 8 with `int3`.
    const THUNK_SIZE: u32 = 8;
    /// The VA of the IAT slot after `FF 25`.
    const THUNK_ABS_OFFSET: Option<u32> = Some(2);
    const PTR_SIZE: u32 = 4;
    /// The traditional Win32 defaults (link.exe uses them too).
    const DEFAULT_BASE_EXE: u64 = 0x40_0000;
    const DEFAULT_BASE_DLL: u64 = 0x1000_0000;
    const DELAY_CODE: &'static DelayCode = &crate::delayimp::X86_CODE;

    fn reloc_width(kind: u16) -> Option<usize> {
        match kind {
            i386::ABSOLUTE => None,
            i386::SECTION => Some(2),
            i386::SECREL7 => Some(1),
            _ => Some(4),
        }
    }

    /// Applies one i386 relocation to `place` (its current contents are the
    /// addend `A`).
    ///
    /// e.g. `mov eax, [g]` (`A1` + 4 bytes) with `g` at S = 0x00403010, A = 0:
    /// `DIR32 = S + A = 0x00403010`, stored as `10 30 40 00`.
    fn apply_reloc(r: &RelocInput, place: &mut [u8]) -> Result<(), RelocError> {
        match r.kind {
            i386::ABSOLUTE => {}
            // S + A, modulo 2^32: the addend may be "negative" (e.g.
            // `0xFFFFFFFC` = -4 for `&array[-1]`). The image is below 4 GiB,
            // so `S` fits in u32; check anyway.
            i386::DIR32 => {
                let s = u32::try_from(r.s).map_err(|_| RelocError::Addr32OutOfRange(r.s))?;
                place.copy_from_slice(&s.wrapping_add(rd32(place)).to_le_bytes());
            }
            // S + A - B. wrapping: RVA arithmetic is modulo 2^32.
            i386::DIR32NB => {
                let rva = r.s.wrapping_sub(r.image_base) as u32;
                place.copy_from_slice(&rva.wrapping_add(rd32(place)).to_le_bytes());
            }
            // S + A - (P + 4). The address space is 32 bits, so every result
            // is reachable: two's-complement `wrapping` arithmetic on u32.
            i386::REL32 => {
                let v = (r.s as u32)
                    .wrapping_add(rd32(place))
                    .wrapping_sub((r.p as u32).wrapping_add(4));
                place.copy_from_slice(&v.to_le_bytes());
            }
            i386::SECTION => place.copy_from_slice(&r.section_index().to_le_bytes()),
            i386::SECREL => {
                let v = r.section_offset().wrapping_add(rd32(place));
                place.copy_from_slice(&v.to_le_bytes());
            }
            // Low 7 bits of the section offset, keeping the top bit of the byte.
            i386::SECREL7 => {
                let v = (r.section_offset() as u8).wrapping_add(place[0] & 0x7f);
                place[0] = (place[0] & 0x80) | (v & 0x7f);
            }
            k => return Err(RelocError::Unsupported(k)),
        }
        Ok(())
    }

    /// x86 has no `.pdata`: exceptions use stack-based SEH frames instead.
    fn sort_pdata(_data: &mut [u8]) {}

    fn base_reloc_type(kind: u16) -> Option<u16> {
        match kind {
            i386::DIR32 => Some(base_reloc::HIGHLOW),
            _ => None,
        }
    }

    /// `FF 25 <abs32>` = `jmp dword ptr [slot VA]`. The VA depends on the
    /// load address, so the thunk needs a base relocation at
    /// [`Self::THUNK_ABS_OFFSET`].
    fn write_import_thunk(out: &mut [u8], _thunk_rva: u32, slot_rva: u32, image_base: u64) {
        // The image is below 4 GiB (PE32): base + RVA fits in u32.
        let slot_va = (image_base as u32).wrapping_add(slot_rva);
        out[0] = 0xff;
        out[1] = 0x25;
        put_u32(out, 2, slot_va);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::Addr;

    const BASE: u64 = 0x40_0000;

    fn input(kind: u16, s: u64, p: u64) -> RelocInput {
        RelocInput {
            kind,
            s,
            p,
            image_base: BASE,
            target: Addr::Rva(s.wrapping_sub(BASE) as u32),
            target_section: Some((2, 0x2000)),
            num_sections: 4,
        }
    }

    fn apply(r: &RelocInput, init: &[u8]) -> Result<Vec<u8>, RelocError> {
        let mut place = init.to_vec();
        X86::apply_reloc(r, &mut place).map(|()| place)
    }

    #[test]
    fn x86_relocations() {
        // DIR32: S + A.
        let r = input(i386::DIR32, 0x40_3010, 0x40_1001);
        assert_eq!(
            apply(&r, &[4, 0, 0, 0]).unwrap(),
            0x40_3014u32.to_le_bytes()
        );
        // A negative addend wraps within 32 bits.
        let neg4 = (-4i32).to_le_bytes();
        assert_eq!(apply(&r, &neg4).unwrap(), 0x40_300cu32.to_le_bytes());
        // DIR32NB: S + A - B.
        let r = input(i386::DIR32NB, 0x40_3010, 0x40_1001);
        assert_eq!(apply(&r, &[0; 4]).unwrap(), 0x3010u32.to_le_bytes());
        // REL32: call at 0x401000 (field at 0x401001) to 0x401100:
        // 0x401100 - 0x401005 = 0xFB. Backwards works too.
        let r = input(i386::REL32, 0x40_1100, 0x40_1001);
        assert_eq!(apply(&r, &[0; 4]).unwrap(), 0xfbu32.to_le_bytes());
        let r = input(i386::REL32, 0x40_1000, 0x40_1101);
        assert_eq!(apply(&r, &[0; 4]).unwrap(), (-0x105i32).to_le_bytes());
        // SECREL: offset from the section start (0x2000).
        let r = input(i386::SECREL, 0x40_2010, 0x40_1001);
        assert_eq!(apply(&r, &[0; 4]).unwrap(), 0x10u32.to_le_bytes());
        assert_eq!(X86::base_reloc_type(i386::DIR32), Some(base_reloc::HIGHLOW));
        assert_eq!(X86::base_reloc_type(i386::REL32), None);
    }

    #[test]
    fn x86_import_thunk() {
        let mut t = [0xcc; 8];
        // Slot at RVA 0x3000 in an image at 0x400000: `jmp [0x403000]`.
        X86::write_import_thunk(&mut t, 0x1000, 0x3000, BASE);
        assert_eq!(t, [0xff, 0x25, 0x00, 0x30, 0x40, 0x00, 0xcc, 0xcc]);
    }
}

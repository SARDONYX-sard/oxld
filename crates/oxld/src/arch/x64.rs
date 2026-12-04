// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! x64 (AMD64): relocations and the import thunk.

use oxld_coff::bytes::put_u32;
use oxld_coff::consts::{Machine, amd64, base_reloc};

use crate::delayimp::DelayCode;

use super::{Arch, RelocError, RelocInput, rd32};

/// x64 (AMD64), machine type `0x8664`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct X64;

impl Arch for X64 {
    const MACHINE: Machine = Machine::Amd64;
    const CODE_PAD: &'static [u8] = &[0xcc]; // int3
    /// `FF 25 <disp32>` (6 bytes), padded to 8 with `int3`.
    const THUNK_SIZE: u32 = 8;
    /// The thunk is RIP-relative: nothing to relocate.
    const THUNK_ABS_OFFSET: Option<u32> = None;
    const PTR_SIZE: u32 = 8;
    /// Above 4 GiB, so that code assuming 32-bit pointers fails early.
    const DEFAULT_BASE_EXE: u64 = 0x1_4000_0000;
    const DEFAULT_BASE_DLL: u64 = 0x1_8000_0000;
    const DELAY_CODE: &'static DelayCode = &crate::delayimp::X64_CODE;

    fn reloc_width(kind: u16) -> Option<usize> {
        match kind {
            amd64::ABSOLUTE => None,
            amd64::ADDR64 => Some(8),
            amd64::SECTION => Some(2),
            _ => Some(4),
        }
    }

    /// Applies one AMD64 relocation to `place`.
    ///
    /// `place` must be exactly the relocation's width: 8 bytes for `ADDR64`, 2 for
    /// `SECTION`, 4 otherwise. Its current contents are the addend `A` (COFF uses
    /// implicit addends stored in the section data).
    ///
    /// e.g. `call foo` at P = 0x140001000 (`E8` + 4 bytes, so the field is at
    /// 0x140001001) to foo at S = 0x140001100 with A = 0:
    /// `REL32 = S + A - (P_field + 4) = 0x140001100 - 0x140001005 = 0xFB`.
    fn apply_reloc(r: &RelocInput, place: &mut [u8]) -> Result<(), RelocError> {
        match r.kind {
            amd64::ABSOLUTE => {}
            // S + A (64-bit). Two's-complement add, so `wrapping_add`.
            amd64::ADDR64 => {
                let a = u64::from_le_bytes(place[..8].try_into().unwrap());
                place.copy_from_slice(&r.s.wrapping_add(a).to_le_bytes());
            }
            // S + A (32-bit). Valid only if the VA fits in 32 bits.
            amd64::ADDR32 => {
                let v = r.s.wrapping_add(rd32(place) as u64);
                let v = u32::try_from(v).map_err(|_| RelocError::Addr32OutOfRange(v))?;
                place.copy_from_slice(&v.to_le_bytes());
            }
            // S + A - B (32-bit RVA). wrapping: RVA arithmetic is modulo 2^32 by
            // definition; for absolute targets the result is meaningless but matches link.exe.
            amd64::ADDR32NB => {
                let rva = r.s.wrapping_sub(r.image_base) as u32;
                place.copy_from_slice(&rva.wrapping_add(rd32(place)).to_le_bytes());
            }
            // S + A - (P + 4 + n), must fit in a signed 32-bit displacement.
            amd64::REL32..=amd64::REL32_5 => {
                // 0..=5: the match arm bounds `kind`, so `wrapping_sub` never wraps.
                let n = r.kind.wrapping_sub(amd64::REL32) as i128;
                let a = rd32(place) as i32 as i128;
                // i128: no intermediate can overflow (u64 - u64 fits); then range-check.
                let v = r.s as i128 - r.p as i128 - 4 - n + a;
                let v = i32::try_from(v).map_err(|_| RelocError::Rel32OutOfRange(v))?;
                place.copy_from_slice(&v.to_le_bytes());
            }
            amd64::SECTION => place.copy_from_slice(&r.section_index().to_le_bytes()),
            amd64::SECREL => {
                let v = r.section_offset().wrapping_add(rd32(place));
                place.copy_from_slice(&v.to_le_bytes());
            }
            k => return Err(RelocError::Unsupported(k)),
        }
        Ok(())
    }

    /// Entries: `BeginAddress`, `EndAddress`, `UnwindInfoAddress` (RVAs).
    fn sort_pdata(data: &mut [u8]) {
        crate::writer::sort_pdata::<12>(data);
    }

    fn base_reloc_type(kind: u16) -> Option<u16> {
        match kind {
            amd64::ADDR64 => Some(base_reloc::DIR64),
            amd64::ADDR32 => Some(base_reloc::HIGHLOW),
            _ => None,
        }
    }

    /// `FF 25 <disp32>` = `jmp qword ptr [rip + disp32]`, where
    /// `disp32 = IAT slot RVA - (thunk RVA + 6)` (RIP points past the 6-byte
    /// instruction).
    fn write_import_thunk(out: &mut [u8], thunk_rva: u32, slot_rva: u32, _image_base: u64) {
        // wrapping: the displacement is a two's-complement 32-bit value; the
        // whole image is < 2 GiB, so it always fits.
        let disp = slot_rva.wrapping_sub(thunk_rva.wrapping_add(6));
        out[0] = 0xff;
        out[1] = 0x25;
        put_u32(out, 2, disp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::fill_code;
    use crate::layout::Addr;

    const BASE: u64 = 0x1_4000_0000;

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
        X64::apply_reloc(r, &mut place).map(|()| place)
    }

    #[test]
    fn x64_import_thunk() {
        let mut t = [0xcc; 8];
        // Thunk at 0x1000, slot at 0x3000: disp = 0x3000 - 0x1006 = 0x1ffa.
        X64::write_import_thunk(&mut t, 0x1000, 0x3000, BASE);
        assert_eq!(t, [0xff, 0x25, 0xfa, 0x1f, 0, 0, 0xcc, 0xcc]);
    }

    #[test]
    fn code_padding_repeats_the_pattern() {
        let mut b = [0u8; 3];
        fill_code::<X64>(&mut b);
        assert_eq!(b, [0xcc; 3]);
    }

    #[test]
    fn addr64_adds_addend() {
        let r = input(amd64::ADDR64, BASE + 0x2010, 0);
        let out = apply(&r, &8u64.to_le_bytes()).unwrap();
        assert_eq!(u64::from_le_bytes(out.try_into().unwrap()), BASE + 0x2018);
    }

    #[test]
    fn addr32nb_is_rva() {
        let r = input(amd64::ADDR32NB, BASE + 0x1234, 0);
        let out = apply(&r, &4u32.to_le_bytes()).unwrap();
        assert_eq!(u32::from_le_bytes(out.try_into().unwrap()), 0x1238);
    }

    #[test]
    fn rel32_call() {
        // call at 0x140001000: E8 <field at 0x140001001>; target 0x140001100.
        let r = input(amd64::REL32, BASE + 0x1100, BASE + 0x1001);
        let out = apply(&r, &[0; 4]).unwrap();
        assert_eq!(i32::from_le_bytes(out.try_into().unwrap()), 0xfb);
        // Backwards jump gives a negative displacement.
        let r = input(amd64::REL32, BASE + 0x1000, BASE + 0x1101);
        let out = apply(&r, &[0; 4]).unwrap();
        assert_eq!(i32::from_le_bytes(out.try_into().unwrap()), -0x105);
    }

    #[test]
    fn rel32_n_accounts_for_trailing_bytes() {
        // e.g. `cmp dword ptr [rip+x], imm8`: 1 byte after the displacement => REL32_1.
        let r = input(amd64::REL32_1, BASE + 0x2000, BASE + 0x1000);
        let out = apply(&r, &[0; 4]).unwrap();
        assert_eq!(
            i32::from_le_bytes(out.try_into().unwrap()),
            0x2000 - 0x1000 - 5
        );
    }

    #[test]
    fn rel32_out_of_range_is_error() {
        let r = input(amd64::REL32, BASE + 0x1_0000_0000, BASE);
        assert!(matches!(
            apply(&r, &[0; 4]),
            Err(RelocError::Rel32OutOfRange(_))
        ));
    }

    #[test]
    fn addr32_requires_low_address() {
        let r = input(amd64::ADDR32, BASE, 0);
        assert!(matches!(
            apply(&r, &[0; 4]),
            Err(RelocError::Addr32OutOfRange(_))
        ));
        let mut r = input(amd64::ADDR32, 0x40_1000, 0);
        r.image_base = 0x40_0000;
        assert_eq!(apply(&r, &[0; 4]).unwrap(), 0x40_1000u32.to_le_bytes());
    }

    #[test]
    fn section_and_secrel() {
        let r = input(amd64::SECTION, BASE + 0x2010, 0);
        assert_eq!(apply(&r, &[0; 2]).unwrap(), 2u16.to_le_bytes());
        let r = input(amd64::SECREL, BASE + 0x2010, 0);
        assert_eq!(
            apply(&r, &4u32.to_le_bytes()).unwrap(),
            0x14u32.to_le_bytes()
        );
        // Absolute symbol => "number of sections + 1".
        let mut r = input(amd64::SECTION, 0, 0);
        r.target = Addr::Abs(0);
        assert_eq!(apply(&r, &[0; 2]).unwrap(), 5u16.to_le_bytes());
    }

    #[test]
    fn unsupported_kind() {
        let r = input(0x99, 0, 0);
        assert_eq!(apply(&r, &[0; 4]), Err(RelocError::Unsupported(0x99)));
    }
}

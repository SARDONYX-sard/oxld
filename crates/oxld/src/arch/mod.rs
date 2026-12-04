// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What differs between target machines (x64, x86, ARM64): relocation types,
//! the code of linker-generated stubs, padding, and table formats.
//!
//! # Design
//!
//! Each machine is a zero-sized type implementing [`Arch`]. The machine-specific
//! phases (layout, writing the image, the PDB) are generic over `A: Arch`, and
//! [`crate::run`] picks the type once, when symbol resolution has determined the
//! machine:
//!
//! ```text
//! match lk.machine {
//!     Machine::Amd64 => finish::<X64>(lk),   // compiled once per machine
//!     Machine::Arm64 => finish::<Arm64>(lk),
//! }
//! ```
//!
//! The compiler generates a separate copy of those phases per machine
//! (monomorphization), so the inner loops (e.g. applying millions of
//! relocations) call [`Arch::apply_reloc`] directly instead of through a
//! `dyn` vtable, and constants such as [`Arch::THUNK_SIZE`] are known at
//! compile time. Symbol resolution does not depend on the machine and is not
//! generic.
//!
//! This is how mold is organized (`template <typename E>` with one type per
//! target, e.g. `X86_64`, `ARM64`).
//! SPDX-License-Identifier: MIT (mold: elf/mold.h, target types)

use oxld_coff::consts::Machine;

use crate::error::Lnk;
use crate::layout::Addr;

mod x64;
mod x86;

pub(crate) use x64::X64;
pub(crate) use x86::X86;

/// A target machine.
pub(crate) trait Arch: Copy + Send + Sync + 'static {
    /// The COFF machine type, e.g. `0x8664` for x64.
    const MACHINE: Machine;
    /// Bytes repeated to fill gaps in code sections, chosen so that jumping
    /// into a gap traps. e.g. x64 `int3` (`cc`).
    const CODE_PAD: &'static [u8];
    /// Size of one import thunk (see [`Arch::write_import_thunk`]).
    const THUNK_SIZE: u32;
    /// Offset in an import thunk of a 32-bit absolute address that needs a
    /// base relocation, if any. e.g. x86 `jmp [slot VA]` stores the slot's VA.
    const THUNK_ABS_OFFSET: Option<u32>;
    /// Size of a pointer in the image: 8 for PE32+ (64-bit) images, 4 for
    /// PE32. Sets the optional header format and the size of IAT entries.
    const PTR_SIZE: u32;
    /// `ImageBase` when `/BASE` is not given, for an EXE and a DLL.
    const DEFAULT_BASE_EXE: u64;
    const DEFAULT_BASE_DLL: u64;
    /// The `/DELAYLOAD` load thunk and tail merge (see [`crate::delayimp`]).
    const DELAY_CODE: &'static crate::delayimp::DelayCode;

    /// Width in bytes of the field relocation `kind` patches (`None` = nothing
    /// to patch, e.g. `ABSOLUTE`).
    fn reloc_width(kind: u16) -> Option<usize>;

    /// Applies one relocation to `place` (exactly [`Arch::reloc_width`] bytes).
    fn apply_reloc(r: &RelocInput, place: &mut [u8]) -> Result<(), RelocError>;

    /// The base relocation type for a relocation that stores an absolute
    /// address, e.g. x64 `ADDR64` => `DIR64`. `None` for other relocations.
    fn base_reloc_type(kind: u16) -> Option<u16>;

    /// Sorts the `.pdata` entries (`RUNTIME_FUNCTION`, first field: the
    /// function's start RVA) in `data` by start address, since the OS
    /// binary-searches them. The entry size differs per machine.
    fn sort_pdata(data: &mut [u8]);

    /// Writes the import thunk at `thunk_rva` (`out` is [`Arch::THUNK_SIZE`]
    /// bytes, already filled with [`Arch::CODE_PAD`]): a jump through the
    /// IAT slot at `slot_rva`, the target of `call f` when `f` is imported.
    fn write_import_thunk(out: &mut [u8], thunk_rva: u32, slot_rva: u32, image_base: u64);
}

/// Size of the optional header: 240 bytes for PE32+, 224 for PE32 (4-byte
/// `ImageBase` and stack/heap sizes, plus a `BaseOfData` field).
pub(crate) const fn opt_header_size<A: Arch>() -> u32 {
    if A::PTR_SIZE == 8 { 240 } else { 224 }
}

/// The symbol name a C compiler gives `name` on `machine`: x86 prefixes C
/// names with `_` (e.g. `main` => `_main`, `__ImageBase` => `___ImageBase`);
/// other machines use the name as is.
pub(crate) fn c_symbol(machine: Machine, name: &str) -> String {
    match machine {
        Machine::I386 => format!("_{name}"),
        _ => name.to_string(),
    }
}

/// Fills a code area with [`Arch::CODE_PAD`]. `buf` must start at a multiple
/// of the pattern length (code sections and chunks are aligned to it).
pub(crate) fn fill_code<A: Arch>(buf: &mut [u8]) {
    for (b, &p) in buf.iter_mut().zip(A::CODE_PAD.iter().cycle()) {
        *b = p;
    }
}

/// Everything needed to compute one relocation, independent of the linker state
/// (so it can be unit-tested with plain numbers).
#[derive(Debug, Clone, Copy)]
pub(crate) struct RelocInput {
    /// Relocation type, e.g. `amd64::REL32`.
    pub kind: u16,
    /// `S`: VA of the target symbol.
    pub s: u64,
    /// `P`: VA of the place being patched.
    pub p: u64,
    /// `B`: the image base.
    pub image_base: u64,
    /// The target as resolved (to tell absolute from relocatable targets).
    pub target: Addr,
    /// `(1-based output section index, section RVA)` containing the target, if any.
    pub target_section: Option<(u16, u32)>,
    /// Number of output sections (for `SECTION` relocations to absolute symbols).
    pub num_sections: usize,
}

impl RelocInput {
    /// `SECTION`: 1-based output section index of the target (debug info).
    pub(super) fn section_index(&self) -> u16 {
        match (self.target, self.target_section) {
            (Addr::Rva(_), Some((i, _))) => i,
            (Addr::Rva(_), None) => 0,
            // link.exe/lld use "number of sections + 1" for absolute symbols.
            // saturating: > 65534 sections cannot occur (spec limit 96).
            _ => u16::try_from(self.num_sections)
                .unwrap_or(u16::MAX)
                .saturating_add(1),
        }
    }

    /// `SECREL`: offset of the target from the start of its output section.
    /// e.g. thread-local variables are addressed as `TLS block + SECREL(var)`.
    pub(super) fn section_offset(&self) -> u32 {
        match (self.target, self.target_section) {
            // `rva >= sec_rva` because the section contains the target: no wrap.
            (Addr::Rva(rva), Some((_, sec_rva))) => rva.wrapping_sub(sec_rva),
            (Addr::Abs(v), _) => v as u32, // truncation intended (32-bit field)
            _ => 0,
        }
    }
}

/// Why a relocation could not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelocError {
    /// The relocation type is not implemented (or invalid for the machine).
    Unsupported(u16),
    /// `REL32*` displacement does not fit in `i32` (target more than 2 GiB away).
    Rel32OutOfRange(i128),
    /// `ADDR32` value does not fit in `u32` (needs `/LARGEADDRESSAWARE:NO` + low base).
    Addr32OutOfRange(u64),
}

impl RelocError {
    /// link.exe error number for this failure.
    pub fn code(self) -> Lnk {
        match self {
            Self::Unsupported(_) => Lnk::InvalidOrCorruptFile,
            Self::Rel32OutOfRange(_) => Lnk::ImageTooLarge,
            Self::Addr32OutOfRange(_) => Lnk::Addr32InvalidWithoutLargeAddressAwareNo,
        }
    }
}

impl core::fmt::Display for RelocError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsupported(k) => write!(f, "unsupported relocation type {k:#x}"),
            Self::Rel32OutOfRange(v) => write!(f, "relocation REL32 out of range ({v:#x})"),
            Self::Addr32OutOfRange(v) => {
                write!(
                    f,
                    "'ADDR32' relocation to {v:#x} invalid without /LARGEADDRESSAWARE:NO"
                )
            }
        }
    }
}

/// Reads a little-endian `u32` (the addend stored in a 4-byte field).
pub(super) fn rd32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

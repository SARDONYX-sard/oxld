// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Numeric constants from the PE/COFF specification.
//!
//! Names follow `winnt.h` (minus the `IMAGE_` prefix where unambiguous) so they
//! can be grepped in Microsoft docs and in LLVM's `llvm/BinaryFormat/COFF.h`.
//!
//! Sources:
//! - Microsoft "PE Format" specification (values are facts of the file format).
//! - Cross-checked against LLVM `llvm/include/llvm/BinaryFormat/COFF.h`.
//!   SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

// ---------------------------------------------------------------------------
// Machine types (COFF file header `Machine` field)
// ---------------------------------------------------------------------------

/// The CPU an object file / image targets.
///
/// e.g. `dumpbin /headers hello.obj` prints `8664 machine (x64)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Machine {
    /// "Any machine". Used by objects containing only data (e.g. resource `.res` → `.obj`).
    Unknown = 0,
    I386 = 0x14c,
    Amd64 = 0x8664,
    Arm64 = 0xaa64,
    ArmNt = 0x1c4,
}

impl Machine {
    pub fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            0 => Self::Unknown,
            0x14c => Self::I386,
            0x8664 => Self::Amd64,
            0xaa64 => Self::Arm64,
            0x1c4 => Self::ArmNt,
            _ => return None,
        })
    }

    /// Spelling used by link.exe's `/MACHINE:` option.
    pub fn name(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::I386 => "X86",
            Self::Amd64 => "X64",
            Self::Arm64 => "ARM64",
            Self::ArmNt => "ARM",
        }
    }

    /// Whether pointers are 64-bit (PE32+ image) for this machine.
    pub fn is_64bit(self) -> bool {
        matches!(self, Self::Amd64 | Self::Arm64)
    }
}

// ---------------------------------------------------------------------------
// Section characteristics (section header `Characteristics` field)
// ---------------------------------------------------------------------------
//
// A section's characteristics is a bit set describing its contents and the
// memory protection it needs once loaded.
//
// e.g. `.text` in an object usually has 0x60500020 =
//   CNT_CODE | ALIGN_16BYTES | MEM_EXECUTE | MEM_READ

/// Padding; obsolete.
pub const IMAGE_SCN_TYPE_NO_PAD: u32 = 0x0000_0008;
/// The section contains executable code.
pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
/// The section contains initialized data (has bytes in the file).
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
/// The section contains zero-initialized data (no bytes in the file), e.g. `.bss`.
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
/// Object only. "Other" section; obsolete.
pub const IMAGE_SCN_LNK_OTHER: u32 = 0x0000_0100;
/// Object only. Contains comments/info for the linker, e.g. `.drectve` (linker directives).
pub const IMAGE_SCN_LNK_INFO: u32 = 0x0000_0200;
/// Object only. Must not become part of the image, e.g. `.drectve`.
pub const IMAGE_SCN_LNK_REMOVE: u32 = 0x0000_0800;
/// Object only. COMDAT section: may be defined in many objects; the linker keeps one copy.
///
/// e.g. an `inline` C++ function or a template instantiation is compiled into
/// every `.obj` that uses it, each copy in its own COMDAT section. The linker
/// keeps only the first copy and throws the others away.
pub const IMAGE_SCN_LNK_COMDAT: u32 = 0x0000_1000;
/// Contains global-pointer-relative data (unused on x64).
pub const IMAGE_SCN_GPREL: u32 = 0x0000_8000;

/// Object only. Bits 20..=23 encode the required alignment as `1 << (n - 1)`.
///
/// e.g. `0x0030_0000` => n = 3 => 4-byte alignment.
pub const IMAGE_SCN_ALIGN_MASK: u32 = 0x00F0_0000;

/// Relocation count overflowed 0xFFFF; the real count is in the first relocation.
pub const IMAGE_SCN_LNK_NRELOC_OVFL: u32 = 0x0100_0000;
/// Can be discarded after loading, e.g. `.reloc`, `.debug$S`.
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const IMAGE_SCN_MEM_NOT_CACHED: u32 = 0x0400_0000;
pub const IMAGE_SCN_MEM_NOT_PAGED: u32 = 0x0800_0000;
/// Shared between all processes that load the image.
pub const IMAGE_SCN_MEM_SHARED: u32 = 0x1000_0000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Bits that only make sense inside object files; they are stripped from image section headers.
pub const IMAGE_SCN_OBJECT_ONLY_MASK: u32 = IMAGE_SCN_TYPE_NO_PAD
    | IMAGE_SCN_LNK_OTHER
    | IMAGE_SCN_LNK_INFO
    | IMAGE_SCN_LNK_REMOVE
    | IMAGE_SCN_LNK_COMDAT
    | IMAGE_SCN_ALIGN_MASK
    | IMAGE_SCN_LNK_NRELOC_OVFL;

/// Decodes the alignment from section characteristics.
///
/// e.g. `0x60500020` (`ALIGN_16BYTES`) => 16. No alignment bits => 16 (spec default).
pub fn section_alignment(characteristics: u32) -> u32 {
    match (characteristics & IMAGE_SCN_ALIGN_MASK) >> 20 {
        0 => 16,
        n => 1 << (n - 1),
    }
}

// ---------------------------------------------------------------------------
// Symbol table
// ---------------------------------------------------------------------------

/// Special `SectionNumber` values of a symbol.
///
/// Positive values are 1-based indexes into the object's section table.
pub const IMAGE_SYM_UNDEFINED: i32 = 0;
/// The symbol has an absolute (non-relocatable) value, e.g. `@feat.00`.
pub const IMAGE_SYM_ABSOLUTE: i32 = -1;
/// Debugging symbol, no section; e.g. `.file` records.
pub const IMAGE_SYM_DEBUG: i32 = -2;

/// Storage class of a symbol: tells *what kind* of name it is.
pub mod sym_class {
    pub const END_OF_FUNCTION: u8 = 0xFF;
    pub const NULL: u8 = 0;
    pub const AUTOMATIC: u8 = 1;
    /// Visible to other objects. e.g. a non-`static` C function `main`.
    ///
    /// With `SectionNumber == 0` this is either an undefined reference
    /// (`Value == 0`), e.g. `printf`, or a *common* symbol (`Value > 0` = its size),
    /// e.g. an uninitialized C global `int x;` compiled with `/fcommon`-like semantics.
    pub const EXTERNAL: u8 = 2;
    /// Local to this object. e.g. a C `static` variable, or a section symbol `.text$mn`.
    pub const STATIC: u8 = 3;
    pub const REGISTER: u8 = 4;
    pub const EXTERNAL_DEF: u8 = 5;
    /// A code label inside a function (local).
    pub const LABEL: u8 = 6;
    pub const UNDEFINED_LABEL: u8 = 7;
    pub const MEMBER_OF_STRUCT: u8 = 8;
    pub const ARGUMENT: u8 = 9;
    pub const STRUCT_TAG: u8 = 10;
    pub const MEMBER_OF_UNION: u8 = 11;
    pub const UNION_TAG: u8 = 12;
    pub const TYPE_DEFINITION: u8 = 13;
    pub const UNDEFINED_STATIC: u8 = 14;
    pub const ENUM_TAG: u8 = 15;
    pub const MEMBER_OF_ENUM: u8 = 16;
    pub const REGISTER_PARAM: u8 = 17;
    pub const BIT_FIELD: u8 = 18;
    pub const BLOCK: u8 = 100;
    /// e.g. `.bf`/`.ef` function begin/end records (debug info).
    pub const FUNCTION: u8 = 101;
    pub const END_OF_STRUCT: u8 = 102;
    /// e.g. `.file` record followed by the source file name in aux records.
    pub const FILE: u8 = 103;
    pub const SECTION: u8 = 104;
    /// "Use this symbol if defined, otherwise fall back to another one".
    ///
    /// e.g. the C runtime declares `_matherr` weak so a user-defined `_matherr`
    /// wins, but the library default is used otherwise.
    pub const WEAK_EXTERNAL: u8 = 105;
    pub const CLR_TOKEN: u8 = 107;
}

/// COMDAT selection kinds (aux record of a COMDAT section's section-definition symbol).
///
/// When the same COMDAT symbol is defined in several objects, the selection kind
/// tells the linker how to choose (or whether it is an error).
pub mod comdat_select {
    /// Duplicate definitions are an error (`LNK2005`).
    pub const NODUPLICATES: u8 = 1;
    /// Keep any one; the usual kind for inline functions / templates.
    pub const ANY: u8 = 2;
    /// Keep any one, but all copies must have the same size.
    pub const SAME_SIZE: u8 = 3;
    /// Keep any one, but all copies must have identical contents.
    pub const EXACT_MATCH: u8 = 4;
    /// "Keep me iff that other section is kept", e.g. `.pdata` of an inline function.
    pub const ASSOCIATIVE: u8 = 5;
    /// Keep the largest copy.
    pub const LARGEST: u8 = 6;
    /// Keep the newest; unused in practice.
    pub const NEWEST: u8 = 7;
}

/// Weak-external aux record `Characteristics`.
pub mod weak_search {
    pub const NOLIBRARY: u32 = 1;
    pub const LIBRARY: u32 = 2;
    pub const ALIAS: u32 = 3;
    pub const ANTI_DEPENDENCY: u32 = 4;
}

// ---------------------------------------------------------------------------
// x64 relocation types
// ---------------------------------------------------------------------------
//
// In the formulas below:
//   S = final virtual address (VA) of the target symbol
//   A = addend, i.e. the value already stored at the place being patched
//   P = VA of the place being patched
//   B = image base (e.g. 0x140000000)
//
// "RVA" (Relative Virtual Address) = VA - image base. PE headers store RVAs.

pub mod amd64 {
    /// Ignored.
    pub const ABSOLUTE: u16 = 0x0;
    /// 64-bit VA: `S + A`. e.g. a pointer in `.data`: `void *p = &x;`.
    /// Needs a base relocation (the image may be loaded elsewhere; see `.reloc`).
    pub const ADDR64: u16 = 0x1;
    /// 32-bit VA: `S + A`. Only valid for images loaded below 4 GiB.
    pub const ADDR32: u16 = 0x2;
    /// 32-bit RVA: `S + A - B` ("NB" = "no base"). e.g. `.pdata` entries pointing to functions.
    pub const ADDR32NB: u16 = 0x3;
    /// 32-bit PC-relative: `S + A - (P + 4)`.
    ///
    /// e.g. `call foo` = `E8 xx xx xx xx`; the CPU adds the 4-byte displacement to the address
    /// of the *next* instruction, which is `P + 4`.
    pub const REL32: u16 = 0x4;
    /// Like `REL32` but the instruction has 1..=5 more bytes after the displacement
    /// (e.g. an immediate operand), so the next instruction is at `P + 4 + N`.
    pub const REL32_1: u16 = 0x5;
    pub const REL32_2: u16 = 0x6;
    pub const REL32_3: u16 = 0x7;
    pub const REL32_4: u16 = 0x8;
    pub const REL32_5: u16 = 0x9;
    /// 16-bit 1-based index of the output section containing the target. Used by debug info.
    pub const SECTION: u16 = 0xA;
    /// 32-bit offset of the target from the start of its output section. Used by debug info and TLS.
    pub const SECREL: u16 = 0xB;
    pub const SECREL7: u16 = 0xC;
    pub const TOKEN: u16 = 0xD;
    pub const SREL32: u16 = 0xE;
    pub const PAIR: u16 = 0xF;
    pub const SSPAN32: u16 = 0x10;
}

/// x86 (i386) relocation types (`IMAGE_REL_I386_*`).
///
/// x86 has no PC-relative data addressing: code loads globals by their
/// absolute address (`mov eax, [0x00403000]`), so most relocations are
/// `DIR32` and need a base relocation.
pub mod i386 {
    /// Ignored.
    pub const ABSOLUTE: u16 = 0x0;
    /// 32-bit VA: `S + A`. e.g. `mov eax, [g]` or `void *p = &x;`.
    pub const DIR32: u16 = 0x6;
    /// 32-bit RVA: `S + A - B` ("NB" = "no base"). e.g. debug info, `.sxdata`.
    pub const DIR32NB: u16 = 0x7;
    /// 16-bit 1-based index of the output section containing the target. Used by debug info.
    pub const SECTION: u16 = 0xA;
    /// 32-bit offset of the target from the start of its output section. Used by debug info and TLS.
    pub const SECREL: u16 = 0xB;
    /// CLR token.
    pub const TOKEN: u16 = 0xC;
    /// 7-bit offset from the start of the target's section.
    pub const SECREL7: u16 = 0xD;
    /// 32-bit PC-relative: `S + A - (P + 4)`. e.g. `call foo` = `E8 xx xx xx xx`.
    pub const REL32: u16 = 0x14;
}

// ---------------------------------------------------------------------------
// PE image constants
// ---------------------------------------------------------------------------

/// COFF file header `Characteristics`.
pub mod file_chars {
    /// The image has no base relocations and must be loaded at its preferred address (`/FIXED`).
    pub const RELOCS_STRIPPED: u16 = 0x0001;
    /// It is a valid runnable image.
    pub const EXECUTABLE_IMAGE: u16 = 0x0002;
    /// Can handle addresses above 2 GiB (`/LARGEADDRESSAWARE`).
    pub const LARGE_ADDRESS_AWARE: u16 = 0x0020;
    pub const MACHINE_32BIT: u16 = 0x0100;
    pub const DEBUG_STRIPPED: u16 = 0x0200;
    /// The image is a DLL.
    pub const DLL: u16 = 0x2000;
}

/// Optional header `DllCharacteristics` (security features opt-in flags).
pub mod dll_chars {
    /// 64-bit ASLR with a high-entropy address space (`/HIGHENTROPYVA`).
    pub const HIGH_ENTROPY_VA: u16 = 0x0020;
    /// May be relocated at load time, i.e. ASLR (`/DYNAMICBASE`).
    pub const DYNAMIC_BASE: u16 = 0x0040;
    pub const FORCE_INTEGRITY: u16 = 0x0080;
    /// Data Execution Prevention compatible (`/NXCOMPAT`).
    pub const NX_COMPAT: u16 = 0x0100;
    pub const NO_ISOLATION: u16 = 0x0200;
    /// No structured exception handlers (`/SAFESEH:NO` on x86 only).
    pub const NO_SEH: u16 = 0x0400;
    pub const NO_BIND: u16 = 0x0800;
    pub const APPCONTAINER: u16 = 0x1000;
    pub const WDM_DRIVER: u16 = 0x2000;
    /// Control Flow Guard (`/GUARD:CF`).
    pub const GUARD_CF: u16 = 0x4000;
    pub const TERMINAL_SERVER_AWARE: u16 = 0x8000;
}

/// Optional header `Subsystem`: which environment runs the program.
///
/// e.g. `/SUBSYSTEM:CONSOLE` opens a console window; `/SUBSYSTEM:WINDOWS` does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Subsystem {
    Unknown = 0,
    Native = 1,
    WindowsGui = 2,
    WindowsCui = 3,
    Posix = 7,
    WindowsCeGui = 9,
    EfiApplication = 10,
    EfiBootServiceDriver = 11,
    EfiRuntimeDriver = 12,
    EfiRom = 13,
    BootApplication = 16,
}

/// Index into the optional header's data directory array.
///
/// Each entry is `(RVA, size)` of a table the loader needs, e.g. the import table.
pub mod dir {
    pub const EXPORT: usize = 0;
    pub const IMPORT: usize = 1;
    pub const RESOURCE: usize = 2;
    /// `.pdata`: function table used for stack unwinding / SEH on x64.
    pub const EXCEPTION: usize = 3;
    pub const SECURITY: usize = 4;
    /// `.reloc`: base relocation table.
    pub const BASERELOC: usize = 5;
    pub const DEBUG: usize = 6;
    pub const ARCHITECTURE: usize = 7;
    pub const GLOBALPTR: usize = 8;
    pub const TLS: usize = 9;
    pub const LOAD_CONFIG: usize = 10;
    pub const BOUND_IMPORT: usize = 11;
    /// Import Address Table: the array the loader fills with resolved function addresses.
    pub const IAT: usize = 12;
    pub const DELAY_IMPORT: usize = 13;
    pub const CLR_RUNTIME_HEADER: usize = 14;
    pub const COUNT: usize = 16;
}

/// Base relocation types (in `.reloc` blocks).
pub mod base_reloc {
    /// Padding entry.
    pub const ABSOLUTE: u16 = 0;
    /// Add the load delta to the 32-bit value at this address.
    pub const HIGHLOW: u16 = 3;
    /// Add the load delta to the 64-bit value at this address.
    pub const DIR64: u16 = 10;
}

/// Magic numbers.
pub const IMAGE_DOS_SIGNATURE: &[u8; 2] = b"MZ";
pub const IMAGE_NT_SIGNATURE: &[u8; 4] = b"PE\0\0";
/// Optional header magic for PE32+ (64-bit) images.
pub const PE32PLUS_MAGIC: u16 = 0x20b;
pub const PE32_MAGIC: u16 = 0x10b;

// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! PE/COFF format definitions and zero-copy readers.
//!
//! # Background: what a linker reads and writes
//!
//! A C/C++ compiler (`cl.exe /c foo.c`) does not produce a runnable program. It
//! produces an **object file** (`foo.obj`) in the *COFF* format. An object file
//! contains:
//!
//! - **Sections**: named blobs of bytes. e.g. `.text` holds machine code,
//!   `.data` holds initialized global variables, `.rdata` holds read-only data
//!   such as string literals.
//! - **Symbols**: names for locations. e.g. `main` = "offset 0x10 in section 3",
//!   or `printf` = "undefined here; someone else must define it".
//! - **Relocations**: "holes" in section data that must be patched once the final
//!   addresses are known. e.g. a `call printf` instruction is emitted as
//!   `E8 00 00 00 00` plus a relocation saying "put the distance to `printf`
//!   into these 4 bytes".
//!
//! A **static library** (`foo.lib`) is just an *archive* (like a `.zip` without
//! compression) of many object files plus a symbol index, so the linker can pick
//! only the members it needs.
//!
//! An **import library** (`kernel32.lib`) is also an archive, but its members
//! are tiny "import objects" that say "the function `ExitProcess` lives in
//! `KERNEL32.dll`".
//!
//! The linker combines all of this into a **PE image** (`.exe` / `.dll`): it
//! concatenates sections, assigns addresses, resolves every symbol, patches
//! every relocation, and writes headers the Windows loader understands.
//!
//! The authoritative reference is Microsoft's "PE Format" document:
//! <https://learn.microsoft.com/windows/win32/debug/pe-format>

pub mod archive;
pub mod builder;
pub mod bytes;
pub mod consts;
pub mod import;
pub mod object;
pub mod res;

/// Error produced while parsing a malformed file.
///
/// Parsing errors carry only a short message; the caller adds the file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

pub type Result<T, E = ParseError> = core::result::Result<T, E>;

/// Shorthand for `return Err(ParseError(format!(...)))`.
#[macro_export]
macro_rules! parse_bail {
    ($($arg:tt)*) => {
        return Err($crate::ParseError(format!($($arg)*)))
    };
}

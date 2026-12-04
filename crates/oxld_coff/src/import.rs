// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reader for "short import objects", the members of import libraries.
//!
//! # What is an import library?
//!
//! A program calling `ExitProcess` does not contain its code; the code lives in
//! `KERNEL32.dll` and is found by the Windows loader at run time. The linker
//! only needs to know *which DLL* exports the function. `kernel32.lib` provides
//! exactly that: one tiny member per function:
//!
//! ```text
//! offset  field                      e.g.
//! 0       Sig1 u16 = 0x0000
//! 2       Sig2 u16 = 0xFFFF          (distinguishes it from a normal object)
//! 4       Version u16 = 0
//! 6       Machine u16                0x8664
//! 8       TimeDateStamp u32
//! 12      SizeOfData u32             length of the strings below
//! 16      OrdinalOrHint u16          0x167 (a hint: likely index in the DLL's export table)
//! 18      Type u16 (bit field)       bits 0-1: kind (code/data/const), bits 2-4: name type
//! 20      "ExitProcess\0KERNEL32.dll\0"
//! ```
//!
//! From one such member the linker synthesizes two symbols (see `oxld::imports`):
//! - `__imp_ExitProcess`: an 8-byte slot in the Import Address Table (IAT)
//!   that the loader fills with the real address of `ExitProcess`.
//! - `ExitProcess` (code imports only): a 6-byte thunk `jmp [__imp_ExitProcess]`
//!   for callers that were not compiled with `__declspec(dllimport)`.

use crate::bytes::{cstr, u16_le, u32_le};
use crate::consts::Machine;
use crate::{Result, parse_bail};

/// What kind of entity is imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportKind {
    /// A function. Gets both `__imp_X` and a thunk `X`.
    Code,
    /// A variable. Only `__imp_X` is available.
    Data,
    /// Obsolete "constant" import. Treated like data.
    Const,
}

/// How the name in the DLL export table is derived from the symbol name.
/// The value is bits 2..5 of the import object's `Type` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ImportNameType {
    /// Import by ordinal number (`OrdinalOrHint`), not by name.
    Ordinal = 0,
    /// The export name equals the symbol name.
    Name = 1,
    /// Strip a leading `?`, `@` or `_`. e.g. `_foo` => `foo`.
    NoPrefix = 2,
    /// Strip the prefix and truncate at the first `@`. e.g. `_foo@12` => `foo` (x86 stdcall).
    Undecorate = 3,
    /// The export name is given explicitly as a third string.
    NameExportAs = 4,
}

impl ImportNameType {
    #[inline(always)]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

/// A parsed short import object.
#[derive(Debug, Clone, Copy)]
pub struct ImportObject<'a> {
    pub machine: Machine,
    /// The symbol name, e.g. `ExitProcess`.
    pub symbol_name: &'a str,
    /// e.g. `KERNEL32.dll`.
    pub dll_name: &'a str,
    pub ordinal_or_hint: u16,
    pub kind: ImportKind,
    pub name_type: ImportNameType,
    /// Present only for [`ImportNameType::NameExportAs`].
    pub export_as: Option<&'a str>,
}

/// Whether `data` is a short import object (`Sig1 = 0`, `Sig2 = 0xFFFF`, `Version = 0`).
pub fn is_import_object(data: &[u8]) -> bool {
    data.len() >= 20 && data[0..4] == [0, 0, 0xff, 0xff] && data[4..6] == [0, 0]
}

impl<'a> ImportObject<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if !is_import_object(data) {
            parse_bail!("not an import object");
        }
        let machine = u16_le(data, 6)?;
        let Some(machine) = Machine::from_u16(machine) else {
            parse_bail!("unknown machine type {machine:#x}");
        };
        let size = u32_le(data, 12)? as usize;
        // checked (via `bytes::slice`): `size` is file-derived.
        let strings = crate::bytes::slice(data, 20, size)?;
        let typ = u16_le(data, 18)?;
        let kind = match typ & 3 {
            0 => ImportKind::Code,
            1 => ImportKind::Data,
            2 => ImportKind::Const,
            k => parse_bail!("unknown import kind {k}"),
        };
        let name_type = match (typ >> 2) & 7 {
            0 => ImportNameType::Ordinal,
            1 => ImportNameType::Name,
            2 => ImportNameType::NoPrefix,
            3 => ImportNameType::Undecorate,
            4 => ImportNameType::NameExportAs,
            t => parse_bail!("unknown import name type {t}"),
        };
        let symbol_name = cstr(strings, 0)?;
        // `symbol_name` was read from `strings`, so `len + 1 <= strings.len() + 1`:
        // cannot overflow; `wrapping_add` documents that.
        let dll_name = cstr(strings, symbol_name.len().wrapping_add(1))?;
        let export_as = match name_type {
            ImportNameType::NameExportAs => {
                // Same reasoning as for `dll_name`.
                let off = symbol_name
                    .len()
                    .wrapping_add(dll_name.len())
                    .wrapping_add(2);
                Some(cstr(strings, off)?)
            }
            _ => None,
        };
        Ok(Self {
            machine,
            symbol_name,
            dll_name,
            ordinal_or_hint: u16_le(data, 16)?,
            kind,
            name_type,
            export_as,
        })
    }

    /// The name to look up in the DLL's export table, or `None` for ordinal imports.
    ///
    /// e.g. `Name` + `ExitProcess` => `ExitProcess`;
    /// `Undecorate` + `_Sleep@4` => `Sleep`.
    pub fn export_name(&self) -> Option<&'a str> {
        let strip_prefix = |s: &'a str| s.strip_prefix(['?', '@', '_']).unwrap_or(s);
        match self.name_type {
            ImportNameType::Ordinal => None,
            ImportNameType::Name => Some(self.symbol_name),
            ImportNameType::NoPrefix => Some(strip_prefix(self.symbol_name)),
            ImportNameType::Undecorate => {
                let s = strip_prefix(self.symbol_name);
                Some(s.split('@').next().unwrap_or(s))
            }
            ImportNameType::NameExportAs => self.export_as,
        }
    }
}

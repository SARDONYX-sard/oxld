// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reader for COFF object files (`.obj`).
//!
//! # File layout
//!
//! ```text
//! +---------------------------+  offset 0
//! | COFF file header (20 B)   |  machine, #sections, symbol table offset, #symbols
//! +---------------------------+
//! | section headers (40 B ea) |  name, size, file offset of data/relocations, flags
//! +---------------------------+
//! | section data + relocs     |  raw bytes of each section, then its relocation entries
//! +---------------------------+  <- PointerToSymbolTable
//! | symbol table (18 B ea)    |  symbols, each optionally followed by "aux" records
//! +---------------------------+
//! | string table              |  u32 total size, then NUL-terminated long names
//! +---------------------------+
//! ```
//!
//! `cl /bigobj` produces a variant ("big object") whose header is 56 bytes and
//! whose symbol records are 20 bytes, allowing more than 65279 sections. Both
//! variants are handled here.
//!
//! Try it: `dumpbin /headers /symbols /relocations hello.obj`.

use crate::bytes::{add, cstr, i16_le, mul, slice, u16_le, u32_le};
use crate::consts::{IMAGE_SCN_LNK_NRELOC_OVFL, Machine};
use crate::{Result, parse_bail};

/// GUID identifying a `/bigobj` object (`ANON_OBJECT_HEADER_BIGOBJ::ClassID`).
const BIGOBJ_MAGIC: [u8; 16] = [
    0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8,
];

const SECTION_HEADER_SIZE: usize = 40;
const RELOCATION_SIZE: usize = 10;

/// A parsed (but still zero-copy) object file.
#[derive(Debug)]
pub struct ObjectFile<'a> {
    /// The whole file.
    pub data: &'a [u8],
    pub machine: Machine,
    pub sections: Vec<SectionHeader<'a>>,
    /// Raw symbol table bytes (`num_symbols * symbol_size`).
    symtab: &'a [u8],
    /// Number of symbol table *records* (aux records included).
    pub num_symbols: u32,
    /// 18 for regular objects, 20 for `/bigobj`.
    symbol_size: usize,
    /// String table bytes, starting with its own u32 length.
    strtab: &'a [u8],
}

/// A section header (40 bytes) with the long name already resolved.
#[derive(Debug, Clone)]
pub struct SectionHeader<'a> {
    /// e.g. `.text$mn`, `.rdata`, `.debug$S`, `.CRT$XCU`.
    pub name: &'a str,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub number_of_relocations: u32,
    /// See `IMAGE_SCN_*` in [`crate::consts`].
    pub characteristics: u32,
}

/// One relocation entry: "patch the bytes at `offset` in this section using symbol `symbol_index`".
///
/// e.g. `{ offset: 0xB, symbol_index: 14, kind: REL32 }` in `.text` means:
/// "the 4 bytes at .text+0xB must hold the PC-relative distance to symbol #14"
/// (which might be `__imp_GetStdHandle`).
#[derive(Debug, Clone, Copy)]
pub struct Relocation {
    /// Offset from the beginning of the section.
    pub offset: u32,
    /// Index into the object's symbol table.
    pub symbol_index: u32,
    /// Machine-specific type, e.g. [`crate::consts::amd64::REL32`].
    pub kind: u16,
}

/// A symbol table record (not an aux record).
#[derive(Debug, Clone, Copy)]
pub struct Symbol<'a> {
    /// Symbol table index of this record.
    pub index: u32,
    /// e.g. `main`, `__imp_ExitProcess`, `?foo@@YAXXZ` (a C++ "mangled" name), `.text$mn`.
    pub name: &'a str,
    /// Meaning depends on `section_number` and `storage_class`. Usually the offset
    /// within the section; for common symbols the size.
    pub value: u32,
    /// 1-based section index, or one of `IMAGE_SYM_UNDEFINED`/`ABSOLUTE`/`DEBUG`.
    pub section_number: i32,
    /// `0x20` means "function"; otherwise mostly unused by MSVC.
    pub typ: u16,
    /// See [`crate::consts::sym_class`].
    pub storage_class: u8,
    /// How many aux records follow this symbol (they also consume symbol indexes).
    pub number_of_aux: u8,
}

/// Aux record following a *section definition* symbol (a STATIC symbol named like
/// its section with `value == 0`). Important for COMDAT handling.
#[derive(Debug, Clone, Copy)]
pub struct SectionDefinitionAux {
    pub length: u32,
    pub number_of_relocations: u16,
    pub checksum: u32,
    /// For `ASSOCIATIVE` COMDATs: the 1-based index of the section this one follows.
    pub number: u32,
    /// See [`crate::consts::comdat_select`].
    pub selection: u8,
}

/// Aux record following a `WEAK_EXTERNAL` symbol.
#[derive(Debug, Clone, Copy)]
pub struct WeakExternalAux {
    /// Symbol table index of the fallback ("default") symbol.
    pub tag_index: u32,
    /// See [`crate::consts::weak_search`].
    pub characteristics: u32,
}

impl<'a> ObjectFile<'a> {
    /// Parses the headers of a COFF object. Section contents are not copied.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let is_bigobj = data.len() >= 32
            && u16_le(data, 0)? == 0
            && u16_le(data, 2)? == 0xffff
            && u16_le(data, 4)? >= 2
            && data[12..28] == BIGOBJ_MAGIC;

        // Fields shared by both header variants.
        let (machine, num_sections, symtab_off, num_symbols, header_size, symbol_size) =
            if is_bigobj {
                (
                    u16_le(data, 6)?,
                    u32_le(data, 44)?,
                    u32_le(data, 48)?,
                    u32_le(data, 52)?,
                    56,
                    20,
                )
            } else {
                let opt_header_size = u16_le(data, 16)? as usize;
                (
                    u16_le(data, 0)?,
                    u16_le(data, 2)? as u32,
                    u32_le(data, 8)?,
                    u32_le(data, 12)?,
                    // Cannot overflow (20 + u16::MAX), but keep the checked style uniform
                    // for every file-derived value.
                    add(20, opt_header_size)?,
                    18,
                )
            };

        let Some(machine) = Machine::from_u16(machine) else {
            parse_bail!("unknown machine type {machine:#x}");
        };

        // The string table immediately follows the symbol table.
        let symtab_off = symtab_off as usize;
        // checked: `num_symbols` comes from the file and may be absurd on 32-bit hosts.
        let symtab_len = mul(num_symbols as usize, symbol_size)?;
        let (symtab, strtab): (&[u8], &[u8]) = if symtab_off == 0 {
            (&[], &[])
        } else {
            let symtab = slice(data, symtab_off, symtab_len)?;
            // Cannot overflow after `slice` succeeded (both are within `data`),
            // but `add` keeps that invariant explicit instead of implicit.
            let str_off = add(symtab_off, symtab_len)?;
            let strtab = match u32_le(data, str_off) {
                Ok(len) => slice(data, str_off, (len as usize).max(4))?,
                Err(_) => &[],
            };
            (symtab, strtab)
        };

        let mut obj = Self {
            data,
            machine,
            sections: Vec::with_capacity(num_sections as usize),
            symtab,
            num_symbols,
            symbol_size,
            strtab,
        };

        for i in 0..num_sections as usize {
            // checked: `num_sections` is file-derived (u32 in /bigobj objects).
            let off = add(header_size, mul(i, SECTION_HEADER_SIZE)?)?;
            let h = slice(data, off, SECTION_HEADER_SIZE)?;
            let name = obj.section_name(&h[0..8])?;
            let characteristics = u32_le(h, 36)?;
            let pointer_to_relocations = u32_le(h, 24)?;
            let mut number_of_relocations = u16_le(h, 32)? as u32;
            // More than 0xFFFF relocations: the real count is stored in the
            // `offset` field of the first relocation entry, which is a dummy.
            if characteristics & IMAGE_SCN_LNK_NRELOC_OVFL != 0 && number_of_relocations == 0xffff {
                number_of_relocations = u32_le(data, pointer_to_relocations as usize)?;
            }
            obj.sections.push(SectionHeader {
                name,
                size_of_raw_data: u32_le(h, 16)?,
                pointer_to_raw_data: u32_le(h, 20)?,
                pointer_to_relocations,
                number_of_relocations,
                characteristics,
            });
        }
        Ok(obj)
    }

    /// Resolves an 8-byte section name field.
    ///
    /// e.g. `.text\0\0\0` => `.text`; `/4\0\0\0\0\0\0` => string table offset 4
    /// (used when the name is longer than 8 bytes, e.g. `.debug$S` fits but
    /// `.rdata$zzzdbg` does not).
    fn section_name(&self, raw: &'a [u8]) -> Result<&'a str> {
        if raw[0] == b'/' {
            let digits = cstr(raw, 1)?;
            // `//` + base64 is used for offsets >= 10^7; very rare.
            let Ok(off) = digits.parse::<usize>() else {
                parse_bail!("unsupported long section name {digits:?}");
            };
            return cstr(self.strtab, off);
        }
        let len = raw.iter().position(|&b| b == 0).unwrap_or(8);
        core::str::from_utf8(&raw[..len])
            .map_err(|_| crate::ParseError("section name is not UTF-8".into()))
    }

    /// Returns the raw bytes of a section (empty for `.bss`-like sections).
    pub fn section_data(&self, sec: &SectionHeader<'a>) -> Result<&'a [u8]> {
        if sec.pointer_to_raw_data == 0 {
            return Ok(&[]);
        }
        slice(
            self.data,
            sec.pointer_to_raw_data as usize,
            sec.size_of_raw_data as usize,
        )
    }

    /// Iterates over the relocations of a section.
    pub fn relocations(
        &self,
        sec: &SectionHeader<'a>,
    ) -> Result<impl Iterator<Item = Relocation> + 'a> {
        let mut off = sec.pointer_to_relocations as usize;
        let mut count = sec.number_of_relocations as usize;
        if sec.characteristics & IMAGE_SCN_LNK_NRELOC_OVFL != 0 && count >= 0xffff {
            // Skip the dummy entry holding the count; the count includes it.
            off = add(off, RELOCATION_SIZE)?;
            // saturating: count >= 0xFFFF here so it never actually clamps; it only
            // documents that an underflow would be meaningless rather than an error.
            count = count.saturating_sub(1);
        }
        let raw = slice(self.data, off, mul(count, RELOCATION_SIZE)?)?;
        Ok(raw
            .as_chunks::<RELOCATION_SIZE>()
            .0
            .iter()
            .map(|r| Relocation {
                offset: u32::from_le_bytes(r[0..4].try_into().unwrap()),
                symbol_index: u32::from_le_bytes(r[4..8].try_into().unwrap()),
                kind: u16::from_le_bytes(r[8..10].try_into().unwrap()),
            }))
    }

    fn record(&self, index: u32) -> Result<&'a [u8]> {
        // checked: `index` may come from a relocation or aux record (file-derived).
        slice(
            self.symtab,
            mul(index as usize, self.symbol_size)?,
            self.symbol_size,
        )
    }

    /// Reads the symbol record at `index` (must not be an aux record index).
    pub fn symbol(&self, index: u32) -> Result<Symbol<'a>> {
        let r = self.record(index)?;
        // Short names (<= 8 bytes) are stored inline; longer ones as
        // `[0u32, string_table_offset]`.
        let name = if r[0..4] == [0, 0, 0, 0] {
            cstr(self.strtab, u32_le(r, 4)? as usize)?
        } else {
            let len = r[..8].iter().position(|&b| b == 0).unwrap_or(8);
            core::str::from_utf8(&r[..len])
                .map_err(|_| crate::ParseError("symbol name is not UTF-8".into()))?
        };
        let (section_number, rest) = if self.symbol_size == 20 {
            (u32_le(r, 12)? as i32, 16)
        } else {
            // Regular objects store a signed 16-bit section number. Values
            // above 0x7FFF that are not the special negative values should be
            // treated as unsigned (objects with > 32767 sections).
            let n = i16_le(r, 12)?;
            (if n < -2 { n as u16 as i32 } else { n as i32 }, 14)
        };
        Ok(Symbol {
            index,
            name,
            value: u32_le(r, 8)?,
            section_number,
            typ: u16_le(r, rest)?,
            // `rest` is 14 or 16 and `r` is 18 or 20 bytes: constant, in-bounds indexes.
            storage_class: r[rest.wrapping_add(2)],
            number_of_aux: r[rest.wrapping_add(3)],
        })
    }

    /// Iterates over all symbol records, skipping aux records.
    pub fn symbols(&self) -> impl Iterator<Item = Result<Symbol<'a>>> + '_ {
        let mut i = 0u32;
        core::iter::from_fn(move || {
            if i >= self.num_symbols {
                return None;
            }
            let sym = self.symbol(i);
            match &sym {
                // saturating: if a corrupt aux count pushes past u32::MAX we just
                // stop iterating (i >= num_symbols), which is the right outcome.
                Ok(s) => i = i.saturating_add(1).saturating_add(s.number_of_aux as u32),
                Err(_) => i = self.num_symbols, // stop after an error
            }
            Some(sym)
        })
    }

    /// Reads the section-definition aux record following `sym`.
    pub fn section_definition_aux(&self, sym: &Symbol<'a>) -> Result<Option<SectionDefinitionAux>> {
        if sym.number_of_aux == 0 {
            return Ok(None);
        }
        // checked: `index + 1` of the last record (u32::MAX) must not wrap to record 0.
        let a = self.record(
            sym.index
                .checked_add(1)
                .ok_or_else(|| crate::ParseError("aux index overflow".into()))?,
        )?;
        let mut number = u16_le(a, 12)? as u32;
        if self.symbol_size == 20 {
            number |= (u16_le(a, 16)? as u32) << 16;
        }
        Ok(Some(SectionDefinitionAux {
            length: u32_le(a, 0)?,
            number_of_relocations: u16_le(a, 4)?,
            checksum: u32_le(a, 8)?,
            number,
            selection: a[14],
        }))
    }

    /// Reads the weak-external aux record following `sym`.
    pub fn weak_external_aux(&self, sym: &Symbol<'a>) -> Result<WeakExternalAux> {
        if sym.number_of_aux == 0 {
            parse_bail!("weak external {} has no aux record", sym.name);
        }
        // checked: `index + 1` of the last record (u32::MAX) must not wrap to record 0.
        let a = self.record(
            sym.index
                .checked_add(1)
                .ok_or_else(|| crate::ParseError("aux index overflow".into()))?,
        )?;
        Ok(WeakExternalAux {
            tag_index: u32_le(a, 0)?,
            characteristics: u32_le(a, 4)?,
        })
    }
}

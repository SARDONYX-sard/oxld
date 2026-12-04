// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reader for compiled resource files (`.res`), the output of `rc.exe`.
//!
//! A `.res` file is a sequence of entries, each a header followed by the
//! resource data (an icon, a string table, a version block, a manifest, ...):
//!
//! ```text
//! u32 DataSize        bytes of data after the header
//! u32 HeaderSize      bytes of this header (including the two fields above)
//! Type                ordinal or name (see `ResName`), e.g. 24 = RT_MANIFEST
//! Name                ordinal or name, e.g. 1, or "MYICON"
//! (pad to 4)
//! u32 DataVersion
//! u16 MemoryFlags     obsolete (moveable/pure/...), ignored by linkers
//! u16 LanguageId      e.g. 0x0409 = 1033 = English (United States)
//! u32 Version
//! u32 Characteristics
//! data[DataSize], then padding to a multiple of 4
//! ```
//!
//! An ordinal is stored as `0xFFFF, u16 id`; a name as a NUL-terminated
//! UTF-16 string. The file starts with an empty entry (32 bytes:
//! DataSize 0, HeaderSize 32, Type ordinal 0, Name ordinal 0) that marks it
//! as a 32-bit resource file.
//!
//! Reference: Microsoft docs, "RESOURCEHEADER structure".

use crate::bytes::{slice, u16_le, u32_le};
use crate::{ParseError, parse_bail};

type Result<T> = core::result::Result<T, ParseError>;

/// The 32-byte empty entry every 32-bit `.res` file starts with.
pub const RES_MAGIC: [u8; 32] = [
    0, 0, 0, 0, // DataSize = 0
    0x20, 0, 0, 0, // HeaderSize = 32
    0xff, 0xff, 0, 0, // Type = ordinal 0
    0xff, 0xff, 0, 0, // Name = ordinal 0
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Whether `data` is a `.res` file (decided by content, like link.exe: build
/// tools sometimes name it `.lib`, e.g. the `winres` crate).
pub fn is_res(data: &[u8]) -> bool {
    data.starts_with(&RES_MAGIC)
}

/// A resource type or name: a 16-bit ordinal or a UTF-16 string.
///
/// The derived order is the order of a resource directory: names first
/// (compared code unit by code unit), then ordinals ascending.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResName {
    /// e.g. `"MYDATA"` (rc.exe upper-cases names).
    Name(Vec<u16>),
    /// e.g. 3 = RT_ICON, 6 = RT_STRING, 16 = RT_VERSION, 24 = RT_MANIFEST.
    Id(u16),
}

impl core::fmt::Display for ResName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ResName::Id(n) => write!(f, "{n}"),
            ResName::Name(s) => f.write_str(&String::from_utf16_lossy(s)),
        }
    }
}

/// One resource from a `.res` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResEntry<'a> {
    pub typ: ResName,
    pub name: ResName,
    /// Windows language ID, e.g. 1033 (en-US), 1041 (ja-JP).
    pub language: u16,
    pub data: &'a [u8],
}

/// Reads a type/name field at `off`; returns the value and the offset after it.
fn read_name(data: &[u8], off: usize, end: usize) -> Result<(ResName, usize)> {
    let first = u16_le(data, off)?;
    if first == 0xffff {
        // `off + 4` fits: `u16_le` just read 2 bytes at `off + 2` below `end`.
        let id = u16_le(data, off.checked_add(2).ok_or_else(overflow)?)?;
        return Ok((ResName::Id(id), off.wrapping_add(4)));
    }
    let mut units = Vec::new();
    let mut o = off;
    loop {
        if o >= end {
            parse_bail!("unterminated resource name at {off:#x}");
        }
        let u = u16_le(data, o)?;
        o = o.checked_add(2).ok_or_else(overflow)?;
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Ok((ResName::Name(units), o))
}

fn overflow() -> ParseError {
    ParseError("offset overflow".into())
}

/// Rounds up to a multiple of 4, or `None` on overflow.
fn align4(v: usize) -> Option<usize> {
    v.checked_add(3).map(|x| x & !3)
}

/// Parses all entries of a `.res` file, skipping the leading empty entry.
pub fn parse(data: &[u8]) -> Result<Vec<ResEntry<'_>>> {
    if !is_res(data) {
        parse_bail!("not a 32-bit resource file");
    }
    let mut out = Vec::new();
    let mut off = RES_MAGIC.len();
    while off < data.len() {
        let data_size = u32_le(data, off)? as usize;
        let header_size = u32_le(data, off.checked_add(4).ok_or_else(overflow)?)? as usize;
        let header_end = off.checked_add(header_size).ok_or_else(overflow)?;
        if header_size < 16 || header_end > data.len() {
            parse_bail!("bad resource header size {header_size:#x} at {off:#x}");
        }
        let (typ, o) = read_name(data, off.wrapping_add(8), header_end)?;
        let (name, o) = read_name(data, o, header_end)?;
        // After the names: pad to 4, then DataVersion(4) MemoryFlags(2) LanguageId(2) ...
        let lang_off = align4(o)
            .and_then(|o| o.checked_add(6))
            .ok_or_else(overflow)?;
        if lang_off.checked_add(2).is_none_or(|e| e > header_end) {
            parse_bail!("truncated resource header at {off:#x}");
        }
        let language = u16_le(data, lang_off)?;
        let body = slice(data, header_end, data_size)?;
        // Null entries (`DataSize == 0` with ordinal 0 type) may appear as padding.
        if !(data_size == 0 && typ == ResName::Id(0)) {
            out.push(ResEntry {
                typ,
                name,
                language,
                data: body,
            });
        }
        off = header_end
            .checked_add(data_size)
            .and_then(align4)
            .ok_or_else(overflow)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a `.res` entry header + data, like rc.exe.
    fn entry(typ: &ResName, name: &ResName, lang: u16, data: &[u8]) -> Vec<u8> {
        let mut h = Vec::new();
        for n in [typ, name] {
            match n {
                ResName::Id(id) => {
                    h.extend(0xffffu16.to_le_bytes());
                    h.extend(id.to_le_bytes());
                }
                ResName::Name(s) => {
                    for u in s.iter().chain([&0]) {
                        h.extend(u.to_le_bytes());
                    }
                }
            }
        }
        while (h.len() + 8) % 4 != 0 {
            h.push(0);
        }
        h.extend(0u32.to_le_bytes()); // DataVersion
        h.extend(0x30u16.to_le_bytes()); // MemoryFlags
        h.extend(lang.to_le_bytes());
        h.extend(0u32.to_le_bytes()); // Version
        h.extend(0u32.to_le_bytes()); // Characteristics
        let mut v = (data.len() as u32).to_le_bytes().to_vec();
        v.extend(((h.len() + 8) as u32).to_le_bytes());
        v.extend(h);
        v.extend(data);
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
        v
    }

    #[test]
    fn parse_entries() {
        let named = ResName::Name("MYDATA".encode_utf16().collect());
        let mut f = RES_MAGIC.to_vec();
        f.extend(entry(&ResName::Id(10), &named, 1033, b"abc"));
        f.extend(entry(&ResName::Id(24), &ResName::Id(1), 1041, b"<xml/>"));
        let e = parse(&f).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(
            (&e[0].typ, &e[0].name, e[0].language, e[0].data),
            (&ResName::Id(10), &named, 1033, &b"abc"[..])
        );
        assert_eq!(
            (&e[1].name, e[1].language, e[1].data),
            (&ResName::Id(1), 1041, &b"<xml/>"[..])
        );
        assert_eq!(e[0].name.to_string(), "MYDATA");

        assert!(
            ResName::Name(vec![b'Z' as u16]) < ResName::Id(0),
            "names sort before ordinals"
        );

        // Truncated data must be an error, not a panic.
        assert!(parse(&f[..f.len() - 4]).is_err());
        assert!(!is_res(b"MZ"));
    }
}

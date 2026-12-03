//! Reader for static/import libraries (`.lib`), which use the Unix `ar` archive format.
//!
//! # File layout
//!
//! ```text
//! "!<arch>\n"                          8-byte magic
//! [header 60 B]["/"  member]           1st linker member: symbol index (big-endian)
//! [header 60 B]["/"  member]           2nd linker member: symbol index (little-endian, MS only)
//! [header 60 B]["//" member]           long names table (optional)
//! [header 60 B][foo.obj member]        ordinary members ...
//! [header 60 B][bar.obj member]
//! ```
//!
//! Each member starts on an even offset. The 60-byte member header is ASCII:
//! `name[16] date[12] uid[6] gid[6] mode[8] size[10] "`\n"`.
//!
//! The *symbol index* lets the linker answer "which member defines `printf`?"
//! without parsing every member. A linker loads a member only when it defines
//! a symbol that is currently undefined. e.g. linking `hello.obj` that calls
//! `printf` pulls in just the `printf.obj` member out of `libcmt.lib`.
//!
//! Try it: `lib /list libcmt.lib` or `dumpbin /linkermember:1 kernel32.lib`.

use crate::bytes::{add, cstr, mul, slice, u32_be};
use crate::{Result, parse_bail};

pub const ARCHIVE_MAGIC: &[u8; 8] = b"!<arch>\n";
/// "Thin" archives (GNU) store only paths, not member contents. Not supported by link.exe.
pub const THIN_ARCHIVE_MAGIC: &[u8; 8] = b"!<thin>\n";

const MEMBER_HEADER_SIZE: usize = 60;

/// Whether `data` looks like an archive.
pub fn is_archive(data: &[u8]) -> bool {
    data.starts_with(ARCHIVE_MAGIC)
}

#[derive(Debug)]
pub struct Archive<'a> {
    pub data: &'a [u8],
    /// Contents of the `//` member, used to resolve names like `/123`.
    long_names: &'a [u8],
    /// `(symbol name, member header offset)` pairs from the first linker member.
    pub symbols: Vec<(&'a str, u32)>,
}

/// One archive member.
#[derive(Debug, Clone, Copy)]
pub struct Member<'a> {
    /// e.g. `d:\agent\_work\...\printf.obj` or `KERNEL32.dll` (for import members).
    pub name: &'a str,
    /// The member contents (an object file or an import object).
    pub data: &'a [u8],
    /// Offset of the member header within the archive. Unique per member, so it
    /// is a convenient member ID.
    pub offset: u32,
}

impl<'a> Archive<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.starts_with(THIN_ARCHIVE_MAGIC) {
            parse_bail!("thin archives are not supported");
        }
        if !is_archive(data) {
            parse_bail!("not an archive");
        }
        let mut ar = Self { data, long_names: &[], symbols: Vec::new() };

        // Walk the special members at the beginning.
        let mut off = ARCHIVE_MAGIC.len();
        let mut seen_first_linker_member = false;
        // saturating: an offset near usize::MAX simply fails the bound check.
        while off.saturating_add(MEMBER_HEADER_SIZE) <= data.len() {
            let (raw_name, body) = ar.raw_member(off)?;
            match raw_name {
                "/" if !seen_first_linker_member => {
                    seen_first_linker_member = true;
                    ar.symbols = parse_first_linker_member(body)?;
                }
                "/" => {} // second linker member: same info, little-endian; ignored
                "//" => ar.long_names = body,
                _ => break, // ordinary members start here
            }
            off = next_member_offset(off, body.len())?;
        }
        Ok(ar)
    }

    /// Returns `(raw name field, body)` of the member header at `off`.
    fn raw_member(&self, off: usize) -> Result<(&'a str, &'a [u8])> {
        let hdr = slice(self.data, off, MEMBER_HEADER_SIZE)?;
        if &hdr[58..60] != b"`\n" {
            parse_bail!("corrupt archive member header at {off:#x}");
        }
        let name = core::str::from_utf8(&hdr[0..16])
            .map_err(|_| crate::ParseError("bad member name".into()))?
            .trim_end();
        let size: usize = core::str::from_utf8(&hdr[48..58])
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| crate::ParseError(format!("bad member size at {off:#x}")))?;
        Ok((name, slice(self.data, add(off, MEMBER_HEADER_SIZE)?, size)?))
    }

    /// Reads the member whose header starts at `offset` (as found in [`Self::symbols`]).
    pub fn member_at(&self, offset: u32) -> Result<Member<'a>> {
        let (raw_name, data) = self.raw_member(offset as usize)?;
        Ok(Member { name: self.resolve_name(raw_name)?, data, offset })
    }

    /// Iterates over all ordinary members (special `/` and `//` members skipped).
    pub fn members(&self) -> impl Iterator<Item = Result<Member<'a>>> + '_ {
        let mut off = ARCHIVE_MAGIC.len();
        core::iter::from_fn(move || {
            // saturating: see `parse`.
            while off.saturating_add(MEMBER_HEADER_SIZE) <= self.data.len() {
                let cur = off;
                let (raw_name, body) = match self.raw_member(cur) {
                    Ok(v) => v,
                    Err(e) => {
                        off = self.data.len();
                        return Some(Err(e));
                    }
                };
                // `body` was sliced from `data`, so this cannot overflow; on error stop anyway.
                off = next_member_offset(cur, body.len()).unwrap_or(usize::MAX);
                if raw_name == "/" || raw_name == "//" {
                    continue;
                }
                return Some(self.resolve_name(raw_name).map(|name| Member {
                    name,
                    data: body,
                    offset: cur as u32,
                }));
            }
            None
        })
    }

    /// Member names are either `foo.obj/` (short, `/`-terminated) or `/123`
    /// (offset into the long names table, entries terminated by `\0` or `/\n`).
    fn resolve_name(&self, raw: &'a str) -> Result<&'a str> {
        if let Some(digits) = raw.strip_prefix('/') {
            if let Ok(off) = digits.parse::<usize>() {
                let s = cstr(self.long_names, off)?;
                return Ok(s.split("/\n").next().unwrap_or(s));
            }
        }
        Ok(raw.strip_suffix('/').unwrap_or(raw))
    }
}

/// Members are 2-byte aligned.
///
/// e.g. header at 0x44, body 0x13 bytes => end 0x44 + 60 + 0x13 = 0x93 => next at 0x94.
fn next_member_offset(off: usize, body_len: usize) -> Result<usize> {
    // checked: `body_len` is the file-derived member size.
    let end = add(add(off, MEMBER_HEADER_SIZE)?, body_len)?;
    add(end, end & 1)
}

/// First linker member:
/// `u32be count; u32be offsets[count]; char names[]` (NUL-terminated, same order).
///
/// e.g. for kernel32.lib: `("__imp_ExitProcess", 0x1234), ("ExitProcess", 0x1234), ...`
/// — both names point to the same import member.
fn parse_first_linker_member(body: &[u8]) -> Result<Vec<(&str, u32)>> {
    let count = u32_be(body, 0)? as usize;
    // checked: `count` is file-derived; a huge value must not wrap to a small offset.
    let mut names_off = add(4, mul(count, 4)?)?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        // `i < count` and `4 + count * 4` did not overflow above, so neither can this.
        let member = u32_be(body, 4usize.wrapping_add(i.wrapping_mul(4)))?;
        let name = cstr(body, names_off)?;
        // `name` lies inside `body`, so `names_off + len + 1 <= body.len() + 1`: no overflow.
        names_off = names_off.wrapping_add(name.len()).wrapping_add(1);
        out.push((name, member));
    }
    Ok(out)
}

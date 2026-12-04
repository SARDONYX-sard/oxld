// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Little helpers to read/write little-endian integers from byte slices.
//!
//! COFF/PE is little-endian everywhere, except the archive "first linker
//! member" which is big-endian for historical (Unix `ar`) reasons.

use crate::{ParseError, Result};

/// Returns `data[off..off + len]` or an error instead of panicking.
#[inline]
pub fn slice(data: &[u8], off: usize, len: usize) -> Result<&[u8]> {
    off.checked_add(len)
        .and_then(|end| data.get(off..end))
        .ok_or_else(|| {
            ParseError(format!(
                "out of bounds read: offset {off:#x}, length {len:#x}"
            ))
        })
}

macro_rules! read_le {
    ($name:ident, $t:ty) => {
        #[doc = concat!("Reads a little-endian `", stringify!($t), "` at `off`.")]
        #[inline]
        pub fn $name(data: &[u8], off: usize) -> Result<$t> {
            let b = slice(data, off, size_of::<$t>())?;
            Ok(<$t>::from_le_bytes(b.try_into().unwrap()))
        }
    };
}

read_le!(u16_le, u16);
read_le!(u32_le, u32);
read_le!(u64_le, u64);
read_le!(i16_le, i16);

/// Reads a big-endian `u32` (used only by the archive first linker member).
#[inline]
pub fn u32_be(data: &[u8], off: usize) -> Result<u32> {
    let b = slice(data, off, 4)?;
    Ok(u32::from_be_bytes(b.try_into().unwrap()))
}

/// Reads a NUL-terminated string starting at `off`.
///
/// e.g. `b"ExitProcess\0KERNEL32.dll\0"` at offset 0 => `"ExitProcess"`.
pub fn cstr(data: &[u8], off: usize) -> Result<&str> {
    let rest = data
        .get(off..)
        .ok_or_else(|| ParseError(format!("string offset {off:#x} out of bounds")))?;
    let len = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    core::str::from_utf8(&rest[..len]).map_err(|_| ParseError("string is not valid UTF-8".into()))
}

/// Writes `v` as little-endian into `buf[off..]`.
///
/// Used only on buffers the linker sized itself, so an out-of-range `off` is a
/// linker bug: we let slice indexing panic rather than return an error.
/// (`off + N` cannot overflow: `off` is already a valid index into `buf`, and
/// a slice is never longer than `isize::MAX` bytes.)
#[inline]
pub fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..][..2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..][..4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..][..8].copy_from_slice(&v.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Overflow-checked offset arithmetic
// ---------------------------------------------------------------------------
//
// Offsets and counts read from input files are untrusted: a corrupt (or
// malicious) object can claim `PointerToSymbolTable = 0xFFFF_FFF0` and
// `NumberOfSymbols = 0x1000_0000`. With bare `+`/`*` that silently wraps in
// release builds (or panics in debug builds) and may index the wrong bytes.
// So file-derived arithmetic uses `checked_*` and turns overflow into a
// "corrupt file" error instead.

/// `a + b`, or a parse error on overflow. Use for file-derived offsets.
#[inline]
pub fn add(a: usize, b: usize) -> Result<usize> {
    a.checked_add(b)
        .ok_or_else(|| ParseError(format!("offset overflow: {a:#x} + {b:#x}")))
}

/// `a * b`, or a parse error on overflow. Use for `count * entry_size`.
#[inline]
pub fn mul(a: usize, b: usize) -> Result<usize> {
    a.checked_mul(b)
        .ok_or_else(|| ParseError(format!("size overflow: {a:#x} * {b:#x}")))
}

/// Rounds `v` up to a multiple of `align` (`align` must be a power of two).
/// Returns `None` if the result does not fit in `u64`.
///
/// e.g. `align_to(0x1234, 0x1000) == Some(0x2000)`, `align_to(0x2000, 0x1000) == Some(0x2000)`.
///
/// `checked_add`: `v + align - 1` can overflow for `v` near `u64::MAX`;
/// `wrapping_sub`: `align - 1` cannot underflow for a power of two (>= 1), the
/// wrapping form just documents that no check is needed.
#[inline]
pub const fn align_to(v: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    let mask = align.wrapping_sub(1);
    match v.checked_add(mask) {
        Some(x) => Some(x & !mask),
        None => None,
    }
}

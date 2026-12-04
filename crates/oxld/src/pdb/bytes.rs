// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Little-endian readers/writers used by the PDB code.

use crate::err;
use crate::error::Lnk;
use crate::error::Result;

/// Little-endian appends to a growing buffer.
pub(super) trait Put {
    fn u16(&mut self, v: u16);
    fn u32(&mut self, v: u32);
    /// NUL-terminated string.
    fn cstr(&mut self, s: &[u8]);
    /// Zero-pads to a multiple of 4 (most PDB structures are 4-aligned).
    fn align4(&mut self);
}

impl Put for Vec<u8> {
    fn u16(&mut self, v: u16) {
        self.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.extend_from_slice(&v.to_le_bytes());
    }
    fn cstr(&mut self, s: &[u8]) {
        self.extend_from_slice(s);
        self.push(0);
    }
    fn align4(&mut self) {
        while !self.len().is_multiple_of(4) {
            self.push(0);
        }
    }
}

pub(crate) fn rd16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn rd32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Overwrites a u32 at `off`. Callers only patch offsets inside records they
/// built (so in bounds); out-of-range writes are ignored instead of panicking.
pub(crate) fn wr32(b: &mut [u8], off: usize, v: u32) {
    if let Some(s) = off.checked_add(4).and_then(|e| b.get_mut(off..e)) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

pub(crate) fn wr16(b: &mut [u8], off: usize, v: u16) {
    if let Some(s) = off.checked_add(2).and_then(|e| b.get_mut(off..e)) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// NUL-terminated string starting at `off` (without the NUL; to the end if none).
pub(crate) fn cstr_at(b: &[u8], off: usize) -> &[u8] {
    let s = b.get(off..).unwrap_or_default();
    s.iter().position(|&c| c == 0).map_or(s, |n| &s[..n])
}

/// A length as u32. PDB sizes are 32-bit; anything over 4 GiB cannot be stored.
pub(super) fn len32(n: usize) -> Result<u32> {
    u32::try_from(n).map_err(|_| err!("LINK", Lnk::PdbWrite, "PDB stream larger than 4 GiB"))
}

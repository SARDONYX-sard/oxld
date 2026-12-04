// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Section rules: output section names, order and characteristics, and
//! checked address arithmetic.

use oxld_coff::consts::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    IMAGE_SCN_OBJECT_ONLY_MASK,
};

use crate::bail;
use crate::error::Lnk;
use crate::error::Result;

use super::{FILE_ALIGN, MAX_IMAGE_SIZE};

/// Output section name for an input section name: strip `$...`, then follow `/MERGE` rules.
///
/// e.g. `.xdata$x` => `.xdata` => (`.xdata=.rdata`) => `.rdata`.
pub(super) fn output_section_name<'a>(name: &'a str, merges: &'a [(String, String)]) -> &'a str {
    let mut cur = name.split_once('$').map_or(name, |(base, _)| base);
    // Bounded loop guards against cycles like `/MERGE:.a=.b /MERGE:.b=.a`.
    for _ in 0..16 {
        match merges.iter().find(|(from, _)| from == cur) {
            Some((_, to)) if to != cur => cur = to,
            _ => break,
        }
    }
    cur
}

/// Preferred position of well-known sections, mimicking link.exe's output order.
/// Unknown sections go between `.pdata` and `.rsrc`, in first-seen order.
pub(super) fn section_rank(name: &str, characteristics: u32) -> u32 {
    match name {
        ".text" => 0,
        ".rdata" => 1,
        ".data" => 2,
        ".pdata" => 3,
        ".tls" => 5,
        ".rsrc" => 6,
        _ if characteristics & IMAGE_SCN_MEM_DISCARDABLE != 0 => 7,
        _ => 4,
    }
}

/// Image characteristics of an output section, from the OR of its chunks.
pub(super) fn output_characteristics(name: &str, or_of_chunks: u32) -> u32 {
    let mut c = or_of_chunks & !IMAGE_SCN_OBJECT_ONLY_MASK;
    // Initialized data wins over uninitialized when both were merged (e.g. `.data` + `.bss`).
    if c & (IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_CNT_CODE) != 0 {
        c &= !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
    }
    // link.exe treats `.CRT` as read-only data (lld/COFF/Writer.cpp does the same).
    if name == ".CRT" {
        c = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    }
    if c & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE) == 0 {
        c |= IMAGE_SCN_MEM_READ;
    }
    c
}

/// Rounds up to a power-of-two alignment, failing (instead of wrapping) on overflow.
pub(super) fn align_u32(v: u32, align: u32) -> Result<u32> {
    match oxld_coff::bytes::align_to(v as u64, align as u64) {
        Some(x) if x < MAX_IMAGE_SIZE => Ok(x as u32),
        _ => bail!(
            "LINK",
            Lnk::ImageTooLarge,
            "image size exceeds maximum allowable size ({MAX_IMAGE_SIZE:#x})"
        ),
    }
}

/// `a + b` for image offsets/RVAs; fails with LNK1248 instead of wrapping.
pub(super) fn add_u32(a: u32, b: u32) -> Result<u32> {
    match a.checked_add(b) {
        Some(x) if (x as u64) < MAX_IMAGE_SIZE => Ok(x),
        _ => bail!(
            "LINK",
            Lnk::ImageTooLarge,
            "image size exceeds maximum allowable size ({MAX_IMAGE_SIZE:#x})"
        ),
    }
}

/// Size of everything before the first section's data:
/// DOS header + stub (0x80) + "PE\0\0" (4) + COFF header (20) + optional header
/// (`opt_size`: 240 for PE32+, 224 for PE32) + 40 bytes per section header.
pub fn headers_size(num_sections: u32, opt_size: u32) -> u32 {
    // Small constants only (num_sections <= 96 by spec), cannot overflow.
    let raw = 0x80u32
        .wrapping_add(4)
        .wrapping_add(20)
        .wrapping_add(opt_size)
        .wrapping_add(num_sections.wrapping_mul(40));
    // align: `raw` is tiny, so `checked`/`wrapping` distinctions do not matter here.
    raw.wrapping_add(FILE_ALIGN - 1) & !(FILE_ALIGN - 1)
}

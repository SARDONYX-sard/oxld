// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hashes for the TPI hash stream.

use crate::pdb::{cstr_at, hash_v1, rd16};

use super::records::LeafKind;
use super::records::numeric_len;

/// CRC-32 (reflected, polynomial 0xEDB88320) without the final inversion,
/// starting from 0: LLVM's `JamCRC(0)` (`hashBufv8` in Microsoft's code).
pub(super) fn jam_crc(data: &[u8]) -> u32 {
    crc_update(0, data)
}

/// The CRC-32 loop from a given starting value.
pub(super) fn crc_update(init: u32, data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    let mut crc = init;
    for &b in data {
        crc = (crc >> 8) ^ TABLE[((crc ^ u32::from(b)) & 0xff) as usize];
    }
    crc
}

/// Hash of a type record for the TPI hash stream. Debuggers use it to find a
/// struct's full definition from a forward declaration by name, so named
/// struct/class/union/enum records hash their name; others hash their bytes.
pub(crate) fn type_record_hash(rec: &[u8]) -> u32 {
    let kind = LeafKind::of(rec).unwrap_or(LeafKind::from_u16(0));
    let body = rec.get(4..).unwrap_or_default();
    // Offset of the name in the body (after the numeric size leaf, if any).
    let name_off = match kind {
        LeafKind::CLASS | LeafKind::STRUCTURE | LeafKind::INTERFACE => {
            Some(16 + numeric_len(body.get(16..).unwrap_or_default()))
        }
        LeafKind::UNION => Some(8 + numeric_len(body.get(8..).unwrap_or_default())),
        LeafKind::ENUM => Some(12),
        LeafKind::UDT_SRC_LINE | LeafKind::UDT_MOD_SRC_LINE => {
            // Hash of the 4 bytes of the UDT's type index.
            return hash_v1(body.get(..4).unwrap_or_default());
        }
        _ => None,
    };
    let Some(name_off) = name_off else {
        return jam_crc(rec);
    };
    // Class options: 0x80 forward reference, 0x100 scoped, 0x200 has unique name.
    let opts = rd16(body, 2).unwrap_or(0);
    let forward = opts & 0x80 != 0;
    let scoped = opts & 0x100 != 0;
    let has_unique = opts & 0x200 != 0;
    let name = cstr_at(body, name_off);
    let unique = cstr_at(body, name_off.saturating_add(name.len()).saturating_add(1));
    let anon = has_unique
        && (name == b"<unnamed-tag>"
            || name == b"__unnamed"
            || name.ends_with(b"::<unnamed-tag>")
            || name.ends_with(b"::__unnamed"));
    if !forward && !scoped && !anon {
        hash_v1(name)
    } else if !forward && has_unique && !anon {
        hash_v1(unique)
    } else {
        jam_crc(rec)
    }
}

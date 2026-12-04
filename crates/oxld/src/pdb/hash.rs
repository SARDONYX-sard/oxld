// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hashes and GUIDs: the PDB name hash and the image/PDB signature.

/// The PDB string hash ("V1", `hashStringV1` in LLVM, `Hasher::lhashPbCb` in
/// Microsoft's reference code). Used by the name tables and symbol hashes, so
/// it must match bit for bit or lookups fail.
///
/// XOR of the little-endian 32-bit words, then of a trailing 16-bit word and
/// byte; then case folding (`| 0x20202020`, so lookups ignore ASCII case) and
/// two shift-XOR mixing steps.
pub(crate) fn hash_v1(s: &[u8]) -> u32 {
    let mut r = 0u32;
    let (words, mut rem) = s.as_chunks::<4>();
    for w in words {
        r ^= u32::from_le_bytes(*w);
    }
    if rem.len() >= 2 {
        r ^= u32::from(u16::from_le_bytes([rem[0], rem[1]]));
        rem = &rem[2..];
    }
    if let [b] = rem {
        r ^= u32::from(*b);
    }
    r |= 0x2020_2020;
    r ^= r >> 11;
    r ^ (r >> 16)
}

/// Random-looking GUID for a normal link (a new one per link, so a stale
/// PDB never matches a new image). Built from std's per-process random hash
/// keys plus the time, to avoid a dependency on an RNG crate.
pub(super) fn random_guid() -> [u8; 16] {
    use std::hash::{BuildHasher, Hasher};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut g = [0u8; 16];
    for (i, half) in g.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(nanos);
        h.write_u32(std::process::id());
        h.write_usize(i);
        half.copy_from_slice(&h.finish().to_le_bytes());
    }
    as_guid_v4(g)
}

/// GUID of a reproducible (`/Brepro`) image: a 128-bit hash of its bytes.
pub(crate) fn content_guid(image: &[u8]) -> [u8; 16] {
    as_guid_v4(xxhash_rust::xxh3::xxh3_128(image).to_le_bytes())
}

/// Sets the RFC 4122 "version 4 (random)" bits, like any generated GUID.
/// Byte 7 is the high byte of `Data3` (stored little-endian); byte 8 starts `Data4`.
fn as_guid_v4(mut g: [u8; 16]) -> [u8; 16] {
    g[7] = (g[7] & 0x0f) | 0x40;
    g[8] = (g[8] & 0x3f) | 0x80;
    g
}

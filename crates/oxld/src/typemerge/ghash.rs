// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Deduplicating records across sources by global (content) hashes.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use rayon::prelude::*;

use crate::pdb::{rd32, wr16, wr32};

use super::records::{FIRST_INDEX, LF_PAD0, LeafKind, RefKind, is_id_kind, type_record_refs};
use super::source::{TypeMap, TypeSource, ref_position};
use super::stream::TypeStream;

/// A record padded to 4 bytes with `LF_PAD` bytes (`0xF3 0xF2 0xF1`), as the
/// PDB requires, with its length field fixed.
pub(super) fn padded(rec: &[u8]) -> Vec<u8> {
    let mut v = rec.to_vec();
    while !v.len().is_multiple_of(4) {
        let left = 4 - v.len() % 4;
        v.push(LF_PAD0 + left as u8);
    }
    let len = (v.len() - 2) as u16; // records are < 64 KiB by format
    wr16(&mut v, 0, len);
    v
}

/// "Global hashes" of one source's records: a 128-bit hash of each record
/// in which every type index is replaced by the hash of the record it points
/// to. Two records get the same hash exactly when they would be identical
/// after merging (barring a 2^-128 collision), wherever they come from, so
/// hashes can be computed for all sources in parallel and deduplication
/// becomes a hash table lookup (the "ghash" technique of lld).
fn global_hashes(src: &TypeSource) -> Vec<u128> {
    let mut out: Vec<u128> = Vec::with_capacity(src.recs.len());
    let mut refs: Vec<(usize, RefKind)> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    for rec in &src.recs {
        let rec = padded(rec);
        let kind = LeafKind::of(&rec).unwrap_or(LeafKind::from_u16(0));
        refs.clear();
        type_record_refs(kind, &rec[4..], &mut refs);
        refs.sort_unstable_by_key(|r| r.0);
        buf.clear();
        let mut last = 0usize;
        for &(off, k) in &refs {
            let pos = off.saturating_add(4);
            let Some(ti) = rd32(&rec, pos) else { continue };
            if pos < last {
                continue; // overlapping positions in a malformed record
            }
            buf.extend_from_slice(&rec[last..pos]);
            last = pos.saturating_add(4);
            // The tag keeps built-in indices, references and invalid ones
            // apart. Only earlier records (positions < `out.len()`) count.
            let target = ref_position(src.split, out.len(), ti, k).map(|p| out[p]);
            match (ti < FIRST_INDEX, target) {
                (true, _) => {
                    buf.push(0);
                    buf.extend_from_slice(&ti.to_le_bytes());
                }
                (false, Some(h)) => {
                    buf.push(if k == RefKind::Id { 2 } else { 1 });
                    buf.extend_from_slice(&h.to_le_bytes());
                }
                // A later or out-of-range index: becomes 0 when merged.
                (false, None) => buf.push(3),
            }
        }
        buf.extend_from_slice(&rec[last..]);
        out.push(xxhash_rust::xxh3::xxh3_128(&buf));
    }
    out
}

/// Hasher for keys that already are uniformly distributed hashes (ghashes):
/// uses their low 64 bits as is.
#[derive(Default)]
struct GhashHasher(u64);

impl Hasher for GhashHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        // Only `write_u128` is used for `u128` keys; fold anything else.
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }
    fn write_u128(&mut self, v: u128) {
        self.0 = v as u64; // truncation intended: low half of the hash
    }
}

/// Merges sources' type records: the TPI, the IPI, and one map per source.
pub(super) fn merge_sources(sources: &[TypeSource]) -> (TypeStream, TypeStream, Vec<TypeMap>) {
    // 1. Hash every record (parallel over sources).
    let ghashes: Vec<Vec<u128>> = sources.par_iter().map(global_hashes).collect();

    // 2. Number the distinct records in first-seen order (sequential: this
    //    decides the indices, so it must not depend on thread timing).
    //    `firsts` remembers (source, position) of each first occurrence.
    let total: usize = ghashes.iter().map(Vec::len).sum();
    let mut seen: HashMap<u128, u32, BuildHasherDefault<GhashHasher>> =
        HashMap::with_capacity_and_hasher(total, BuildHasherDefault::default());
    let mut firsts: [Vec<(usize, usize)>; 2] = [Vec::new(), Vec::new()];
    let mut maps: Vec<TypeMap> = Vec::with_capacity(sources.len());
    for (si, (src, hashes)) in sources.iter().zip(&ghashes).enumerate() {
        let mut map = Vec::with_capacity(src.recs.len());
        for (ri, (rec, &h)) in src.recs.iter().zip(hashes).enumerate() {
            let is_id = LeafKind::of(rec).is_some_and(is_id_kind);
            let entry = *seen.entry(h).or_insert_with(|| {
                let list = &mut firsts[usize::from(is_id)];
                list.push((si, ri));
                // Fewer than 2^31 records: the PDB could not hold more.
                let ti = FIRST_INDEX.wrapping_add((list.len() - 1) as u32);
                if is_id { ti | TypeMap::ID_BIT } else { ti }
            });
            map.push(entry);
        }
        maps.push(TypeMap {
            map,
            split: src.split,
        });
    }

    // 3. Build each distinct record with its indices rewritten (parallel).
    let build = |list: &[(usize, usize)]| -> TypeStream {
        let records: Vec<Vec<u8>> = list
            .par_iter()
            .map(|&(si, ri)| {
                let src = &sources[si];
                let map = &maps[si];
                let mut v = padded(src.recs[ri]);
                let mut refs = Vec::new();
                type_record_refs(
                    LeafKind::of(&v).unwrap_or(LeafKind::from_u16(0)),
                    &v[4..],
                    &mut refs,
                );
                for (off, k) in refs {
                    let pos = off.saturating_add(4);
                    if let Some(ti) = rd32(&v, pos) {
                        // Only earlier records are mapped (later ones: 0),
                        // matching what the hash assumed.
                        let earlier =
                            ti < FIRST_INDEX || ref_position(src.split, ri, ti, k).is_some();
                        wr32(&mut v, pos, if earlier { map.get(ti, k) } else { 0 });
                    }
                }
                v
            })
            .collect();
        TypeStream::from_records(records)
    };
    let (tpi, ipi) = rayon::join(|| build(&firsts[0]), || build(&firsts[1]));
    (tpi, ipi, maps)
}

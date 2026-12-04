// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The PDB info stream, the named stream map and the `/names` string table.

use rustc_hash::FxHashMap;

use crate::error::Result;

use super::bytes::Put;
use super::bytes::{cstr_at, len32};
use super::hash::hash_v1;

/// The `/names` stream: every distinct string (mostly source file paths),
/// referenced from elsewhere by byte offset, plus a hash table to find them.
///
/// ```text
/// u32 Signature 0xEFFEEFFE, u32 HashVersion 1, u32 ByteSize
/// strings: "\0" then each string NUL-terminated (offset 0 = "")
/// u32 BucketCount, u32 Buckets[BucketCount] (string offsets; 0 = empty)
/// u32 NameCount
/// ```
#[derive(Default)]
pub(super) struct NameTable<'a> {
    buf: Vec<u8>,
    pub(super) map: FxHashMap<&'a [u8], u32>,
    pub(super) order: Vec<(&'a [u8], u32)>,
}

impl<'a> NameTable<'a> {
    /// Offset of `s`, adding it if new. e.g. first insert of `"a.c"` => 1.
    pub(super) fn insert(&mut self, s: &'a [u8]) -> Result<u32> {
        if self.buf.is_empty() {
            self.buf.push(0);
        }
        if s.is_empty() {
            return Ok(0);
        }
        if let Some(&o) = self.map.get(s) {
            return Ok(o);
        }
        let o = len32(self.buf.len())?;
        self.buf.cstr(s);
        self.map.insert(s, o);
        self.order.push((s, o));
        Ok(o)
    }

    pub(super) fn serialize(mut self) -> Result<Vec<u8>> {
        if self.buf.is_empty() {
            self.buf.push(0);
        }
        let n = self.order.len();
        let buckets = bucket_count(n);
        let mut table = vec![0u32; buckets];
        // Linear probing from `hash % buckets`. Lookups do the same, so the
        // insertion order does not matter.
        for &(s, off) in &self.order {
            let h = hash_v1(s) as usize;
            for i in 0..buckets {
                let slot = (h.wrapping_add(i)) % buckets;
                if table[slot] == 0 {
                    table[slot] = off;
                    break;
                }
            }
        }
        let mut v: Vec<u8> = Vec::new();
        v.u32(0xEFFE_EFFE);
        v.u32(1); // HashVersion: hash_v1
        v.u32(len32(self.buf.len())?);
        v.extend_from_slice(&self.buf);
        v.u32(len32(buckets)?);
        for b in table {
            v.u32(b);
        }
        v.u32(len32(n)?);
        Ok(v)
    }
}

/// Hash bucket count for `n` strings, from the table in LLVM's
/// `PDBStringTableBuilder` (which matches Microsoft's): the first entry whose
/// string count is >= `n`. Roughly 2n, so the table stays half empty.
pub(super) fn bucket_count(n: usize) -> usize {
    const T: &[(usize, usize)] = &[
        (0, 1),
        (1, 2),
        (2, 4),
        (4, 7),
        (6, 11),
        (9, 17),
        (13, 26),
        (20, 40),
        (31, 61),
        (46, 92),
        (70, 139),
        (105, 209),
        (157, 314),
        (236, 472),
        (355, 709),
        (532, 1064),
        (799, 1597),
        (1198, 2396),
        (1798, 3595),
        (2697, 5393),
        (4045, 8090),
        (6068, 12136),
        (9103, 18205),
        (13654, 27308),
        (20482, 40963),
        (30723, 61445),
        (46084, 92168),
        (69127, 138253),
        (103690, 207380),
        (155536, 311071),
        (233304, 466607),
        (349956, 699911),
        (524934, 1049867),
        (787401, 1574801),
        (1181101, 2362202),
        (1771652, 3543304),
        (2657479, 5314957),
        (3986218, 7972436),
        (5979328, 11958655),
        (8968992, 17937983),
        (13453488, 26906975),
        (20180232, 40360463),
        (30270348, 60540695),
        (45405522, 90811043),
        (68108283, 136216565),
        (102162424, 204324848),
        (153243637, 306487273),
        (229865455, 459730910),
        (344798183, 689596366),
        (517197275, 1034394550),
        (775795913, 1551591826),
        (1163693870, 2327387740),
    ];
    let i = T.partition_point(|&(k, _)| k < n);
    T.get(i).map_or(usize::MAX / 2, |&(_, b)| b)
}

/// The named stream map in the PDB info stream: stream name -> stream index,
/// e.g. `"/names"` -> 6. Serialized as LLVM's/Microsoft's closed hash table:
///
/// ```text
/// u32 StringBytes, names (NUL-terminated)
/// u32 Size, u32 Capacity
/// present bit vector: u32 word count, words      (bit i = bucket i used)
/// deleted bit vector: u32 word count, words      (always empty here)
/// (u32 key = name offset, u32 value = stream index) per used bucket
/// ```
///
/// Capacity starts at 1 and grows to `2 * maxLoad` once `size >= maxLoad`
/// (`maxLoad = capacity * 2 / 3 + 1`), rehashing in bucket order; the bucket
/// is `(u16)hash_v1(name) % capacity` with linear probing.
pub(super) fn named_stream_map(names: &[(&str, u32)]) -> Vec<u8> {
    let mut strings: Vec<u8> = Vec::new();
    let mut table: Vec<Option<(u32, u32)>> = vec![None; 1];
    let hash = |strings: &[u8], key: u32| u32::from(hash_v1(cstr_at(strings, key as usize)) as u16);
    let insert = |table: &mut Vec<Option<(u32, u32)>>, strings: &[u8], key: u32, val: u32| {
        let cap = table.len();
        let mut i = hash(strings, key) as usize % cap;
        while table[i].is_some() {
            i = (i + 1) % cap;
        }
        table[i] = Some((key, val));
    };
    let mut size = 0usize;
    for &(name, stream) in names {
        let key = strings.len() as u32; // a few short names
        strings.cstr(name.as_bytes());
        insert(&mut table, &strings, key, stream);
        size += 1;
        let max_load = table.len() * 2 / 3 + 1;
        if size >= max_load {
            let old = std::mem::replace(&mut table, vec![None; max_load * 2]);
            for (k, v) in old.into_iter().flatten() {
                insert(&mut table, &strings, k, v);
            }
        }
    }
    let mut v: Vec<u8> = Vec::new();
    v.u32(strings.len() as u32);
    v.extend_from_slice(&strings);
    v.u32(size as u32);
    v.u32(table.len() as u32);
    // Present bit vector: only as many words as needed for the last set bit.
    let last = table.iter().rposition(Option::is_some).map_or(0, |i| i + 1);
    let words = last.div_ceil(32);
    v.u32(words as u32);
    for w in 0..words {
        let mut word = 0u32;
        for b in 0..32 {
            if table.get(w * 32 + b).is_some_and(Option::is_some) {
                word |= 1 << b;
            }
        }
        v.u32(word);
    }
    v.u32(0); // deleted bit vector: no words
    for (k, val) in table.iter().flatten() {
        v.u32(*k);
        v.u32(*val);
    }
    v
}

/// PDB info stream (stream 1): identifies the PDB and lists named streams.
///
/// ```text
/// u32 Version 20000404 (VC70), u32 Signature (a timestamp), u32 Age, GUID[16]
/// named stream map, u32 0 ("niMac", unused)
/// u32 feature signatures: 20140508 (VC140) = the IPI stream is in use
/// ```
pub(super) fn info_stream(
    signature: u32,
    age: u32,
    guid: [u8; 16],
    named: &[(&str, u32)],
    has_ipi: bool,
) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    v.u32(20000404);
    v.u32(signature);
    v.u32(age);
    v.extend_from_slice(&guid);
    v.extend(named_stream_map(named));
    v.u32(0);
    if has_ipi {
        v.u32(20140508);
    }
    v
}

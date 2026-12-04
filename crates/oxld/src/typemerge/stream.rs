// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A merged type stream (TPI or IPI) and its serialized form.

use rayon::prelude::*;

use super::hash::type_record_hash;
use super::records::FIRST_INDEX;

/// A merged type stream (TPI or IPI).
#[derive(Default)]
pub(crate) struct TypeStream {
    /// All records, each 4-aligned, starting with its u16 length.
    pub bytes: Vec<u8>,
    /// Start of record `i` (type index `0x1000 + i`) in `bytes`.
    pub offsets: Vec<u32>,
}

impl TypeStream {
    /// Number of records.
    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    /// The record of type index `ti`, if it is in this stream.
    pub fn record(&self, ti: u32) -> Option<&[u8]> {
        let i = ti.checked_sub(FIRST_INDEX)? as usize;
        let start = *self.offsets.get(i)? as usize;
        let end = self
            .offsets
            .get(i.wrapping_add(1))
            .map_or(self.bytes.len(), |&e| e as usize);
        self.bytes.get(start..end)
    }

    /// Concatenates records (in index order).
    pub(super) fn from_records(records: Vec<Vec<u8>>) -> Self {
        let mut t = Self::default();
        t.bytes.reserve(records.iter().map(Vec::len).sum());
        for r in records {
            // Stream sizes are checked against 4 GiB in `pdb::write`.
            t.offsets.push(t.bytes.len() as u32);
            t.bytes.extend_from_slice(&r);
        }
        t
    }

    /// The stream (header + records) and its hash stream.
    ///
    /// Hash stream: per record `hash % 0x3FFFF` (u32), then "index offsets":
    /// (type index, byte offset) pairs, one at every 8 KiB of records, so a
    /// reader can seek near a type without scanning from the start.
    pub fn serialize(&self, hash_stream: u16) -> (Vec<u8>, Vec<u8>) {
        const BUCKETS: u32 = 0x3FFFF;
        let n = self.len();
        let hash_values: Vec<u32> = (0..n)
            .into_par_iter()
            .map(|i| {
                let rec = self
                    .record(FIRST_INDEX.wrapping_add(i as u32))
                    .unwrap_or_default();
                type_record_hash(rec) % BUCKETS
            })
            .collect();
        let mut hs: Vec<u8> = Vec::with_capacity(n * 4);
        for h in &hash_values {
            hs.extend_from_slice(&h.to_le_bytes());
        }
        let mut index_offsets = 0u32;
        for (i, &off) in self.offsets.iter().enumerate() {
            // An entry for the first record and for each record that starts a
            // new 8 KiB block, like LLVM's `updateTypeIndexOffsets`.
            let end = self
                .offsets
                .get(i + 1)
                .copied()
                .unwrap_or(self.bytes.len() as u32);
            let block = end / 8192;
            if i == 0 || block > off / 8192 {
                hs.extend_from_slice(&FIRST_INDEX.wrapping_add(i as u32).to_le_bytes());
                hs.extend_from_slice(&off.to_le_bytes());
                index_offsets = index_offsets.wrapping_add(1);
            }
        }
        let hv_len = (n * 4) as u32;

        let mut v: Vec<u8> = Vec::with_capacity(56 + self.bytes.len());
        let mut put = |x: u32| v.extend_from_slice(&x.to_le_bytes());
        put(20040203); // Version: V80
        put(56); // HeaderSize
        put(FIRST_INDEX); // TypeIndexBegin
        put(FIRST_INDEX.wrapping_add(n as u32)); // TypeIndexEnd
        put(self.bytes.len() as u32); // TypeRecordBytes
        let idx = if n == 0 { 0xFFFF } else { hash_stream };
        put(u32::from(idx) | 0xFFFF_0000); // HashStreamIndex, HashAuxStreamIndex (none)
        put(4); // HashKeySize
        put(BUCKETS); // NumHashBuckets
        put(0); // HashValueBuffer.Off
        put(hv_len); // HashValueBuffer.Length
        put(hv_len); // IndexOffsetBuffer.Off (after the empty adjust buffer)
        put(index_offsets.wrapping_mul(8)); // IndexOffsetBuffer.Length
        put(hv_len); // HashAdjBuffer.Off
        put(0); // HashAdjBuffer.Length
        v.extend_from_slice(&self.bytes);
        (v, if n == 0 { Vec::new() } else { hs })
    }
}

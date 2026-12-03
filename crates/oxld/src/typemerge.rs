//! Merging CodeView type records (`.debug$T`) into the PDB's TPI and IPI streams.
//!
//! # What is being merged
//!
//! Each object's `.debug$T` section is a list of type records, numbered from
//! 0x1000 in order: e.g. `0x1000 = LF_ARGLIST (int)`, `0x1001 =
//! LF_PROCEDURE (returns void, args 0x1000)`, `0x1002 = LF_STRUCTURE "Point"`.
//! Records refer to earlier records by these numbers ("type indices");
//! indices below 0x1000 are built-in types (`0x74` = `int`, `0x603` = `char*`).
//!
//! The PDB has two such lists for the whole program:
//!
//! - TPI: types (structs, pointers, function signatures, ...).
//! - IPI: "IDs" (`LF_FUNC_ID` = a function name + its type, `LF_STRING_ID`,
//!   `LF_BUILDINFO`, `LF_UDT_SRC_LINE`, ...), referenced by symbols such as
//!   inline sites.
//!
//! Every object declares the same common types (`std::string`, `Point` from a
//! shared header, ...). Merging appends each record to TPI or IPI after
//! rewriting the indices it contains into the merged numbering, and reuses an
//! existing record when an identical one (same bytes after rewriting) is
//! already there. Because a record only refers to earlier records,
//! processing in order is enough: identical types end up with identical bytes.
//!
//! The per-object result is a [`TypeMap`]: object index -> merged index, used
//! to rewrite the type indices inside that object's symbols.
//!
//! Objects compiled with `/Zi` keep their types in a separate PDB
//! (`LF_TYPESERVER2`) and precompiled-header objects share them (`LF_PRECOMP`);
//! neither is supported, so their symbols lose type information.
//!
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! The positions of type indices in each record follow LLVM's
//! `llvm/lib/DebugInfo/CodeView/TypeIndexDiscovery.cpp`; the TPI hash
//! values follow `llvm/lib/DebugInfo/PDB/Native/TpiHashing.cpp` and
//! `TpiStreamBuilder.cpp` (Copyright (c) LLVM Project contributors).

use rayon::prelude::*;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use crate::ids::FileId;
use crate::pdb::{cstr_at, hash_v1, rd16, rd32, wr16, wr32};
use crate::resolve::Linker;

/// Type record kinds (`LEAF_ENUM_e` in `cvinfo.h`) used here.
#[allow(
    dead_code,
    reason = "a reference table; not every kind is used by name"
)]
pub(crate) mod leaf {
    pub const LF_VTSHAPE: u16 = 0x000a;
    pub const LF_ENDPRECOMP: u16 = 0x0014;
    pub const LF_MODIFIER: u16 = 0x1001;
    pub const LF_POINTER: u16 = 0x1002;
    pub const LF_PROCEDURE: u16 = 0x1008;
    pub const LF_MFUNCTION: u16 = 0x1009;
    pub const LF_ARGLIST: u16 = 0x1201;
    pub const LF_FIELDLIST: u16 = 0x1203;
    pub const LF_BITFIELD: u16 = 0x1205;
    pub const LF_METHODLIST: u16 = 0x1206;
    pub const LF_BCLASS: u16 = 0x1400;
    pub const LF_VBCLASS: u16 = 0x1401;
    pub const LF_IVBCLASS: u16 = 0x1402;
    pub const LF_INDEX: u16 = 0x1404;
    pub const LF_VFUNCTAB: u16 = 0x1409;
    pub const LF_ENUMERATE: u16 = 0x1502;
    pub const LF_ARRAY: u16 = 0x1503;
    pub const LF_CLASS: u16 = 0x1504;
    pub const LF_STRUCTURE: u16 = 0x1505;
    pub const LF_UNION: u16 = 0x1506;
    pub const LF_ENUM: u16 = 0x1507;
    pub const LF_PRECOMP: u16 = 0x1509;
    pub const LF_MEMBER: u16 = 0x150d;
    pub const LF_STMEMBER: u16 = 0x150e;
    pub const LF_METHOD: u16 = 0x150f;
    pub const LF_NESTTYPE: u16 = 0x1510;
    pub const LF_ONEMETHOD: u16 = 0x1511;
    pub const LF_TYPESERVER2: u16 = 0x1515;
    pub const LF_INTERFACE: u16 = 0x1519;
    pub const LF_VFTABLE: u16 = 0x151d;
    pub const LF_FUNC_ID: u16 = 0x1601;
    pub const LF_MFUNC_ID: u16 = 0x1602;
    pub const LF_BUILDINFO: u16 = 0x1603;
    pub const LF_SUBSTR_LIST: u16 = 0x1604;
    pub const LF_STRING_ID: u16 = 0x1605;
    pub const LF_UDT_SRC_LINE: u16 = 0x1606;
    pub const LF_UDT_MOD_SRC_LINE: u16 = 0x1607;
    pub const LF_CLASS2: u16 = 0x1608;
    pub const LF_STRUCTURE2: u16 = 0x1609;
    pub const LF_UNION2: u16 = 0x160a;
    pub const LF_INTERFACE2: u16 = 0x160b;
    /// Numeric leaves: a u16 below this is the value itself; at or above it
    /// is a kind tag followed by the value (e.g. `0x8002 LF_USHORT, u16`).
    pub const LF_NUMERIC: u16 = 0x8000;
    /// Padding bytes inside records are `0xF0 + bytes to skip`.
    pub const LF_PAD0: u8 = 0xf0;
}
use leaf::*;

/// The first non-built-in type index.
pub(crate) const FIRST_INDEX: u32 = 0x1000;

/// Which stream a type index points into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefKind {
    /// TPI (a type).
    Type,
    /// IPI (an ID record).
    Id,
}

/// Whether a record of this kind goes to the IPI stream.
fn is_id_kind(kind: u16) -> bool {
    (LF_FUNC_ID..=LF_UDT_MOD_SRC_LINE).contains(&kind)
}

/// Byte length of a numeric leaf at the start of `b`. e.g. `[0x10, 0x00]`
/// (the value 16) = 2; `[0x04, 0x80, ...]` (LF_ULONG + u32) = 6.
pub(crate) fn numeric_len(b: &[u8]) -> usize {
    const SIZES: [usize; 27] = [
        1, 2, 2, 4, 4, 4, 8, 10, 16, 8, 8, 6, 8, 16, 20, 32, 0, 0, 0, 0, 0, 0, 0, 16, 16, 16, 8,
    ];
    match rd16(b, 0) {
        Some(n) if n < LF_NUMERIC => 2,
        Some(n) => SIZES.get(usize::from(n - LF_NUMERIC)).map_or(0, |s| s + 2),
        None => 0,
    }
}

/// Length of a NUL-terminated string at the start of `b`, including the NUL.
fn cstr_len(b: &[u8]) -> usize {
    cstr_at(b, 0).len().saturating_add(1)
}

/// `true` for an "introducing virtual" method, which carries a vtable offset.
/// Method attributes: bits 2..5 are the method kind (4 = intro, 6 = pure intro).
fn is_intro_virtual(attrs: u16) -> bool {
    matches!((attrs >> 2) & 7, 4 | 6)
}

/// Appends the positions (offsets in `body`, the record after its 4-byte
/// prefix) of the type indices in a type record. Out-of-range positions are
/// filtered by the caller.
pub(crate) fn type_record_refs(kind: u16, body: &[u8], out: &mut Vec<(usize, RefKind)>) {
    use RefKind::{Id, Type};
    let mut run = |off: usize, n: usize, k: RefKind| {
        for i in 0..n {
            out.push((off.saturating_add(i.saturating_mul(4)), k));
        }
    };
    let count32 = || rd32(body, 0).unwrap_or(0) as usize;
    match kind {
        LF_FUNC_ID => {
            run(0, 1, Id); // parent scope
            run(4, 1, Type); // function type
        }
        LF_MFUNC_ID => run(0, 2, Type), // class, function type
        LF_STRING_ID => run(0, 1, Id),  // substring list
        LF_SUBSTR_LIST => run(4, count32(), Id),
        LF_BUILDINFO => run(2, usize::from(rd16(body, 0).unwrap_or(0)), Id),
        LF_UDT_SRC_LINE => {
            run(0, 1, Type);
            run(4, 1, Id); // source file (LF_STRING_ID)
        }
        LF_UDT_MOD_SRC_LINE | LF_MODIFIER | LF_BITFIELD => run(0, 1, Type),
        LF_PROCEDURE => {
            run(0, 1, Type); // return type
            run(8, 1, Type); // argument list
        }
        LF_MFUNCTION => {
            run(0, 3, Type); // return, class, this
            run(16, 1, Type); // argument list
        }
        LF_ARGLIST => run(4, count32(), Type),
        LF_ARRAY | LF_VFTABLE => run(0, 2, Type),
        LF_CLASS | LF_STRUCTURE | LF_INTERFACE | LF_CLASS2 | LF_STRUCTURE2 | LF_INTERFACE2 => {
            run(4, 3, Type) // field list, derived, vshape
        }
        LF_UNION | LF_UNION2 => run(4, 1, Type),
        LF_ENUM => run(4, 2, Type), // underlying type, field list
        LF_POINTER => {
            run(0, 1, Type);
            // Pointer-to-member (mode 2 or 3 in bits 5..8) also names the class.
            let attrs = rd32(body, 4).unwrap_or(0);
            if matches!((attrs >> 5) & 7, 2 | 3) {
                run(8, 1, Type);
            }
        }
        LF_METHODLIST => {
            // (u16 attrs, u16 pad, type, [u32 vtable offset if intro virtual])*
            let mut off = 0usize;
            while off.saturating_add(8) <= body.len() {
                run(off.saturating_add(4), 1, Type);
                let attrs = rd16(body, off).unwrap_or(0);
                off = off.saturating_add(if is_intro_virtual(attrs) { 12 } else { 8 });
            }
        }
        LF_FIELDLIST => field_list_refs(body, &mut run),
        _ => {}
    }
}

/// Type indices inside a field list: a sequence of member records, each
/// starting with its own u16 kind and padded with `LF_PAD` bytes.
fn field_list_refs(body: &[u8], run: &mut impl FnMut(usize, usize, RefKind)) {
    let mut off = 0usize;
    while off < body.len() {
        let rest = &body[off..];
        let Some(kind) = rd16(rest, 0) else { return };
        let tail = |n: usize| rest.get(n..).unwrap_or_default();
        let len = match kind {
            // kind, attrs, type, offset (numeric)
            LF_BCLASS => {
                run(off + 4, 1, RefKind::Type);
                8 + numeric_len(tail(8))
            }
            // kind, attrs, value (numeric), name
            LF_ENUMERATE => {
                let n = 4 + numeric_len(tail(4));
                n + cstr_len(tail(n))
            }
            // kind, attrs, type, offset (numeric), name
            LF_MEMBER => {
                run(off + 4, 1, RefKind::Type);
                let n = 8 + numeric_len(tail(8));
                n + cstr_len(tail(n))
            }
            // kind, count/attrs, type (method list / nested / static), name
            LF_METHOD | LF_NESTTYPE | LF_STMEMBER => {
                run(off + 4, 1, RefKind::Type);
                8 + cstr_len(tail(8))
            }
            // kind, attrs, type, [vtable offset], name
            LF_ONEMETHOD => {
                run(off + 4, 1, RefKind::Type);
                let n = if is_intro_virtual(rd16(rest, 2).unwrap_or(0)) {
                    12
                } else {
                    8
                };
                n + cstr_len(tail(n))
            }
            // kind, attrs, base class, vbptr type, two numerics
            LF_VBCLASS | LF_IVBCLASS => {
                run(off + 4, 2, RefKind::Type);
                let n = 12 + numeric_len(tail(12));
                n + numeric_len(tail(n))
            }
            // kind, pad, type
            LF_VFUNCTAB | LF_INDEX => {
                run(off + 4, 1, RefKind::Type);
                8
            }
            _ => return,
        };
        off = off.saturating_add(len);
        if let Some(&pad) = body.get(off) {
            if pad >= LF_PAD0 {
                off = off.saturating_add(usize::from(pad & 0x0f));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Merged streams
// ---------------------------------------------------------------------------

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
    fn from_records(records: Vec<Vec<u8>>) -> Self {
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

/// CRC-32 (reflected, polynomial 0xEDB88320) without the final inversion,
/// starting from 0: LLVM's `JamCRC(0)` (`hashBufv8` in Microsoft's code).
fn jam_crc(data: &[u8]) -> u32 {
    crc_update(0, data)
}

/// The CRC-32 loop from a given starting value.
fn crc_update(init: u32, data: &[u8]) -> u32 {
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
    let kind = rd16(rec, 2).unwrap_or(0);
    let body = rec.get(4..).unwrap_or_default();
    // Offset of the name in the body (after the numeric size leaf, if any).
    let name_off = match kind {
        LF_CLASS | LF_STRUCTURE | LF_INTERFACE => {
            Some(16 + numeric_len(body.get(16..).unwrap_or_default()))
        }
        LF_UNION => Some(8 + numeric_len(body.get(8..).unwrap_or_default())),
        LF_ENUM => Some(12),
        LF_UDT_SRC_LINE | LF_UDT_MOD_SRC_LINE => {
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

/// Object type index -> merged index, for one object. Entry `i` is for
/// object index `0x1000 + i`; the value is a merged index with
/// [`TypeMap::ID_BIT`] set for IPI records, or 0 if the record was invalid.
pub(crate) struct TypeMap {
    map: Vec<u32>,
}

impl TypeMap {
    /// Marks an entry as an IPI index (type indices never reach bit 31).
    const ID_BIT: u32 = 0x8000_0000;

    /// The merged index for an object index referenced as `kind`. Built-in
    /// types map to themselves; anything unknown, or of the wrong stream,
    /// maps to 0 ("no type").
    pub fn get(&self, ti: u32, kind: RefKind) -> u32 {
        if ti < FIRST_INDEX {
            return ti;
        }
        let Some(&m) = self.map.get((ti - FIRST_INDEX) as usize) else {
            return 0;
        };
        let is_id = m & Self::ID_BIT != 0;
        if is_id == (kind == RefKind::Id) {
            m & !Self::ID_BIT
        } else {
            0
        }
    }
}

/// Merged TPI/IPI and the per-object maps.
#[derive(Default)]
pub(crate) struct MergedTypes {
    pub tpi: TypeStream,
    pub ipi: TypeStream,
    /// Indexed by file; `None` if the object has no usable `.debug$T`.
    pub maps: Vec<Option<TypeMap>>,
}

/// The records of an object's `.debug$T`, or `None` if it has none, it is
/// malformed, or its types live elsewhere (type server / precompiled header).
fn object_types(lk: &Linker, fi: FileId) -> Option<Vec<&'static [u8]>> {
    let f = &lk.files[fi];
    if f.sections.iter().any(|s| s.name == ".debug$P") {
        return None;
    }
    let data: &'static [u8] = f.sections.iter().find(|s| s.name == ".debug$T")?.data;
    if rd32(data, 0) != Some(4) {
        return None; // not CodeView C13 (`CV_SIGNATURE_C13`)
    }
    let mut recs = Vec::new();
    let mut off = 4usize;
    while off < data.len() {
        let len = usize::from(rd16(data, off)?);
        let end = off.checked_add(2)?.checked_add(len)?;
        let rec = data.get(off..end).filter(|_| len >= 2)?;
        if recs.is_empty() && matches!(rd16(rec, 2), Some(LF_TYPESERVER2 | LF_PRECOMP)) {
            return None;
        }
        recs.push(rec);
        off = end;
    }
    Some(recs)
}

/// Merges the `.debug$T` of every object, in command-line order (so the
/// result is deterministic).
pub(crate) fn merge(lk: &Linker) -> MergedTypes {
    // Splitting into records is independent per object: do it in parallel.
    let inputs: Vec<Option<Vec<&'static [u8]>>> = lk
        .files
        .indices()
        .collect::<Vec<_>>()
        .into_par_iter()
        .map(|fi| object_types(lk, fi))
        .collect();
    merge_objects(&inputs)
}

/// A record padded to 4 bytes with `LF_PAD` bytes (`0xF3 0xF2 0xF1`), as the
/// PDB requires, with its length field fixed.
fn padded(rec: &[u8]) -> Vec<u8> {
    let mut v = rec.to_vec();
    while v.len() % 4 != 0 {
        let left = 4 - v.len() % 4;
        v.push(LF_PAD0 + left as u8);
    }
    let len = (v.len() - 2) as u16; // records are < 64 KiB by format
    wr16(&mut v, 0, len);
    v
}

/// "Global hashes" of one object's records: a 128-bit hash of each record
/// in which every type index is replaced by the hash of the record it points
/// to. Two records get the same hash exactly when they would be identical
/// after merging (barring a 2^-128 collision), wherever they come from, so
/// hashes can be computed for all objects in parallel and deduplication
/// becomes a hash table lookup (the "ghash" technique of lld).
fn global_hashes(recs: &[&[u8]]) -> Vec<u128> {
    let mut out: Vec<u128> = Vec::with_capacity(recs.len());
    let mut refs: Vec<(usize, RefKind)> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    for rec in recs {
        let rec = padded(rec);
        let kind = rd16(&rec, 2).unwrap_or(0);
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
            // The tag keeps built-in indices, references and invalid ones apart.
            let target = ti
                .checked_sub(FIRST_INDEX)
                .and_then(|i| out.get(i as usize).copied());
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

/// Merges objects' type records (`None` = no usable types).
fn merge_objects(inputs: &[Option<Vec<&[u8]>>]) -> MergedTypes {
    // 1. Hash every record (parallel over objects).
    let ghashes: Vec<Option<Vec<u128>>> = inputs
        .par_iter()
        .map(|o| o.as_deref().map(global_hashes))
        .collect();

    // 2. Number the distinct records in first-seen order (sequential: this
    //    decides the indices, so it must not depend on thread timing).
    //    `sources` remembers (object, record) of each first occurrence.
    let total: usize = ghashes.iter().flatten().map(Vec::len).sum();
    let mut seen: HashMap<u128, u32, BuildHasherDefault<GhashHasher>> =
        HashMap::with_capacity_and_hasher(total, BuildHasherDefault::default());
    let mut sources: [Vec<(usize, usize)>; 2] = [Vec::new(), Vec::new()];
    let mut maps: Vec<Option<TypeMap>> = Vec::with_capacity(inputs.len());
    for (oi, (recs, hashes)) in inputs.iter().zip(&ghashes).enumerate() {
        let (Some(recs), Some(hashes)) = (recs, hashes) else {
            maps.push(None);
            continue;
        };
        let mut map = Vec::with_capacity(recs.len());
        for (ri, (rec, &h)) in recs.iter().zip(hashes).enumerate() {
            let is_id = is_id_kind(rd16(rec, 2).unwrap_or(0));
            let entry = *seen.entry(h).or_insert_with(|| {
                let list = &mut sources[usize::from(is_id)];
                list.push((oi, ri));
                // Fewer than 2^31 records: the PDB could not hold more.
                let ti = FIRST_INDEX.wrapping_add((list.len() - 1) as u32);
                if is_id { ti | TypeMap::ID_BIT } else { ti }
            });
            map.push(entry);
        }
        maps.push(Some(TypeMap { map }));
    }

    // 3. Build each distinct record with its indices rewritten (parallel).
    let build = |list: &[(usize, usize)]| -> TypeStream {
        let records: Vec<Vec<u8>> = list
            .par_iter()
            .map(|&(oi, ri)| {
                let rec = inputs[oi].as_ref().map(|r| r[ri]).unwrap_or_default();
                let map = maps[oi].as_ref().expect("object has types");
                let mut v = padded(rec);
                let mut refs = Vec::new();
                type_record_refs(rd16(&v, 2).unwrap_or(0), &v[4..], &mut refs);
                for (off, k) in refs {
                    let pos = off.saturating_add(4);
                    if let Some(ti) = rd32(&v, pos) {
                        // Only earlier records are mapped (later ones: 0),
                        // matching what the hash assumed.
                        let earlier = ti < FIRST_INDEX || ((ti - FIRST_INDEX) as usize) < ri;
                        wr32(&mut v, pos, if earlier { map.get(ti, k) } else { 0 });
                    }
                }
                v
            })
            .collect();
        TypeStream::from_records(records)
    };
    let (tpi, ipi) = rayon::join(|| build(&sources[0]), || build(&sources[1]));
    MergedTypes { tpi, ipi, maps }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut r = ((body.len() + 2) as u16).to_le_bytes().to_vec();
        r.extend(kind.to_le_bytes());
        r.extend(body);
        r
    }

    #[test]
    fn numeric_leaves() {
        assert_eq!(numeric_len(&[0x10, 0x00]), 2);
        assert_eq!(numeric_len(&[0x04, 0x80, 1, 2, 3, 4]), 6); // LF_ULONG
        assert_eq!(numeric_len(&[0x09, 0x80]), 10); // LF_QUADWORD
    }

    #[test]
    fn field_list_positions() {
        // LF_MEMBER (attrs 3, type 0x1001, offset 0, "x") + pad, then LF_ENUMERATE.
        let mut body = Vec::new();
        body.extend(LF_MEMBER.to_le_bytes());
        body.extend(3u16.to_le_bytes());
        body.extend(0x1001u32.to_le_bytes());
        body.extend(0u16.to_le_bytes());
        body.extend(b"x\0");
        body.extend([0xf2, 0xf1]);
        body.extend(LF_ONEMETHOD.to_le_bytes());
        body.extend((4u16 << 2).to_le_bytes()); // intro virtual: has vtable offset
        body.extend(0x1002u32.to_le_bytes());
        body.extend(8u32.to_le_bytes());
        body.extend(b"f\0");
        let mut out = Vec::new();
        type_record_refs(LF_FIELDLIST, &body, &mut out);
        assert_eq!(out, vec![(4, RefKind::Type), (18, RefKind::Type)]);
    }

    #[test]
    fn merge_dedups_and_remaps() {
        // Object A: 0x1000 = arglist(int), 0x1001 = procedure(void, 0x1000).
        // Object B: 0x1000 = func id(0, 0x1002), 0x1001 = arglist(int),
        //           0x1002 = procedure(void, 0x1001): same types as A.
        let arglist = rec(LF_ARGLIST, &[1, 0, 0, 0, 0x74, 0, 0, 0]);
        let proc_ = |args: u32| {
            let mut b = 3u32.to_le_bytes().to_vec(); // return void
            b.extend([0, 0, 1, 0]); // call conv, options, param count
            b.extend(args.to_le_bytes());
            rec(LF_PROCEDURE, &b)
        };
        let func_id = |ty: u32| {
            let mut b = 0u32.to_le_bytes().to_vec();
            b.extend(ty.to_le_bytes());
            b.extend(b"f\0\xf1\xf0");
            rec(LF_FUNC_ID, &b)
        };
        let mut r = Vec::new();
        type_record_refs(LF_FUNC_ID, &func_id(0)[4..], &mut r);
        assert_eq!(r, vec![(0, RefKind::Id), (4, RefKind::Type)]);

        let a = [arglist.clone(), proc_(0x1000)];
        let b = [func_id(0x1002), arglist.clone(), proc_(0x1001)];
        let inputs = vec![
            Some(a.iter().map(Vec::as_slice).collect::<Vec<_>>()),
            None,
            Some(b.iter().map(Vec::as_slice).collect()),
        ];
        let m = merge_objects(&inputs);
        assert_eq!(m.tpi.len(), 2, "B's types deduplicated against A's");
        assert_eq!(m.ipi.len(), 1);
        assert_eq!(m.tpi.record(0x1001), Some(&proc_(0x1000)[..]));
        assert!(m.maps[1].is_none());
        let mb = m.maps[2].as_ref().unwrap();
        assert_eq!(mb.get(0x1002, RefKind::Type), 0x1001);
        assert_eq!(mb.get(0x1001, RefKind::Type), 0x1000);
        assert_eq!(mb.get(0x1000, RefKind::Id), 0x1000);
        assert_eq!(mb.get(0x1000, RefKind::Type), 0, "wrong stream");
        assert_eq!(mb.get(0x74, RefKind::Type), 0x74, "built-in");
        assert_eq!(mb.get(0x1005, RefKind::Type), 0, "unknown");
        // The func ID referred forward (0x1002 from 0x1000): cleared to 0.
        assert_eq!(rd32(m.ipi.record(0x1000).unwrap(), 8), Some(0));
    }

    #[test]
    fn tpi_hashes() {
        // struct "P" (not forward): hash of the name.
        let mut b = Vec::new();
        b.extend(1u16.to_le_bytes()); // member count
        b.extend(0u16.to_le_bytes()); // options
        b.extend([0; 12]); // field list, derived, vshape
        b.extend(8u16.to_le_bytes()); // size 8
        b.extend(b"P\0");
        let r = rec(LF_STRUCTURE, &b);
        assert_eq!(type_record_hash(&r), hash_v1(b"P"));
        // Forward reference: CRC of the bytes.
        b[2] = 0x80;
        let r = rec(LF_STRUCTURE, &b);
        assert_eq!(type_record_hash(&r), jam_crc(&r));
        // Standard CRC-32 (start and end inverted) of "123456789" is 0xCBF43926.
        assert_eq!(!crc_update(!0, b"123456789"), 0xCBF4_3926);
    }
}

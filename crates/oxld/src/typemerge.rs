// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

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
//! Objects compiled with `/Zi` (MSVC's default) keep their types in a
//! separate "type server" PDB instead: their `.debug$T` holds a single
//! `LF_TYPESERVER2` record naming it (e.g. `x64\Debug\vc140.pdb`). That
//! PDB's TPI and IPI are read and merged once for all objects that use it
//! (see [`TypeSource`]); if it is missing, link.exe's LNK4099 warning is
//! printed and the object's symbols lose type information. Objects using a
//! precompiled header's types (`LF_PRECOMP`) are not supported (same effect).
//!
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! The positions of type indices in each record follow LLVM's
//! `llvm/lib/DebugInfo/CodeView/TypeIndexDiscovery.cpp`; the TPI hash
//! values follow `llvm/lib/DebugInfo/PDB/Native/TpiHashing.cpp` and
//! `TpiStreamBuilder.cpp` (Copyright (c) LLVM Project contributors).

use rayon::prelude::*;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use crate::error::Lnk;
use crate::ids::{FileId, Idx};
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
        if let Some(&pad) = body.get(off)
            && pad >= LF_PAD0
        {
            off = off.saturating_add(usize::from(pad & 0x0f));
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

/// One list of type records merged as a unit: an object's own `.debug$T`
/// (/Z7), or the TPI and IPI of a type server PDB (/Zi), which many objects
/// share and which is merged only once.
///
/// Records are addressed by "position" in `recs`. In an object, type and ID
/// records share one numbering (`0x1000 + position`). A type server numbers
/// them separately: its TPI records come first in `recs`, then its IPI
/// records, and `split` is the TPI count.
/// - e.g. with 3 TPI and 2 IPI records (`split = Some(3)`), type index
///   0x1002 is position 2 and ID index 0x1001 is position 3 + 1 = 4.
pub(crate) struct TypeSource<'a> {
    pub recs: Vec<&'a [u8]>,
    pub split: Option<usize>,
}

/// The position (see [`TypeSource`]) of the record that index `ti`, used as
/// `kind`, refers to, if it is below `len`. `None` for built-in indices
/// (< 0x1000) and for indices out of range.
fn ref_position(split: Option<usize>, len: usize, ti: u32, kind: RefKind) -> Option<usize> {
    let i = ti.checked_sub(FIRST_INDEX)? as usize;
    let pos = match (split, kind) {
        (None, _) => i,
        (Some(n), RefKind::Type) => (i < n).then_some(i)?,
        (Some(n), RefKind::Id) => n.checked_add(i)?,
    };
    (pos < len).then_some(pos)
}

/// Source index -> merged index, for one [`TypeSource`]. Entry `p` is for
/// the record at position `p`; the value is a merged index with
/// [`TypeMap::ID_BIT`] set for IPI records, or 0 if the record was invalid.
pub(crate) struct TypeMap {
    map: Vec<u32>,
    /// The source's `split` (separate TPI/IPI numbering for a type server).
    split: Option<usize>,
}

impl TypeMap {
    /// Marks an entry as an IPI index (type indices never reach bit 31).
    const ID_BIT: u32 = 0x8000_0000;

    /// The merged index for a source index referenced as `kind`. Built-in
    /// types map to themselves; anything unknown, or of the wrong stream,
    /// maps to 0 ("no type").
    pub fn get(&self, ti: u32, kind: RefKind) -> u32 {
        if ti < FIRST_INDEX {
            return ti;
        }
        let Some(pos) = ref_position(self.split, self.map.len(), ti, kind) else {
            return 0;
        };
        let m = self.map[pos];
        let is_id = m & Self::ID_BIT != 0;
        if is_id == (kind == RefKind::Id) {
            m & !Self::ID_BIT
        } else {
            0
        }
    }
}

/// Merged TPI/IPI and the maps to rewrite each object's symbols.
#[derive(Default)]
pub(crate) struct MergedTypes {
    pub tpi: TypeStream,
    pub ipi: TypeStream,
    /// One per merged [`TypeSource`].
    maps: Vec<TypeMap>,
    /// Indexed by file: index into `maps`, or `None` if the object has no
    /// usable types. Objects using the same type server share one map.
    file_map: Vec<Option<usize>>,
}

impl MergedTypes {
    /// The map for the type indices in object `fi`'s symbols, if it has types.
    pub fn map(&self, fi: FileId) -> Option<&TypeMap> {
        let i = (*self.file_map.get(fi.index())?)?;
        self.maps.get(i)
    }
}

/// Where an object's types are.
enum ObjTypes {
    /// None usable (no `.debug$T`, malformed, or precompiled header).
    None,
    /// In its own `.debug$T` (/Z7).
    Inline(Vec<&'static [u8]>),
    /// In a type server PDB (/Zi): `LF_TYPESERVER2 { guid, age, name }`.
    /// - e.g. `name = "D:\\proj\\x64\\Release\\vc140.pdb"`.
    Server { guid: [u8; 16], name: &'static str },
}

/// Finds an object's type records (see [`ObjTypes`]).
fn object_types(lk: &Linker, fi: FileId) -> ObjTypes {
    let f = &lk.files[fi];
    if f.sections.iter().any(|s| s.name == ".debug$P") {
        return ObjTypes::None;
    }
    let Some(sec) = f.sections.iter().find(|s| s.name == ".debug$T") else {
        return ObjTypes::None;
    };
    let Some(recs) = split_records(sec.data, 4) else {
        return ObjTypes::None;
    };
    if rd32(sec.data, 0) != Some(4) {
        return ObjTypes::None; // not CodeView C13 (`CV_SIGNATURE_C13`)
    }
    match recs.first().and_then(|r| rd16(r, 2)) {
        Some(LF_TYPESERVER2) => {
            // Body: GUID (16 bytes), age (u32), NUL-terminated name.
            let rec = recs[0];
            let Some(guid) = rec.get(4..20).and_then(|g| <[u8; 16]>::try_from(g).ok()) else {
                return ObjTypes::None;
            };
            match std::str::from_utf8(cstr_at(rec, 24)) {
                Ok(name) => ObjTypes::Server { guid, name },
                Err(_) => ObjTypes::None,
            }
        }
        Some(LF_PRECOMP) => ObjTypes::None,
        _ => ObjTypes::Inline(recs),
    }
}

/// Splits `data[start..]` into length-prefixed CodeView records.
/// `None` if a record is cut off or shorter than its kind field.
fn split_records(data: &[u8], start: usize) -> Option<Vec<&[u8]>> {
    let mut recs = Vec::new();
    let mut off = start;
    while off < data.len() {
        let len = usize::from(rd16(data, off)?);
        let end = off.checked_add(2)?.checked_add(len)?;
        recs.push(data.get(off..end).filter(|_| len >= 2)?);
        off = end;
    }
    Some(recs)
}

/// The streams of an MSF file (the container format of a PDB; see the
/// layout in [`crate::pdb`]), copied into contiguous buffers. Only the
/// streams numbered in `wanted` are read; the others are empty.
/// `None` if the file is not an MSF 7.0 file or is truncated.
fn read_msf(data: &[u8], wanted: &[usize]) -> Option<Vec<Vec<u8>>> {
    const MAGIC: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
    if !data.starts_with(MAGIC) {
        return None;
    }
    // Superblock after the magic: block size, free block map block, block
    // count, directory size in bytes, unknown, block holding the list of
    // directory blocks.
    let bs = rd32(data, 32)? as usize;
    let dir_bytes = rd32(data, 44)? as usize;
    let map_addr = rd32(data, 52)? as usize;
    if bs == 0 {
        return None;
    }
    // Concatenates the given blocks and truncates to `size` bytes.
    let gather = |blocks: &mut dyn Iterator<Item = Option<u32>>, size: usize| -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(size);
        for b in blocks {
            let start = (b? as usize).checked_mul(bs)?;
            out.extend_from_slice(data.get(start..start.checked_add(bs)?)?);
        }
        out.truncate(size);
        (out.len() == size).then_some(out)
    };
    let blocks_for = |size: usize| size.div_ceil(bs);
    // The directory: stream count, stream sizes, then each stream's blocks.
    let map = map_addr.checked_mul(bs)?;
    let dir = gather(
        &mut (0..blocks_for(dir_bytes)).map(|i| rd32(data, map.checked_add(i.checked_mul(4)?)?)),
        dir_bytes,
    )?;
    let count = rd32(&dir, 0)? as usize;
    let mut off = 4usize.checked_add(count.checked_mul(4)?)?;
    let mut streams = Vec::with_capacity(count.min(dir.len() / 4));
    for s in 0..count {
        let size = rd32(&dir, 4 + s * 4)?; // s < count, and the sizes fit in `dir`
        // 0xFFFFFFFF marks a deleted stream (no blocks).
        let size = if size == u32::MAX { 0 } else { size as usize };
        let n = blocks_for(size);
        let first = off;
        off = off.checked_add(n.checked_mul(4)?)?;
        if wanted.contains(&s) {
            let mut it = (0..n).map(|i| rd32(&dir, first + i * 4)); // within `off`
            streams.push(gather(&mut it, size)?);
        } else {
            streams.push(Vec::new());
        }
    }
    Some(streams)
}

/// PDB stream numbers read from a type server: info, TPI, IPI.
const MSF_INFO: usize = 1;
const MSF_TPI: usize = 2;
const MSF_IPI: usize = 4;

/// Loads the TPI and IPI of a type server PDB as one [`TypeSource`].
/// `Err` says why it cannot be used.
fn load_type_server(
    path: &std::path::Path,
    guid: &[u8; 16],
) -> Result<TypeSource<'static>, &'static str> {
    let data = std::fs::read(path).map_err(|_| "not found")?;
    let streams = read_msf(&data, &[MSF_INFO, MSF_TPI, MSF_IPI]).ok_or("not a PDB")?;
    // Info stream: version, signature, age, GUID (at 12).
    let info = streams.get(MSF_INFO).ok_or("not a PDB")?;
    if info.get(12..28) != Some(&guid[..]) {
        return Err("signature mismatch");
    }
    // TPI/IPI stream: header (its size at 4, first index at 8), then records.
    let records = |s: usize| -> Option<Vec<&'static [u8]>> {
        let bytes = streams.get(s)?;
        if bytes.is_empty() {
            return Some(Vec::new()); // old PDB without IPI
        }
        if rd32(bytes, 8)? != FIRST_INDEX {
            return None;
        }
        // Leaked: the records are borrowed until the PDB is written, like
        // the input files.
        let bytes: &'static [u8] = Box::leak(bytes.clone().into_boxed_slice());
        split_records(bytes, rd32(bytes, 4)? as usize)
    };
    let tpi = records(MSF_TPI).ok_or("bad TPI stream")?;
    let ipi = records(MSF_IPI).ok_or("bad IPI stream")?;
    let split = tpi.len();
    let mut recs = tpi;
    recs.extend(ipi);
    Ok(TypeSource {
        recs,
        split: Some(split),
    })
}

/// Merges the types of every object, in command-line order (so the result
/// is deterministic). A type server is merged where the first object using
/// it is.
pub(crate) fn merge(lk: &Linker) -> MergedTypes {
    // Splitting into records is independent per object: do it in parallel.
    let found: Vec<ObjTypes> = lk
        .files
        .indices()
        .collect::<Vec<_>>()
        .into_par_iter()
        .map(|fi| object_types(lk, fi))
        .collect();

    // Type servers: load each distinct one once, in parallel.
    // Candidates, like link.exe: the recorded path, then the PDB's file name
    // next to the object (or its archive).
    // - e.g. `C:\build\vc140.pdb` for `lib\a.lib(x.obj)`: `C:\build\vc140.pdb`,
    //   then `lib\vc140.pdb`.
    let mut servers: Vec<(&'static str, [u8; 16], std::path::PathBuf)> = Vec::new();
    let mut file_server: Vec<Option<usize>> = vec![None; found.len()];
    for (fi, t) in found.iter().enumerate() {
        let ObjTypes::Server { guid, name } = t else {
            continue;
        };
        let i = servers
            .iter()
            .position(|(n, g, _)| n == name && g == guid)
            .unwrap_or_else(|| {
                let obj = &lk.files[FileId::from_usize(fi)].name;
                // `lib\a.lib(x.obj)` -> `lib\a.lib`.
                let container = obj
                    .strip_suffix(')')
                    .and_then(|s| s.rsplit_once('('))
                    .map_or(obj.as_str(), |(a, _)| a);
                let dir = std::path::Path::new(container)
                    .parent()
                    .unwrap_or(std::path::Path::new(""));
                let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
                servers.push((name, *guid, dir.join(file)));
                servers.len() - 1
            });
        file_server[fi] = Some(i);
    }
    let loaded: Vec<Result<TypeSource<'static>, (&'static str, std::path::PathBuf)>> = servers
        .par_iter()
        .map(|(name, guid, near)| {
            let first = std::path::Path::new(name);
            match load_type_server(first, guid) {
                Err("not found") => load_type_server(near, guid).map_err(|e| (e, near.clone())),
                r => r.map_err(|e| (e, first.to_path_buf())),
            }
        })
        .collect();
    let mut loaded: Vec<Option<Result<TypeSource<'static>, _>>> =
        loaded.into_iter().map(Some).collect();

    // Sources in command-line order.
    let mut sources: Vec<TypeSource<'static>> = Vec::new();
    let mut server_source: Vec<Option<usize>> = vec![None; servers.len()];
    let mut file_map: Vec<Option<usize>> = vec![None; found.len()];
    for (fi, t) in found.into_iter().enumerate() {
        match t {
            ObjTypes::None => {}
            ObjTypes::Inline(recs) => {
                sources.push(TypeSource { recs, split: None });
                file_map[fi] = Some(sources.len() - 1);
            }
            ObjTypes::Server { name, .. } => {
                let si = file_server[fi].expect("server assigned above");
                if let Some(r) = loaded[si].take() {
                    match r {
                        Ok(src) => {
                            sources.push(src);
                            server_source[si] = Some(sources.len() - 1);
                        }
                        Err(e) => loaded[si] = Some(Err(e)),
                    }
                }
                file_map[fi] = server_source[si];
                if let Some(Some(Err((why, path)))) = loaded.get(si) {
                    // Same wording as link.exe; the object still links, without types.
                    let obj = &lk.files[FileId::from_usize(fi)].name;
                    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
                    let (code, msg) = if *why == "not found" {
                        (
                            Lnk::PdbNotFound,
                            format!(
                                "PDB '{file}' was not found with '{obj}' or at '{}'; linking object as if no debug info",
                                path.display()
                            ),
                        )
                    } else {
                        (
                            Lnk::PdbMissingDebugInfo,
                            format!(
                                "'{}' is missing debugging information for referencing module ({why}); linking object as if no debug info",
                                path.display()
                            ),
                        )
                    };
                    lk.config.diag.warn(obj, code, msg);
                }
            }
        }
    }
    let (tpi, ipi, maps) = merge_sources(&sources);
    MergedTypes {
        tpi,
        ipi,
        maps,
        file_map,
    }
}

/// A record padded to 4 bytes with `LF_PAD` bytes (`0xF3 0xF2 0xF1`), as the
/// PDB requires, with its length field fixed.
fn padded(rec: &[u8]) -> Vec<u8> {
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
fn merge_sources(sources: &[TypeSource]) -> (TypeStream, TypeStream, Vec<TypeMap>) {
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
            let is_id = is_id_kind(rd16(rec, 2).unwrap_or(0));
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
                type_record_refs(rd16(&v, 2).unwrap_or(0), &v[4..], &mut refs);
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
        // Object C uses a type server: TPI [arglist, procedure(0x1000)],
        // IPI [func id(0, 0x1001)]. Same types and ID as A and B.
        let c_tpi = [arglist.clone(), proc_(0x1000)];
        let c_ipi = [func_id(0x1001)];
        fn src(recs: &[Vec<u8>]) -> TypeSource<'_> {
            TypeSource {
                recs: recs.iter().map(Vec::as_slice).collect(),
                split: None,
            }
        }
        let mut c = src(&c_tpi);
        c.recs.extend(c_ipi.iter().map(Vec::as_slice));
        c.split = Some(2);
        let (tpi, ipi, maps) = merge_sources(&[src(&a), src(&b), c]);
        assert_eq!(tpi.len(), 2, "B's and C's types deduplicated against A's");
        assert_eq!(ipi.len(), 2, "B's func id (forward ref) differs from C's");
        assert_eq!(tpi.record(0x1001), Some(&proc_(0x1000)[..]));
        let mc = &maps[2];
        assert_eq!(mc.get(0x1001, RefKind::Type), 0x1001);
        assert_eq!(
            mc.get(0x1000, RefKind::Id),
            0x1001,
            "IPI numbered separately"
        );
        assert_eq!(mc.get(0x1001, RefKind::Id), 0, "unknown ID");
        assert_eq!(rd32(ipi.record(0x1001).unwrap(), 8), Some(0x1001));
        let m = MergedTypes {
            tpi,
            ipi,
            maps,
            file_map: vec![Some(0), None, Some(1)],
        };
        assert!(m.map(FileId::from_usize(1)).is_none());
        let mb = m.map(FileId::from_usize(2)).unwrap();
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

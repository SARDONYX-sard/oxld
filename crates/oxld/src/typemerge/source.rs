// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Type sources (an object's `.debug$T`, or a type server PDB) and the
//! index maps the merge produces for them.

use crate::ids::{FileId, Idx};
use crate::pdb::{cstr_at, rd16, rd32};
use crate::resolve::Linker;

use super::records::LeafKind;
use super::records::{FIRST_INDEX, RefKind};
use super::stream::TypeStream;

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
pub(super) fn ref_position(
    split: Option<usize>,
    len: usize,
    ti: u32,
    kind: RefKind,
) -> Option<usize> {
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
    pub(super) map: Vec<u32>,
    /// The source's `split` (separate TPI/IPI numbering for a type server).
    pub(super) split: Option<usize>,
}

impl TypeMap {
    /// Marks an entry as an IPI index (type indices never reach bit 31).
    pub(super) const ID_BIT: u32 = 0x8000_0000;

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
    pub(super) maps: Vec<TypeMap>,
    /// Indexed by file: index into `maps`, or `None` if the object has no
    /// usable types. Objects using the same type server share one map.
    pub(super) file_map: Vec<Option<usize>>,
}

impl MergedTypes {
    /// The map for the type indices in object `fi`'s symbols, if it has types.
    pub fn map(&self, fi: FileId) -> Option<&TypeMap> {
        let i = (*self.file_map.get(fi.index())?)?;
        self.maps.get(i)
    }
}

/// Where an object's types are.
pub(super) enum ObjTypes {
    /// None usable (no `.debug$T`, malformed, or precompiled header).
    None,
    /// In its own `.debug$T` (/Z7).
    Inline(Vec<&'static [u8]>),
    /// In a type server PDB (/Zi): `LF_TYPESERVER2 { guid, age, name }`.
    /// - e.g. `name = "D:\\proj\\x64\\Release\\vc140.pdb"`.
    Server { guid: [u8; 16], name: &'static str },
}

/// Finds an object's type records (see [`ObjTypes`]).
pub(super) fn object_types(lk: &Linker, fi: FileId) -> ObjTypes {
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
    match recs.first().and_then(|r| LeafKind::of(r)) {
        Some(LeafKind::TYPESERVER2) => {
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
        Some(LeafKind::PRECOMP) => ObjTypes::None,
        _ => ObjTypes::Inline(recs),
    }
}

/// Splits `data[start..]` into length-prefixed CodeView records.
/// `None` if a record is cut off or shorter than its kind field.
pub(super) fn split_records(data: &[u8], start: usize) -> Option<Vec<&[u8]>> {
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

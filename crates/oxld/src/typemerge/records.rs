// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Type record layouts: leaf kinds and where type indices sit in a record.

use crate::pdb::{cstr_at, rd16, rd32};

/// A CodeView type record or field list member kind (`LEAF_ENUM_e` in
/// `cvinfo.h`; the constants drop its `LF_` prefix: `LeafKind::STRUCTURE` is
/// `LF_STRUCTURE`).
///
/// A newtype rather than an enum: kinds come from input files, so unknown
/// ones must stay representable. It compiles to a plain `u16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub(crate) struct LeafKind(u16);

#[allow(
    dead_code,
    reason = "a reference table; not every kind is used by name"
)]
impl LeafKind {
    pub(crate) const VTSHAPE: Self = Self(0x000a);
    pub(crate) const ENDPRECOMP: Self = Self(0x0014);
    pub(crate) const MODIFIER: Self = Self(0x1001);
    pub(crate) const POINTER: Self = Self(0x1002);
    pub(crate) const PROCEDURE: Self = Self(0x1008);
    pub(crate) const MFUNCTION: Self = Self(0x1009);
    pub(crate) const ARGLIST: Self = Self(0x1201);
    pub(crate) const FIELDLIST: Self = Self(0x1203);
    pub(crate) const BITFIELD: Self = Self(0x1205);
    pub(crate) const METHODLIST: Self = Self(0x1206);
    pub(crate) const BCLASS: Self = Self(0x1400);
    pub(crate) const VBCLASS: Self = Self(0x1401);
    pub(crate) const IVBCLASS: Self = Self(0x1402);
    pub(crate) const INDEX: Self = Self(0x1404);
    pub(crate) const VFUNCTAB: Self = Self(0x1409);
    pub(crate) const ENUMERATE: Self = Self(0x1502);
    pub(crate) const ARRAY: Self = Self(0x1503);
    pub(crate) const CLASS: Self = Self(0x1504);
    pub(crate) const STRUCTURE: Self = Self(0x1505);
    pub(crate) const UNION: Self = Self(0x1506);
    pub(crate) const ENUM: Self = Self(0x1507);
    pub(crate) const PRECOMP: Self = Self(0x1509);
    pub(crate) const MEMBER: Self = Self(0x150d);
    pub(crate) const STMEMBER: Self = Self(0x150e);
    pub(crate) const METHOD: Self = Self(0x150f);
    pub(crate) const NESTTYPE: Self = Self(0x1510);
    pub(crate) const ONEMETHOD: Self = Self(0x1511);
    pub(crate) const TYPESERVER2: Self = Self(0x1515);
    pub(crate) const INTERFACE: Self = Self(0x1519);
    pub(crate) const VFTABLE: Self = Self(0x151d);
    pub(crate) const FUNC_ID: Self = Self(0x1601);
    pub(crate) const MFUNC_ID: Self = Self(0x1602);
    pub(crate) const BUILDINFO: Self = Self(0x1603);
    pub(crate) const SUBSTR_LIST: Self = Self(0x1604);
    pub(crate) const STRING_ID: Self = Self(0x1605);
    pub(crate) const UDT_SRC_LINE: Self = Self(0x1606);
    pub(crate) const UDT_MOD_SRC_LINE: Self = Self(0x1607);
    pub(crate) const CLASS2: Self = Self(0x1608);
    pub(crate) const STRUCTURE2: Self = Self(0x1609);
    pub(crate) const UNION2: Self = Self(0x160a);
    pub(crate) const INTERFACE2: Self = Self(0x160b);
}

impl LeafKind {
    #[inline(always)]
    pub(crate) const fn from_u16(v: u16) -> Self {
        Self(v)
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) const fn as_u16(self) -> u16 {
        self.0
    }

    /// The kind of a whole record (`u16 RecordLen, u16 Kind, ...`), if `rec`
    /// is long enough to hold one.
    #[inline]
    pub(crate) fn of(rec: &[u8]) -> Option<Self> {
        rd16(rec, 2).map(Self)
    }
}

/// Numeric leaves: a u16 below this is the value itself; at or above it is a
/// kind tag followed by the value (e.g. `0x8002 LF_USHORT, u16`).
const LF_NUMERIC: u16 = 0x8000;

/// Padding bytes inside records are `0xF0 + bytes to skip`.
pub(super) const LF_PAD0: u8 = 0xf0;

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
pub(super) fn is_id_kind(kind: LeafKind) -> bool {
    (LeafKind::FUNC_ID..=LeafKind::UDT_MOD_SRC_LINE).contains(&kind)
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
pub(crate) fn type_record_refs(kind: LeafKind, body: &[u8], out: &mut Vec<(usize, RefKind)>) {
    use RefKind::{Id, Type};
    let mut run = |off: usize, n: usize, k: RefKind| {
        for i in 0..n {
            out.push((off.saturating_add(i.saturating_mul(4)), k));
        }
    };
    let count32 = || rd32(body, 0).unwrap_or(0) as usize;
    match kind {
        LeafKind::FUNC_ID => {
            run(0, 1, Id); // parent scope
            run(4, 1, Type); // function type
        }
        LeafKind::MFUNC_ID => run(0, 2, Type), // class, function type
        LeafKind::STRING_ID => run(0, 1, Id),  // substring list
        LeafKind::SUBSTR_LIST => run(4, count32(), Id),
        LeafKind::BUILDINFO => run(2, usize::from(rd16(body, 0).unwrap_or(0)), Id),
        LeafKind::UDT_SRC_LINE => {
            run(0, 1, Type);
            run(4, 1, Id); // source file (LF_STRING_ID)
        }
        LeafKind::UDT_MOD_SRC_LINE | LeafKind::MODIFIER | LeafKind::BITFIELD => run(0, 1, Type),
        LeafKind::PROCEDURE => {
            run(0, 1, Type); // return type
            run(8, 1, Type); // argument list
        }
        LeafKind::MFUNCTION => {
            run(0, 3, Type); // return, class, this
            run(16, 1, Type); // argument list
        }
        LeafKind::ARGLIST => run(4, count32(), Type),
        LeafKind::ARRAY | LeafKind::VFTABLE => run(0, 2, Type),
        LeafKind::CLASS
        | LeafKind::STRUCTURE
        | LeafKind::INTERFACE
        | LeafKind::CLASS2
        | LeafKind::STRUCTURE2
        | LeafKind::INTERFACE2 => {
            run(4, 3, Type) // field list, derived, vshape
        }
        LeafKind::UNION | LeafKind::UNION2 => run(4, 1, Type),
        LeafKind::ENUM => run(4, 2, Type), // underlying type, field list
        LeafKind::POINTER => {
            run(0, 1, Type);
            // Pointer-to-member (mode 2 or 3 in bits 5..8) also names the class.
            let attrs = rd32(body, 4).unwrap_or(0);
            if matches!((attrs >> 5) & 7, 2 | 3) {
                run(8, 1, Type);
            }
        }
        LeafKind::METHODLIST => {
            // (u16 attrs, u16 pad, type, [u32 vtable offset if intro virtual])*
            let mut off = 0usize;
            while off.saturating_add(8) <= body.len() {
                run(off.saturating_add(4), 1, Type);
                let attrs = rd16(body, off).unwrap_or(0);
                off = off.saturating_add(if is_intro_virtual(attrs) { 12 } else { 8 });
            }
        }
        LeafKind::FIELDLIST => field_list_refs(body, &mut run),
        _ => {}
    }
}

/// Type indices inside a field list: a sequence of member records, each
/// starting with its own u16 kind and padded with `LF_PAD` bytes.
fn field_list_refs(body: &[u8], run: &mut impl FnMut(usize, usize, RefKind)) {
    let mut off = 0usize;
    while off < body.len() {
        let rest = &body[off..];
        let Some(kind) = rd16(rest, 0).map(LeafKind::from_u16) else {
            return;
        };
        let tail = |n: usize| rest.get(n..).unwrap_or_default();
        let len = match kind {
            // kind, attrs, type, offset (numeric)
            LeafKind::BCLASS => {
                run(off + 4, 1, RefKind::Type);
                8 + numeric_len(tail(8))
            }
            // kind, attrs, value (numeric), name
            LeafKind::ENUMERATE => {
                let n = 4 + numeric_len(tail(4));
                n + cstr_len(tail(n))
            }
            // kind, attrs, type, offset (numeric), name
            LeafKind::MEMBER => {
                run(off + 4, 1, RefKind::Type);
                let n = 8 + numeric_len(tail(8));
                n + cstr_len(tail(n))
            }
            // kind, count/attrs, type (method list / nested / static), name
            LeafKind::METHOD | LeafKind::NESTTYPE | LeafKind::STMEMBER => {
                run(off + 4, 1, RefKind::Type);
                8 + cstr_len(tail(8))
            }
            // kind, attrs, type, [vtable offset], name
            LeafKind::ONEMETHOD => {
                run(off + 4, 1, RefKind::Type);
                let n = if is_intro_virtual(rd16(rest, 2).unwrap_or(0)) {
                    12
                } else {
                    8
                };
                n + cstr_len(tail(n))
            }
            // kind, attrs, base class, vbptr type, two numerics
            LeafKind::VBCLASS | LeafKind::IVBCLASS => {
                run(off + 4, 2, RefKind::Type);
                let n = 12 + numeric_len(tail(12));
                n + numeric_len(tail(n))
            }
            // kind, pad, type
            LeafKind::VFUNCTAB | LeafKind::INDEX => {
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

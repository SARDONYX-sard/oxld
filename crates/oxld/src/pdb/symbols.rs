// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! CodeView symbol records: kinds, scopes and the type indices inside them.

use crate::typemerge::{self, RefKind};

use super::bytes::Put;
use super::bytes::{cstr_at, rd16, rd32, wr16};

/// A CodeView symbol record kind (`SYM_ENUM_e` in `cvinfo.h`; the
/// constants drop its `S_` prefix: `RecordKind::GPROC32` is `S_GPROC32`).
///
/// A newtype rather than an enum: records come from input files, so unknown
/// kinds must stay representable. It compiles to a plain `u16`.
///
/// A record is `u16 RecordLen` (bytes after this field), `u16 Kind`, then
/// kind-specific fields. Offsets in comments below count from after the
/// 4-byte prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub(super) struct RecordKind(u16);

#[allow(
    dead_code,
    reason = "a reference table; not every kind is used by name"
)]
impl RecordKind {
    pub(super) const COMPILE: Self = Self(0x0001);
    pub(super) const END: Self = Self(0x0006);
    pub(super) const SKIP: Self = Self(0x0007);
    pub(super) const FRAMEPROC: Self = Self(0x1012);
    pub(super) const ANNOTATION: Self = Self(0x1019);
    pub(super) const OBJNAME: Self = Self(0x1101);
    pub(super) const THUNK32: Self = Self(0x1102);
    pub(super) const BLOCK32: Self = Self(0x1103);
    pub(super) const LABEL32: Self = Self(0x1105);
    pub(super) const REGISTER: Self = Self(0x1106);
    pub(super) const CONSTANT: Self = Self(0x1107);
    pub(super) const UDT: Self = Self(0x1108);
    pub(super) const BPREL32: Self = Self(0x110b);
    pub(super) const LDATA32: Self = Self(0x110c);
    pub(super) const GDATA32: Self = Self(0x110d);
    pub(super) const PUB32: Self = Self(0x110e);
    pub(super) const LPROC32: Self = Self(0x110f);
    pub(super) const GPROC32: Self = Self(0x1110);
    pub(super) const REGREL32: Self = Self(0x1111);
    pub(super) const LTHREAD32: Self = Self(0x1112);
    pub(super) const GTHREAD32: Self = Self(0x1113);
    pub(super) const COMPILE2: Self = Self(0x1116);
    pub(super) const UNAMESPACE: Self = Self(0x1124);
    pub(super) const PROCREF: Self = Self(0x1125);
    pub(super) const LPROCREF: Self = Self(0x1127);
    pub(super) const TRAMPOLINE: Self = Self(0x112c);
    pub(super) const SEPCODE: Self = Self(0x1132);
    pub(super) const SECTION: Self = Self(0x1136);
    pub(super) const COFFGROUP: Self = Self(0x1137);
    pub(super) const EXPORT: Self = Self(0x1138);
    pub(super) const CALLSITEINFO: Self = Self(0x1139);
    pub(super) const FRAMECOOKIE: Self = Self(0x113a);
    pub(super) const COMPILE3: Self = Self(0x113c);
    pub(super) const ENVBLOCK: Self = Self(0x113d);
    pub(super) const LOCAL: Self = Self(0x113e);
    pub(super) const DEFRANGE: Self = Self(0x113f);
    pub(super) const DEFRANGE_SUBFIELD: Self = Self(0x1140);
    pub(super) const DEFRANGE_REGISTER: Self = Self(0x1141);
    pub(super) const DEFRANGE_FRAMEPOINTER_REL: Self = Self(0x1142);
    pub(super) const DEFRANGE_SUBFIELD_REGISTER: Self = Self(0x1143);
    pub(super) const DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE: Self = Self(0x1144);
    pub(super) const DEFRANGE_REGISTER_REL: Self = Self(0x1145);
    pub(super) const LPROC32_ID: Self = Self(0x1146);
    pub(super) const GPROC32_ID: Self = Self(0x1147);
    pub(super) const BUILDINFO: Self = Self(0x114c);
    pub(super) const INLINESITE: Self = Self(0x114d);
    pub(super) const INLINESITE_END: Self = Self(0x114e);
    pub(super) const PROC_ID_END: Self = Self(0x114f);
    pub(super) const FILESTATIC: Self = Self(0x1153);
    pub(super) const LPROC32_DPC: Self = Self(0x1155);
    pub(super) const LPROC32_DPC_ID: Self = Self(0x1156);
    pub(super) const ARMSWITCHTABLE: Self = Self(0x1159);
    pub(super) const CALLEES: Self = Self(0x115a);
    pub(super) const CALLERS: Self = Self(0x115b);
    pub(super) const INLINESITE2: Self = Self(0x115d);
    pub(super) const HEAPALLOCSITE: Self = Self(0x115e);
    pub(super) const INLINEES: Self = Self(0x1168);
    pub(super) const REGREL32_INDIR: Self = Self(0x1171);
    pub(super) const DEFRANGE_REGISTER_REL_INDIR: Self = Self(0x1177);
    pub(super) const ASSOCIATION: Self = Self(0x117c);
}

impl RecordKind {
    #[inline(always)]
    pub(super) const fn from_u16(v: u16) -> Self {
        Self(v)
    }

    #[inline(always)]
    pub(super) const fn as_u16(self) -> u16 {
        self.0
    }
}

/// Records that open a scope, closed by a matching `S_END`-like record.
/// Their first two fields are `u32 pParent` and `u32 pEnd` (module stream
/// offsets the linker fills in).
pub(super) fn opens_scope(kind: RecordKind) -> bool {
    matches!(
        kind,
        RecordKind::GPROC32
            | RecordKind::LPROC32
            | RecordKind::GPROC32_ID
            | RecordKind::LPROC32_ID
            | RecordKind::LPROC32_DPC
            | RecordKind::LPROC32_DPC_ID
            | RecordKind::BLOCK32
            | RecordKind::SEPCODE
            | RecordKind::THUNK32
            | RecordKind::INLINESITE
            | RecordKind::INLINESITE2
    )
}

pub(super) fn closes_scope(kind: RecordKind) -> bool {
    matches!(
        kind,
        RecordKind::END | RecordKind::PROC_ID_END | RecordKind::INLINESITE_END
    )
}

/// Appends the positions (offsets in the record body, after the 4-byte
/// prefix) of the type indices in a symbol record, and which stream they
/// point into. Returns `false` for kinds whose layout is unknown (they must
/// not be passed through, as they might hold type indices that would be wrong).
///
/// Positions are those of LLVM's `discoverTypeIndicesInSymbol`.
pub(super) fn symbol_type_refs(
    kind: RecordKind,
    body: &[u8],
    out: &mut Vec<(usize, RefKind)>,
) -> bool {
    use RefKind::{Id, Type};
    match kind {
        // Function type after pParent, pEnd, pNext, CodeSize, DbgStart, DbgEnd.
        RecordKind::GPROC32 | RecordKind::LPROC32 | RecordKind::LPROC32_DPC => out.push((24, Type)),
        // The `*_ID` forms hold a function ID (IPI) there instead.
        RecordKind::GPROC32_ID | RecordKind::LPROC32_ID | RecordKind::LPROC32_DPC_ID => {
            out.push((24, Id))
        }
        // Type first: e.g. S_GDATA32 = Type, Offset, Segment, Name.
        RecordKind::UDT
        | RecordKind::GDATA32
        | RecordKind::LDATA32
        | RecordKind::GTHREAD32
        | RecordKind::LTHREAD32
        | RecordKind::FILESTATIC
        | RecordKind::LOCAL
        | RecordKind::REGISTER
        | RecordKind::CONSTANT => out.push((0, Type)),
        // Build info: an `LF_BUILDINFO` ID (compiler, flags, source file).
        RecordKind::BUILDINFO => out.push((0, Id)),
        // Offset, then Type.
        RecordKind::BPREL32 | RecordKind::REGREL32 | RecordKind::REGREL32_INDIR => {
            out.push((4, Type))
        }
        // Offset u32, Section u16, pad/len u16, then Type.
        RecordKind::CALLSITEINFO | RecordKind::HEAPALLOCSITE => out.push((8, Type)),
        // pParent, pEnd, then the inlined function's ID.
        RecordKind::INLINESITE | RecordKind::INLINESITE2 => out.push((8, Id)),
        // u32 Count, then Count function IDs.
        RecordKind::CALLERS | RecordKind::CALLEES | RecordKind::INLINEES => {
            let n = rd32(body, 0).unwrap_or(0) as usize;
            for i in 0..n.min(body.len() / 4) {
                out.push((4usize.wrapping_add(i.wrapping_mul(4)), Id));
            }
        }
        // No type references.
        RecordKind::COMPILE
        | RecordKind::SKIP
        | RecordKind::END
        | RecordKind::SEPCODE
        | RecordKind::INLINESITE_END
        | RecordKind::PROC_ID_END
        | RecordKind::THUNK32
        | RecordKind::TRAMPOLINE
        | RecordKind::SECTION
        | RecordKind::COFFGROUP
        | RecordKind::EXPORT
        | RecordKind::ENVBLOCK
        | RecordKind::DEFRANGE
        | RecordKind::DEFRANGE_SUBFIELD
        | RecordKind::DEFRANGE_REGISTER
        | RecordKind::DEFRANGE_FRAMEPOINTER_REL
        | RecordKind::DEFRANGE_SUBFIELD_REGISTER
        | RecordKind::DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE
        | RecordKind::DEFRANGE_REGISTER_REL
        | RecordKind::DEFRANGE_REGISTER_REL_INDIR
        | RecordKind::BLOCK32
        | RecordKind::LABEL32
        | RecordKind::OBJNAME
        | RecordKind::COMPILE2
        | RecordKind::COMPILE3
        | RecordKind::FRAMEPROC
        | RecordKind::FRAMECOOKIE
        | RecordKind::UNAMESPACE
        | RecordKind::ANNOTATION
        | RecordKind::ARMSWITCHTABLE
        | RecordKind::ASSOCIATION
        | RecordKind::PUB32
        | RecordKind::PROCREF
        | RecordKind::LPROCREF => {}
        _ => return false,
    }
    true
}

/// Name of a record that goes to the globals stream (for its hash).
pub(super) fn global_name(rec: &[u8]) -> &[u8] {
    let kind = RecordKind::from_u16(rd16(rec, 2).unwrap_or(0));
    let off = match kind {
        // ProcRef: SumName u32, SymOffset u32, Module u16, Name.
        RecordKind::PROCREF | RecordKind::LPROCREF => 14,
        // Data: Type u32, Offset u32, Segment u16, Name.
        RecordKind::GDATA32
        | RecordKind::LDATA32
        | RecordKind::GTHREAD32
        | RecordKind::LTHREAD32 => 14,
        // UDT: Type u32, Name.
        RecordKind::UDT => 8,
        // Constant: Type u32, Value (numeric leaf), Name.
        RecordKind::CONSTANT => {
            8usize.saturating_add(typemerge::numeric_len(rec.get(8..).unwrap_or_default()))
        }
        _ => return &[],
    };
    cstr_at(rec, off)
}

/// Pads a record to 4 bytes and fixes its length field.
pub(super) fn finish_record(r: &mut Vec<u8>) {
    r.align4();
    let len = r.len().saturating_sub(2) as u16; // records are < 64 KiB by format
    wr16(r, 0, len);
}

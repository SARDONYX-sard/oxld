//! CodeView symbol records: kinds, scopes and the type indices inside them.

use super::bytes::Put;
use super::bytes::{cstr_at, rd16, rd32, wr16};

use crate::typemerge::{self, RefKind};

/// CodeView symbol record kinds (`SYM_ENUM_e` in `cvinfo.h`).
///
/// A record is `u16 RecordLen` (bytes after this field), `u16 Kind`, then
/// kind-specific fields. Offsets in comments below count from after the
/// 4-byte prefix.
#[allow(
    dead_code,
    reason = "a reference table; not every kind is used by name"
)]
pub(super) mod sym {
    pub const S_COMPILE: u16 = 0x0001;
    pub const S_END: u16 = 0x0006;
    pub const S_SKIP: u16 = 0x0007;
    pub const S_FRAMEPROC: u16 = 0x1012;
    pub const S_ANNOTATION: u16 = 0x1019;
    pub const S_OBJNAME: u16 = 0x1101;
    pub const S_THUNK32: u16 = 0x1102;
    pub const S_BLOCK32: u16 = 0x1103;
    pub const S_LABEL32: u16 = 0x1105;
    pub const S_REGISTER: u16 = 0x1106;
    pub const S_CONSTANT: u16 = 0x1107;
    pub const S_UDT: u16 = 0x1108;
    pub const S_BPREL32: u16 = 0x110b;
    pub const S_LDATA32: u16 = 0x110c;
    pub const S_GDATA32: u16 = 0x110d;
    pub const S_PUB32: u16 = 0x110e;
    pub const S_LPROC32: u16 = 0x110f;
    pub const S_GPROC32: u16 = 0x1110;
    pub const S_REGREL32: u16 = 0x1111;
    pub const S_LTHREAD32: u16 = 0x1112;
    pub const S_GTHREAD32: u16 = 0x1113;
    pub const S_COMPILE2: u16 = 0x1116;
    pub const S_UNAMESPACE: u16 = 0x1124;
    pub const S_PROCREF: u16 = 0x1125;
    pub const S_LPROCREF: u16 = 0x1127;
    pub const S_TRAMPOLINE: u16 = 0x112c;
    pub const S_SEPCODE: u16 = 0x1132;
    pub const S_SECTION: u16 = 0x1136;
    pub const S_COFFGROUP: u16 = 0x1137;
    pub const S_EXPORT: u16 = 0x1138;
    pub const S_CALLSITEINFO: u16 = 0x1139;
    pub const S_FRAMECOOKIE: u16 = 0x113a;
    pub const S_COMPILE3: u16 = 0x113c;
    pub const S_ENVBLOCK: u16 = 0x113d;
    pub const S_LOCAL: u16 = 0x113e;
    pub const S_DEFRANGE: u16 = 0x113f;
    pub const S_DEFRANGE_SUBFIELD: u16 = 0x1140;
    pub const S_DEFRANGE_REGISTER: u16 = 0x1141;
    pub const S_DEFRANGE_FRAMEPOINTER_REL: u16 = 0x1142;
    pub const S_DEFRANGE_SUBFIELD_REGISTER: u16 = 0x1143;
    pub const S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE: u16 = 0x1144;
    pub const S_DEFRANGE_REGISTER_REL: u16 = 0x1145;
    pub const S_LPROC32_ID: u16 = 0x1146;
    pub const S_GPROC32_ID: u16 = 0x1147;
    pub const S_BUILDINFO: u16 = 0x114c;
    pub const S_INLINESITE: u16 = 0x114d;
    pub const S_INLINESITE_END: u16 = 0x114e;
    pub const S_PROC_ID_END: u16 = 0x114f;
    pub const S_FILESTATIC: u16 = 0x1153;
    pub const S_LPROC32_DPC: u16 = 0x1155;
    pub const S_LPROC32_DPC_ID: u16 = 0x1156;
    pub const S_ARMSWITCHTABLE: u16 = 0x1159;
    pub const S_CALLEES: u16 = 0x115a;
    pub const S_CALLERS: u16 = 0x115b;
    pub const S_INLINESITE2: u16 = 0x115d;
    pub const S_HEAPALLOCSITE: u16 = 0x115e;
    pub const S_INLINEES: u16 = 0x1168;
    pub const S_REGREL32_INDIR: u16 = 0x1171;
    pub const S_DEFRANGE_REGISTER_REL_INDIR: u16 = 0x1177;
    pub const S_ASSOCIATION: u16 = 0x117c;
}
pub(super) use sym::*;

/// Records that open a scope, closed by a matching `S_END`-like record.
/// Their first two fields are `u32 pParent` and `u32 pEnd` (module stream
/// offsets the linker fills in).
pub(super) fn opens_scope(kind: u16) -> bool {
    matches!(
        kind,
        S_GPROC32
            | S_LPROC32
            | S_GPROC32_ID
            | S_LPROC32_ID
            | S_LPROC32_DPC
            | S_LPROC32_DPC_ID
            | S_BLOCK32
            | S_SEPCODE
            | S_THUNK32
            | S_INLINESITE
            | S_INLINESITE2
    )
}

pub(super) fn closes_scope(kind: u16) -> bool {
    matches!(kind, S_END | S_PROC_ID_END | S_INLINESITE_END)
}

/// Appends the positions (offsets in the record body, after the 4-byte
/// prefix) of the type indices in a symbol record, and which stream they
/// point into. Returns `false` for kinds whose layout is unknown (they must
/// not be passed through, as they might hold type indices that would be wrong).
///
/// Positions are those of LLVM's `discoverTypeIndicesInSymbol`.
pub(super) fn symbol_type_refs(kind: u16, body: &[u8], out: &mut Vec<(usize, RefKind)>) -> bool {
    use RefKind::{Id, Type};
    match kind {
        // Function type after pParent, pEnd, pNext, CodeSize, DbgStart, DbgEnd.
        S_GPROC32 | S_LPROC32 | S_LPROC32_DPC => out.push((24, Type)),
        // The `*_ID` forms hold a function ID (IPI) there instead.
        S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC_ID => out.push((24, Id)),
        // Type first: e.g. S_GDATA32 = Type, Offset, Segment, Name.
        S_UDT | S_GDATA32 | S_LDATA32 | S_GTHREAD32 | S_LTHREAD32 | S_FILESTATIC | S_LOCAL
        | S_REGISTER | S_CONSTANT => out.push((0, Type)),
        // Build info: an `LF_BUILDINFO` ID (compiler, flags, source file).
        S_BUILDINFO => out.push((0, Id)),
        // Offset, then Type.
        S_BPREL32 | S_REGREL32 | S_REGREL32_INDIR => out.push((4, Type)),
        // Offset u32, Section u16, pad/len u16, then Type.
        S_CALLSITEINFO | S_HEAPALLOCSITE => out.push((8, Type)),
        // pParent, pEnd, then the inlined function's ID.
        S_INLINESITE | S_INLINESITE2 => out.push((8, Id)),
        // u32 Count, then Count function IDs.
        S_CALLERS | S_CALLEES | S_INLINEES => {
            let n = rd32(body, 0).unwrap_or(0) as usize;
            for i in 0..n.min(body.len() / 4) {
                out.push((4usize.wrapping_add(i.wrapping_mul(4)), Id));
            }
        }
        // No type references.
        S_COMPILE
        | S_SKIP
        | S_END
        | S_SEPCODE
        | S_INLINESITE_END
        | S_PROC_ID_END
        | S_THUNK32
        | S_TRAMPOLINE
        | S_SECTION
        | S_COFFGROUP
        | S_EXPORT
        | S_ENVBLOCK
        | S_DEFRANGE
        | S_DEFRANGE_SUBFIELD
        | S_DEFRANGE_REGISTER
        | S_DEFRANGE_FRAMEPOINTER_REL
        | S_DEFRANGE_SUBFIELD_REGISTER
        | S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE
        | S_DEFRANGE_REGISTER_REL
        | S_DEFRANGE_REGISTER_REL_INDIR
        | S_BLOCK32
        | S_LABEL32
        | S_OBJNAME
        | S_COMPILE2
        | S_COMPILE3
        | S_FRAMEPROC
        | S_FRAMECOOKIE
        | S_UNAMESPACE
        | S_ANNOTATION
        | S_ARMSWITCHTABLE
        | S_ASSOCIATION
        | S_PUB32
        | S_PROCREF
        | S_LPROCREF => {}
        _ => return false,
    }
    true
}

/// Name of a record that goes to the globals stream (for its hash).
pub(super) fn global_name(rec: &[u8]) -> &[u8] {
    let kind = rd16(rec, 2).unwrap_or(0);
    let off = match kind {
        // ProcRef: SumName u32, SymOffset u32, Module u16, Name.
        S_PROCREF | S_LPROCREF => 14,
        // Data: Type u32, Offset u32, Segment u16, Name.
        S_GDATA32 | S_LDATA32 | S_GTHREAD32 | S_LTHREAD32 => 14,
        // UDT: Type u32, Name.
        S_UDT => 8,
        // Constant: Type u32, Value (numeric leaf), Name.
        S_CONSTANT => {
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

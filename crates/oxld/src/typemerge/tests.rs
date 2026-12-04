// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Tests of type merging.

use crate::ids::{FileId, Idx};
use crate::pdb::{hash_v1, rd32};

use super::ghash::merge_sources;
use super::hash::{crc_update, jam_crc, type_record_hash};
use super::records::LeafKind;
use super::records::{RefKind, numeric_len, type_record_refs};
use super::source::{MergedTypes, TypeSource};

fn rec(kind: LeafKind, body: &[u8]) -> Vec<u8> {
    let mut r = ((body.len() + 2) as u16).to_le_bytes().to_vec();
    r.extend(kind.as_u16().to_le_bytes());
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
    body.extend(LeafKind::MEMBER.as_u16().to_le_bytes());
    body.extend(3u16.to_le_bytes());
    body.extend(0x1001u32.to_le_bytes());
    body.extend(0u16.to_le_bytes());
    body.extend(b"x\0");
    body.extend([0xf2, 0xf1]);
    body.extend(LeafKind::ONEMETHOD.as_u16().to_le_bytes());
    body.extend((4u16 << 2).to_le_bytes()); // intro virtual: has vtable offset
    body.extend(0x1002u32.to_le_bytes());
    body.extend(8u32.to_le_bytes());
    body.extend(b"f\0");
    let mut out = Vec::new();
    type_record_refs(LeafKind::FIELDLIST, &body, &mut out);
    assert_eq!(out, vec![(4, RefKind::Type), (18, RefKind::Type)]);
}

#[test]
fn merge_dedups_and_remaps() {
    // Object A: 0x1000 = arglist(int), 0x1001 = procedure(void, 0x1000).
    // Object B: 0x1000 = func id(0, 0x1002), 0x1001 = arglist(int),
    //           0x1002 = procedure(void, 0x1001): same types as A.
    let arglist = rec(LeafKind::ARGLIST, &[1, 0, 0, 0, 0x74, 0, 0, 0]);
    let proc_ = |args: u32| {
        let mut b = 3u32.to_le_bytes().to_vec(); // return void
        b.extend([0, 0, 1, 0]); // call conv, options, param count
        b.extend(args.to_le_bytes());
        rec(LeafKind::PROCEDURE, &b)
    };
    let func_id = |ty: u32| {
        let mut b = 0u32.to_le_bytes().to_vec();
        b.extend(ty.to_le_bytes());
        b.extend(b"f\0\xf1\xf0");
        rec(LeafKind::FUNC_ID, &b)
    };
    let mut r = Vec::new();
    type_record_refs(LeafKind::FUNC_ID, &func_id(0)[4..], &mut r);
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
    let r = rec(LeafKind::STRUCTURE, &b);
    assert_eq!(type_record_hash(&r), hash_v1(b"P"));
    // Forward reference: CRC of the bytes.
    b[2] = 0x80;
    let r = rec(LeafKind::STRUCTURE, &b);
    assert_eq!(type_record_hash(&r), jam_crc(&r));
    // Standard CRC-32 (start and end inverted) of "123456789" is 0xCBF43926.
    assert_eq!(!crc_update(!0, b"123456789"), 0xCBF4_3926);
}

// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Tests of the PDB writer.

use std::path::Path;

use crate::typemerge::TypeStream;

use super::bytes::Put;
use super::bytes::{rd16, rd32};
use super::debug_dir::expand_alt_path;
use super::gsi::{gsi_cmp, gsi_hash};
use super::hash::hash_v1;
use super::info::{NameTable, bucket_count, named_stream_map};
use super::module_builder::ModuleBuilder;
use super::modules::module_names;
use super::msf::{BLOCK, MSF_MAGIC, is_fpm_block, write_msf};
use super::symbols::{RecordKind, global_name};

#[test]
fn hash_v1_matches_llvm() {
    // Case-insensitive for ASCII letters in whole words.
    assert_eq!(hash_v1(b"ABCD"), hash_v1(b"abcd"));
    // Word, half-word and byte paths.
    let h = |s: &[u8]| {
        let mut r = 0u32;
        let mut i = 0;
        while i + 4 <= s.len() {
            r ^= u32::from_le_bytes(s[i..i + 4].try_into().unwrap());
            i += 4;
        }
        if s.len() - i >= 2 {
            r ^= u16::from_le_bytes([s[i], s[i + 1]]) as u32;
            i += 2;
        }
        if i < s.len() {
            r ^= s[i] as u32;
        }
        r |= 0x2020_2020;
        r ^= r >> 11;
        r ^ (r >> 16)
    };
    for s in [
        &b""[..],
        b"/names",
        b"/LinkInfo",
        b"a.c",
        b"main",
        b"xyzzy12",
    ] {
        assert_eq!(hash_v1(s), h(s));
    }
}

#[test]
fn bucket_counts() {
    assert_eq!(bucket_count(0), 1);
    assert_eq!(bucket_count(1), 2);
    assert_eq!(bucket_count(3), 7);
    assert_eq!(bucket_count(4), 7);
    assert_eq!(bucket_count(5), 11);
}

#[test]
fn name_table_layout() {
    let mut t = NameTable::default();
    assert_eq!(t.insert(b"a.c").unwrap(), 1);
    assert_eq!(t.insert(b"b.h").unwrap(), 5);
    assert_eq!(t.insert(b"a.c").unwrap(), 1, "deduplicated");
    assert_eq!(t.insert(b"").unwrap(), 0);
    let v = t.serialize().unwrap();
    assert_eq!(rd32(&v, 0), Some(0xEFFE_EFFE));
    assert_eq!(rd32(&v, 8), Some(9)); // "\0a.c\0b.h\0"
    assert_eq!(&v[12..21], b"\0a.c\0b.h\0");
    assert_eq!(rd32(&v, 21), Some(4)); // 2 strings -> 4 buckets
    let buckets: Vec<u32> = (0..4).map(|i| rd32(&v, 25 + i * 4).unwrap()).collect();
    assert_eq!(buckets.iter().filter(|&&b| b != 0).count(), 2);
    let slot = hash_v1(b"a.c") as usize % 4;
    assert!(buckets[slot] == 1 || buckets.contains(&1));
    assert_eq!(rd32(&v, 41), Some(2)); // NameCount
}

#[test]
fn named_stream_map_grows_like_llvm() {
    // Capacity 1 -> after the first insert size 1 >= maxLoad(1) = 1 -> 2;
    // second insert: size 2 >= maxLoad(2) = 2 -> 4.
    let v = named_stream_map(&[("/LinkInfo", 5), ("/names", 6)]);
    let strings = rd32(&v, 0).unwrap() as usize;
    assert_eq!(strings, "/LinkInfo\0/names\0".len());
    let h = 4 + strings;
    assert_eq!(rd32(&v, h), Some(2)); // Size
    assert_eq!(rd32(&v, h + 4), Some(4)); // Capacity
    assert_eq!(rd32(&v, h + 8), Some(1)); // one present word
    let present = rd32(&v, h + 12).unwrap();
    assert_eq!(present.count_ones(), 2);
    assert_eq!(rd32(&v, h + 16), Some(0)); // no deleted words
    // Each name sits in its home bucket or the next free one.
    let slot = |s: &str| (hash_v1(s.as_bytes()) as u16) as u32 % 4;
    assert!(
        present & (1 << slot("/names")) != 0 || present & (1 << ((slot("/names") + 1) % 4)) != 0
    );
}

#[test]
fn gsi_bucket_order() {
    use std::cmp::Ordering::*;
    assert_eq!(gsi_cmp(b"ab", b"abc"), Less, "shorter first");
    assert_eq!(gsi_cmp(b"ABC", b"abd"), Less, "case-insensitive");
    assert_eq!(gsi_cmp(b"abc", b"ABC"), Equal);

    let v = gsi_hash(&[(b"main", 0), (b"foo", 20)]);
    assert_eq!(rd32(&v, 0), Some(0xFFFF_FFFF));
    assert_eq!(rd32(&v, 8), Some(16)); // 2 records
    // Records carry offset + 1.
    let offs: Vec<u32> = (0..2).map(|i| rd32(&v, 16 + i * 8).unwrap()).collect();
    assert!(offs.contains(&1) && offs.contains(&21));
    let bitmap_words = 129;
    let nonempty = if hash_v1(b"main") % 4096 == hash_v1(b"foo") % 4096 {
        1
    } else {
        2
    };
    assert_eq!(rd32(&v, 12), Some((bitmap_words + nonempty) * 4));
}

#[test]
fn msf_round_trip() {
    let streams = vec![vec![], vec![1u8; 10], vec![2u8; BLOCK + 1]];
    let f = write_msf(&streams).unwrap();
    assert_eq!(&f[..32], MSF_MAGIC);
    let num_blocks = rd32(&f, 40).unwrap() as usize;
    assert_eq!(f.len(), num_blocks * BLOCK);
    let dir_bytes = rd32(&f, 44).unwrap() as usize;
    let map = rd32(&f, 52).unwrap() as usize;
    // Read the directory back through the block map.
    let dir_block = rd32(&f, map * BLOCK).unwrap() as usize;
    assert!(dir_bytes <= BLOCK);
    let dir = &f[dir_block * BLOCK..dir_block * BLOCK + dir_bytes];
    assert_eq!(rd32(dir, 0), Some(3));
    assert_eq!(rd32(dir, 8), Some(10));
    assert_eq!(rd32(dir, 12), Some(BLOCK as u32 + 1));
    let b1 = rd32(dir, 16).unwrap() as usize; // stream 1's only block
    assert_eq!(&f[b1 * BLOCK..b1 * BLOCK + 10], &[1u8; 10]);
    let b2 = rd32(dir, 24).unwrap() as usize; // stream 2's second block
    assert_eq!(f[b2 * BLOCK], 2);
    assert!(!is_fpm_block(b1 as u32) && !is_fpm_block(b2 as u32));
    // FPM: blocks in use are 0 bits, the rest of the page is free (1).
    assert_eq!(f[BLOCK], 0);
    assert_eq!(f[2 * BLOCK - 1], 0xFF);
}

#[test]
fn symbols_scopes_and_globals() {
    // S_GPROC32_ID "f" { S_LOCAL } S_PROC_ID_END, then S_GDATA32 "g".
    let mut data: Vec<u8> = Vec::new();
    let mut rec = |kind: RecordKind, body: &[u8]| {
        let mut r: Vec<u8> = Vec::new();
        r.u16((body.len() + 2) as u16);
        r.u16(kind.as_u16());
        r.extend_from_slice(body);
        data.extend(r);
    };
    let mut proc_body = vec![0u8; 35];
    proc_body[24..28].copy_from_slice(&0x1003u32.to_le_bytes()); // func ID
    proc_body.extend(b"f\0");
    rec(RecordKind::GPROC32_ID, &proc_body);
    let mut local = 0x74u32.to_le_bytes().to_vec(); // int: kept
    local.extend([0, 0]);
    local.extend(b"x\0");
    rec(RecordKind::LOCAL, &local);
    rec(RecordKind::PROC_ID_END, &[]);
    let mut gdata = 0x1004u32.to_le_bytes().to_vec();
    gdata.extend([0; 6]);
    gdata.extend(b"g\0");
    rec(RecordKind::GDATA32, &gdata);
    rec(RecordKind::from_u16(0x7777), &[1, 2]); // unknown kind -> S_SKIP

    let mut b = ModuleBuilder {
        modi: 2,
        strtab: &[],
        syms: vec![4, 0, 0, 0],
        c13: Vec::new(),
        sym_fixups: Vec::new(),
        c13_fixups: Vec::new(),
        files: Vec::new(),
        globals: Vec::new(),
        scopes: Vec::new(),
        skip_depth: 0,
        types: None,
        ipi: &TypeStream::default(),
        refs: Vec::new(),
    };
    b.add_symbols(&data, &[]);
    let s = &b.syms;
    assert_eq!(rd16(s, 6), Some(RecordKind::GPROC32.as_u16()));
    assert_eq!(rd32(s, 4 + 4 + 24), Some(0), "function ID cleared");
    let plen = rd16(s, 4).unwrap() as usize + 2;
    assert_eq!(plen % 4, 0, "records are 4-aligned");
    let local_off = 4 + plen;
    assert_eq!(rd16(s, local_off + 2), Some(RecordKind::LOCAL.as_u16()));
    assert_eq!(rd32(s, local_off + 4), Some(0x74), "built-in type kept");
    let end_off = local_off + rd16(s, local_off).unwrap() as usize + 2;
    assert_eq!(rd16(s, end_off + 2), Some(RecordKind::END.as_u16()));
    assert_eq!(
        rd32(s, 4 + 8),
        Some(end_off as u32),
        "pEnd -> RecordKind::END"
    );
    let skip_off = end_off + 4;
    assert_eq!(rd16(s, skip_off + 2), Some(RecordKind::SKIP.as_u16()));
    // Globals: S_PROCREF for f (module 3, offset 4), then S_GDATA32 g.
    let g = &b.globals;
    assert_eq!(rd16(g, 2), Some(RecordKind::PROCREF.as_u16()));
    assert_eq!(rd32(g, 8), Some(4));
    assert_eq!(rd16(g, 12), Some(3));
    assert_eq!(global_name(g), b"f");
    let second = rd16(g, 0).unwrap() as usize + 2;
    assert_eq!(rd16(g, second + 2), Some(RecordKind::GDATA32.as_u16()));
    assert_eq!(rd32(g, second + 4), Some(0), "UDT type cleared");
    assert_eq!(global_name(&g[second..]), b"g");
}

#[test]
fn alt_path_expansion() {
    let p = expand_alt_path("%_PDB%", Path::new(r"C:\x\app.pdb"), Path::new("app.exe"));
    assert_eq!(p, "app.pdb");
    let p = expand_alt_path(
        r"D:\sym\%_PDB%.%_EXT%",
        Path::new("a.pdb"),
        Path::new("a.dll"),
    );
    assert_eq!(p, r"D:\sym\a.pdb.dll");
}

#[test]
fn module_name_split() {
    let (m, o) = module_names("x.lib(b.obj)");
    assert_eq!(m, "b.obj");
    assert!(o.ends_with("x.lib"));
    let (m, o) = module_names("a.obj");
    assert_eq!(m, o);
    assert!(m.ends_with("a.obj"));
}

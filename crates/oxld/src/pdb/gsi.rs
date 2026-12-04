// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Publics and globals: the GSI hash tables and the public symbols.

use oxld_coff::consts::IMAGE_SCN_CNT_CODE;
use rayon::prelude::*;

use crate::layout::{Addr, Layout};
use crate::resolve::Linker;
use crate::symtab::SymKind;

use super::bytes::Put;
use super::hash::hash_v1;
use super::symbols::{RecordKind, finish_record};

/// Number of hash buckets of a GSI hash table (`IPHR_HASH`).
const IPHR_HASH: usize = 4096;

/// GSI order within a bucket (`caseInsensitiveComparePchPchCchCch`): shorter
/// names first, then case-insensitive for ASCII (byte order otherwise).
pub(super) fn gsi_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| {
        if a.is_ascii() && b.is_ascii() {
            let l = |c: &u8| c.to_ascii_lowercase();
            a.iter().map(l).cmp(b.iter().map(l))
        } else {
            a.cmp(b)
        }
    })
}

/// A GSI hash table over symbol records (`name`, offset in the symbol
/// record stream):
///
/// ```text
/// u32 VerSignature 0xFFFFFFFF, u32 VerHdr 0xEFFE0000 + 19990810,
/// u32 HrSize (records * 8), u32 NumBuckets (bytes of bitmap + buckets)
/// hash records: (u32 Off = record offset + 1, u32 CRef = 1), grouped by bucket
/// bitmap: 4096 + 1 bits (129 words), bit = bucket not empty
/// u32 per non-empty bucket: index of its first record * 12
/// ```
///
/// The bucket of a name is `hash_v1(name) % 4096`.
pub(super) fn gsi_hash(entries: &[(&[u8], u32)]) -> Vec<u8> {
    let mut order: Vec<(usize, usize)> = entries
        .par_iter()
        .enumerate()
        .map(|(i, (name, _))| (hash_v1(name) as usize % IPHR_HASH, i))
        .collect();
    order.par_sort_unstable_by(|&(ba, ia), &(bb, ib)| {
        ba.cmp(&bb)
            .then_with(|| gsi_cmp(entries[ia].0, entries[ib].0))
            .then_with(|| entries[ia].1.cmp(&entries[ib].1))
    });
    let mut bucket_start = vec![u32::MAX; IPHR_HASH];
    for (pos, &(b, _)) in order.iter().enumerate().rev() {
        bucket_start[b] = pos as u32; // record count is far below 2^32
    }
    let words = (IPHR_HASH + 32) / 32;
    let mut bitmap = vec![0u32; words];
    let mut starts: Vec<u32> = Vec::new();
    for (b, &s) in bucket_start.iter().enumerate() {
        if s != u32::MAX {
            bitmap[b / 32] |= 1 << (b % 32);
            // "Offset" of the chain if records were 12 bytes (a 32-bit
            // in-memory struct of the reference implementation).
            starts.push(s.wrapping_mul(12));
        }
    }
    let mut v: Vec<u8> = Vec::new();
    v.u32(0xFFFF_FFFF);
    v.u32(0xEFFE_0000u32.wrapping_add(19990810));
    v.u32((order.len() as u32).wrapping_mul(8));
    v.u32(((words + starts.len()) as u32).wrapping_mul(4));
    for &(_, i) in &order {
        v.u32(entries[i].1.wrapping_add(1));
        v.u32(1);
    }
    for w in bitmap {
        v.u32(w);
    }
    for s in starts {
        v.u32(s);
    }
    v
}

/// A public symbol: an external name with its address (what `dumpbin
/// /symbols` calls "External"), so debuggers can name any function even
/// without full debug info.
pub(super) struct Public {
    pub(super) name: &'static str,
    /// 2 = function.
    pub(super) flags: u32,
    segment: u16,
    pub(super) offset: u32,
}

pub(super) fn collect_publics(lk: &Linker, layout: &Layout) -> Vec<Public> {
    let mut v: Vec<Public> = lk
        .symtab
        .syms
        .indices()
        .filter_map(|id| {
            let sym = lk.symtab.get(id);
            // A weak alias (e.g. `??_E` vector deleting destructor -> `??_G`
            // scalar one) is listed under its own name, at its target.
            let target = lk.symtab.get(lk.symtab.resolve_alias(id));
            let flags = match target.kind {
                SymKind::Defined { file, section, .. } => {
                    let s = section
                        .to_index()
                        .and_then(|i| lk.files[file].sections.get(i))?;
                    if s.characteristics & IMAGE_SCN_CNT_CODE != 0 {
                        2
                    } else {
                        0
                    }
                }
                SymKind::Thunk(_) => 2,
                SymKind::Common { .. } | SymKind::Import(_) => 0,
                // Absolute: the linker's own (e.g. `__guard_flags`) and
                // objects' (e.g. `__AbsoluteZero`), like link.exe.
                SymKind::Absolute { .. } => 0,
                _ => return None,
            };
            let rva = match layout.global_addr(lk, id) {
                Addr::Rva(rva) => rva,
                // Absolute: in the section map's last ("absolute") entry,
                // e.g. `__guard_flags` = 0x100 -> segment n+1, offset 0x100.
                Addr::Abs(value) => {
                    return Some(Public {
                        name: sym.name,
                        flags: 0,
                        // Fewer than 96 sections (PE limit), so n+1 fits.
                        segment: (layout.sections.len() as u16).wrapping_add(1),
                        // Truncation intended: CodeView offsets are 32-bit.
                        offset: value as u32,
                    });
                }
                _ => return None,
            };
            let (segment, sec_rva) = layout.section_of(rva)?;
            Some(Public {
                name: sym.name,
                flags,
                segment,
                // The section contains `rva`.
                offset: rva.wrapping_sub(sec_rva),
            })
        })
        .filter(|p| !p.name.is_empty())
        .collect();
    // The import tables' own names (they are built by the linker here, not
    // taken from the import libraries' objects that define them for link.exe).
    if !layout.idata_chunk.is_none() {
        let base = layout.chunks[layout.idata_chunk].rva;
        for (name, off) in layout.imports.table_symbols() {
            // Both terms are < image size (< 2 GiB): no overflow.
            if let Some((segment, sec_rva)) = layout.section_of(base.wrapping_add(off)) {
                v.push(Public {
                    name: crate::symtab::leak(name),
                    flags: 0,
                    segment,
                    offset: base.wrapping_add(off).wrapping_sub(sec_rva),
                });
            }
        }
    }
    v.par_sort_unstable_by(|a, b| {
        a.name
            .cmp(b.name)
            .then(a.segment.cmp(&b.segment))
            .then(a.offset.cmp(&b.offset))
    });
    v
}

/// `S_PUB32`: u32 Flags, u32 Offset, u16 Segment, Name.
pub(super) fn public_record(p: &Public) -> Vec<u8> {
    let mut r: Vec<u8> = Vec::new();
    r.u16(0);
    r.u16(RecordKind::PUB32.as_u16());
    r.u32(p.flags);
    r.u32(p.offset);
    r.u16(p.segment);
    r.cstr(p.name.as_bytes());
    finish_record(&mut r);
    r
}

/// Publics stream: header, GSI hash, then the address map (record offsets
/// sorted by address, for address -> name lookups).
///
/// ```text
/// u32 SymHash (GSI bytes), u32 AddrMap (bytes), u32 NumThunks 0,
/// u32 SizeOfThunk 0, u16 ISectThunkTable 0, u16 pad, u32 OffThunkTable 0,
/// u32 NumSections 0
/// ```
pub(super) fn publics_stream(publics: &[Public], offsets: &[u32]) -> Vec<u8> {
    let entries: Vec<(&[u8], u32)> = publics
        .iter()
        .zip(offsets)
        .map(|(p, &o)| (p.name.as_bytes(), o))
        .collect();
    let hash = gsi_hash(&entries);
    let mut addr: Vec<usize> = (0..publics.len()).collect();
    addr.par_sort_unstable_by(|&a, &b| {
        let (pa, pb) = (&publics[a], &publics[b]);
        (pa.segment, pa.offset, pa.name).cmp(&(pb.segment, pb.offset, pb.name))
    });
    let mut v: Vec<u8> = Vec::new();
    v.u32(hash.len() as u32);
    v.u32((addr.len() as u32).wrapping_mul(4));
    v.u32(0);
    v.u32(0);
    v.u16(0);
    v.u16(0);
    v.u32(0);
    v.u32(0);
    v.extend(hash);
    for i in addr {
        v.u32(offsets[i]);
    }
    v
}

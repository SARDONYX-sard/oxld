// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `/OPT:ICF`: identical COMDAT folding.
//!
//! # What and why
//!
//! C++ templates and Rust generics produce many functions whose machine code
//! is byte-for-byte the same: e.g. `std::vector<int*>::size` and
//! `std::vector<char*>::size`, or `Vec<u32>::len` and `Vec<i32>::len`.
//! Each sits in its own COMDAT section. ICF keeps one copy and points every
//! symbol of the others at it, which typically shrinks code by 5-15%.
//! Read-only data (string literals, constant tables) is folded the same way.
//!
//! Two sections are identical when they have the same name, flags (except
//! the alignment), bytes and relocations, *and* every relocation points to
//! the same symbol or to identical sections at the same offset, *and* their
//! associated sections (`.pdata`/`.xdata` unwind info) are identical too.
//! "Identical sections" is recursive (functions can call each other, or
//! themselves), so it is found as a fixed point:
//!
//! 1. Group sections by everything except the relocation *targets'
//!    identity* ("constant" part: name, flags, bytes, relocation types and
//!    offsets, and targets that are not foldable sections).
//! 2. Repeatedly split groups whose members point to sections in different
//!    groups, until nothing changes. Members of a final group are identical.
//!
//! e.g. `f` calls `g`, `f2` calls `g2`, and `g` and `g2` are identical:
//! round 1 groups {f, f2} and {g, g2}; round 2 checks f -> {g, g2} and
//! f2 -> {g, g2}: same group, nothing splits; f2 folds into f, g2 into g.
//!
//! Function addresses then compare equal (`&f == &f2`), which C and C++
//! allow for folding by the linker; link.exe does the same.
//!
//! # Eligibility
//!
//! Live COMDAT sections holding code or initialized read-only data, whose
//! associated sections are only unwind info, debug info or CFG tables. Not
//! writable data (two variables must stay distinct), not uninitialized data.
//!
//! Each round processes all groups in parallel (Jacobi style: reads the
//! previous round's groups), so the result does not depend on scheduling.
//!
//! Design follows lld's `ICF.cpp`.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: lld/COFF/ICF.cpp)

use std::hash::{Hash, Hasher};

use oxld_coff::consts::{
    IMAGE_SCN_ALIGN_MASK, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_WRITE,
};
use rayon::prelude::*;
use rustc_hash::FxHasher;

use crate::err;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{FileId, Idx, SymId};
use crate::resolve::{Linker, ObjSym};
use crate::symtab::SymKind;

/// Where a relocation points, independent of the file it appears in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Target {
    /// A global symbol not defined in a section (import, common, absolute,
    /// undefined): equal only to the same symbol.
    Sym(SymId),
    /// Offset `value` in section `sec` (0-based) of `file`.
    Sec { file: FileId, sec: u32, value: u32 },
    /// A file-local absolute value.
    Abs(u32),
    /// An invalid symbol index (cannot match anything else).
    Invalid(u32),
}

/// One relocation: (offset in the section, type, target).
type Reloc = (u32, u16, Target);

/// A foldable section and what comparing it needs.
struct Cand {
    file: FileId,
    sec: u32,
    relocs: Vec<Reloc>,
    /// Associated sections (e.g. its `.pdata`), as section indices of `file`.
    children: Vec<u32>,
}

/// Whether a live section may be folded.
fn eligible(s: &crate::resolve::InputSection) -> bool {
    s.live
        && s.is_comdat()
        && s.characteristics & IMAGE_SCN_MEM_WRITE == 0
        && s.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA) != 0
}

/// Associated sections that take part in the comparison. Debug info and
/// Control Flow Guard tables do not affect the code's behavior.
fn compared_child(name: &str) -> bool {
    !name.starts_with(".debug") && !matches!(name, ".gfids$y" | ".giats$y" | ".gljmp$y")
}

/// Associated sections link.exe knows how to compare: unwind info, debug
/// info and Control Flow Guard tables.
fn known_child(name: &str) -> bool {
    name.starts_with(".debug")
        || matches!(
            name,
            ".pdata" | ".xdata" | ".gfids$y" | ".giats$y" | ".gljmp$y" | ".gehcont$y"
        )
}

/// Per section of `f`: whether it has an associated section of another kind,
/// which keeps link.exe from folding it (measured; lld compares it instead).
/// e.g. the x64 CRT's `__NLG_Dispatch2` and `__NLG_Return2` are both a
/// single `ret`, but each has empty `.gsspr$y`/`.gssep$x` children: link.exe
/// keeps both, and so each gets its own `/GUARD:CF` table entry.
fn pinned_parents(f: &crate::resolve::ObjFile) -> Vec<bool> {
    let mut pinned = vec![false; f.sections.len()];
    for s in &f.sections {
        if s.live
            && s.assoc_parent != u32::MAX
            && !known_child(s.name)
            && let Some(p) = pinned.get_mut(s.assoc_parent as usize)
        {
            *p = true;
        }
    }
    pinned
}

/// Folds identical sections. Returns the number of sections removed.
///
/// Each folded section is marked dead and recorded in `lk.icf_folds` with
/// the section that replaces it; layout gives it the replacement's address,
/// so all symbols defined in it resolve into the kept copy.
pub fn fold(lk: &mut Linker) -> Result<usize> {
    let lk_ro: &Linker = lk;

    // Candidates, and a per-file map section -> candidate index.
    let mut cands: Vec<Cand> = Vec::new();
    let mut index: Vec<Vec<u32>> = Vec::with_capacity(lk_ro.files.len());
    for (fi, f) in lk_ro.files.iter_enumerated() {
        let mut m = vec![u32::MAX; f.sections.len()];
        let pinned = pinned_parents(f);
        for (si, s) in f.sections.iter().enumerate() {
            if eligible(s) && !pinned[si] {
                // < 2^32 candidates: each is a section of an input file.
                m[si] = cands.len() as u32;
                cands.push(Cand {
                    file: fi,
                    sec: si as u32,
                    relocs: Vec::new(),
                    children: Vec::new(),
                });
            }
        }
        index.push(m);
    }
    if cands.len() < 2 {
        return Ok(0);
    }

    // Relocations and children of each candidate (parallel).
    cands.par_iter_mut().try_for_each(|c| -> Result<()> {
        let f = &lk_ro.files[c.file];
        let hdr = &f.obj.sections[c.sec as usize];
        let relocs = f.obj.relocations(hdr).map_err(|e| {
            err!(
                f.name,
                Lnk::InvalidOrCorruptFile,
                "invalid or corrupt file: {e}"
            )
        })?;
        c.relocs = relocs
            .map(|r| (r.offset, r.kind, target(lk_ro, c.file, r.symbol_index)))
            .collect();
        c.relocs.sort_unstable_by_key(|r| (r.0, r.1));
        Ok(())
    })?;
    for (fi, f) in lk_ro.files.iter_enumerated() {
        for (si, s) in f.sections.iter().enumerate() {
            if s.live && s.assoc_parent != u32::MAX && compared_child(s.name) {
                let p = index[fi.index()]
                    .get(s.assoc_parent as usize)
                    .copied()
                    .unwrap_or(u32::MAX);
                if p != u32::MAX {
                    cands[p as usize].children.push(si as u32);
                }
            }
        }
    }

    // Identity of a section for comparisons: its group if it is a
    // candidate, otherwise a value unique to it (bit 63 set).
    let ident = |class: &[u32], file: FileId, sec: u32| -> u64 {
        match index[file.index()].get(sec as usize) {
            Some(&c) if c != u32::MAX => u64::from(class[c as usize]),
            _ => (1 << 63) | (u64::from(file.0) << 32) | u64::from(sec),
        }
    };

    // --- 1. Group by the constant part --------------------------------------
    let const_hash: Vec<u64> = cands
        .par_iter()
        .map(|c| {
            let s = &lk_ro.files[c.file].sections[c.sec as usize];
            let mut h = FxHasher::default();
            let flags = s.characteristics & !IMAGE_SCN_ALIGN_MASK;
            (s.name, flags, s.size, c.children.len()).hash(&mut h);
            xxhash_rust::xxh3::xxh3_64(s.data).hash(&mut h);
            for &(off, kind, t) in &c.relocs {
                (off, kind).hash(&mut h);
                match t {
                    Target::Sec { value, .. } => value.hash(&mut h),
                    other => other.hash(&mut h),
                }
            }
            h.finish()
        })
        .collect();
    let const_eq = |a: &Cand, b: &Cand| -> bool {
        let (sa, sb) = (
            &lk_ro.files[a.file].sections[a.sec as usize],
            &lk_ro.files[b.file].sections[b.sec as usize],
        );
        sa.name == sb.name
            // Alignment may differ, like link.exe: the kept section gets the
            // largest (e.g. a handler compiled `16 byte align` in one library
            // and `1 byte align` in another).
            && sa.characteristics & !IMAGE_SCN_ALIGN_MASK == sb.characteristics & !IMAGE_SCN_ALIGN_MASK
            && sa.size == sb.size
            && sa.data == sb.data
            && a.children.len() == b.children.len()
            && a.relocs.len() == b.relocs.len()
            && a.relocs.iter().zip(&b.relocs).all(|(x, y)| {
                x.0 == y.0
                    && x.1 == y.1
                    && match (x.2, y.2) {
                        (Target::Sec { value: v1, .. }, Target::Sec { value: v2, .. }) => v1 == v2,
                        // A broken symbol reference never matches.
                        (Target::Invalid(_), _) | (_, Target::Invalid(_)) => false,
                        (t1, t2) => t1 == t2,
                    }
            })
    };
    // `order` lists candidates grouped: each group is a contiguous range,
    // and a candidate's group id (`class`) is the start of its range.
    let mut order: Vec<u32> = (0..cands.len() as u32).collect();
    order.par_sort_unstable_by_key(|&i| (const_hash[i as usize], i));
    let mut class = vec![0u32; cands.len()];
    let mut start = 0usize;
    while start < order.len() {
        let h = const_hash[order[start] as usize];
        let mut end = start + 1;
        while end < order.len() && const_hash[order[end] as usize] == h {
            end += 1;
        }
        // Same hash: split by exact comparison (collisions are rare, so
        // this is usually a single group).
        let mut members: Vec<u32> = order[start..end].to_vec();
        let mut pos = start;
        while !members.is_empty() {
            let lead = members[0];
            let (same, rest): (Vec<u32>, Vec<u32>) = members
                .iter()
                .partition(|&&m| const_eq(&cands[lead as usize], &cands[m as usize]));
            let group = pos as u32;
            for &m in &same {
                order[pos] = m;
                class[m as usize] = group;
                pos += 1;
            }
            members = rest;
        }
        start = end;
    }

    // --- 2. Refine by the targets' groups until stable ----------------------
    // Signature of a candidate under the current grouping.
    let signature = |class: &[u32], c: &Cand| -> Vec<u64> {
        let mut v = Vec::with_capacity(c.relocs.len() + c.children.len());
        for &(_, _, t) in &c.relocs {
            if let Target::Sec { file, sec, .. } = t {
                v.push(ident(class, file, sec));
            }
        }
        for &ch in &c.children {
            v.push(ident(class, c.file, ch));
        }
        v
    };
    loop {
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut s = 0usize;
        while s < order.len() {
            let mut e = s + 1;
            while e < order.len() && class[order[e] as usize] == class[order[s] as usize] {
                e += 1;
            }
            if e - s > 1 {
                ranges.push((s, e));
            }
            s = e;
        }
        // Each multi-member group: sort by signature; report new sub-ranges.
        let class_ro = &class;
        let splits: Vec<(usize, Vec<u32>, Vec<usize>)> = ranges
            .par_iter()
            .filter_map(|&(s, e)| {
                let mut m: Vec<(Vec<u64>, u32)> = order[s..e]
                    .iter()
                    .map(|&i| (signature(class_ro, &cands[i as usize]), i))
                    .collect();
                if m.iter().all(|x| x.0 == m[0].0) {
                    return None;
                }
                m.sort_unstable();
                let mut cuts = vec![0];
                for k in 1..m.len() {
                    if m[k].0 != m[k - 1].0 {
                        cuts.push(k);
                    }
                }
                Some((s, m.into_iter().map(|x| x.1).collect(), cuts))
            })
            .collect();
        if splits.is_empty() {
            break;
        }
        for (s, members, cuts) in splits {
            for (k, &m) in members.iter().enumerate() {
                order[s + k] = m;
                // The sub-range containing position k starts at the last cut <= k.
                let cut = cuts[cuts.partition_point(|&c| c <= k) - 1];
                class[m as usize] = (s + cut) as u32;
            }
        }
    }

    // --- 3. Fold: the first candidate (input order) of each group is kept --
    let mut folds: Vec<((FileId, u32), (FileId, u32))> = Vec::new();
    let mut s = 0usize;
    while s < order.len() {
        let mut e = s + 1;
        while e < order.len() && class[order[e] as usize] == class[order[s] as usize] {
            e += 1;
        }
        if e - s > 1 {
            let keep = *order[s..e].iter().min().expect("non-empty group");
            let k = &cands[keep as usize];
            for &m in &order[s..e] {
                if m != keep {
                    let c = &cands[m as usize];
                    folds.push(((c.file, c.sec), (k.file, k.sec)));
                }
            }
        }
        s = e;
    }
    for &((f, s), (kf, ks)) in &folds {
        let align = lk.files[f].sections[s as usize].align;
        let keep = &mut lk.files[kf].sections[ks as usize];
        keep.align = keep.align.max(align);
        lk.files[f].sections[s as usize].live = false;
    }
    let n = folds.len();
    if lk.config.verbose {
        for &((f, s), (kf, ks)) in &folds {
            lk.config.diag.message(format_args!(
                "oxld: ICF: {}({}) folded into {}({})",
                lk.files[f].name,
                lk.files[f].sections[s as usize].name,
                lk.files[kf].name,
                lk.files[kf].sections[ks as usize].name
            ));
        }
    }
    lk.icf_folds = folds;
    Ok(n)
}

/// The target of symbol table entry `sym` of `file`.
fn target(lk: &Linker, file: FileId, sym: u32) -> Target {
    match lk.files[file].syms.get(sym as usize).copied() {
        Some(ObjSym::Local { section, value }) => match section.to_index() {
            Some(s) => Target::Sec {
                file,
                sec: s as u32,
                value,
            },
            None => Target::Invalid(sym),
        },
        Some(ObjSym::Abs(v)) => Target::Abs(v),
        Some(ObjSym::Global(id)) => {
            let id = lk.symtab.resolve_alias(id);
            match lk.symtab.get(id).kind {
                SymKind::Defined {
                    file,
                    section,
                    value,
                    ..
                } => match section.to_index() {
                    Some(s) => Target::Sec {
                        file,
                        sec: s as u32,
                        value,
                    },
                    None => Target::Sym(id),
                },
                _ => Target::Sym(id),
            }
        }
        _ => Target::Invalid(sym),
    }
}

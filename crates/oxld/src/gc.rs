// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `/OPT:REF`: garbage collection of unreferenced sections.
//!
//! # What and why
//!
//! With `/Gy` (on by default for `/O2`) or for inline functions and templates,
//! the compiler puts every function and every piece of read-only data into its
//! own COMDAT section, e.g. `.text$mn` holding just `?push_back@...`. Many of
//! those are never called by the final program: a header-only library may
//! instantiate hundreds of functions per object file. `/OPT:REF` drops every
//! COMDAT section that the program cannot reach, which typically shrinks the
//! image by a third.
//!
//! # Algorithm
//!
//! A mark phase over the graph "section --relocation--> section":
//!
//! - Roots: every non-COMDAT section that is still live (a plain `.text` or
//!   `.data` is always kept, like link.exe and lld), plus the sections that
//!   define the entry point, `/INCLUDE` symbols, `_tls_used` and
//!   `_load_config_used` (read by the Windows loader, not by code).
//! - Edges: each relocation in a reached section reaches the section of its
//!   target symbol (a local symbol, or a global one after following weak aliases).
//!   An ASSOCIATIVE COMDAT (e.g. the `.pdata`/`.xdata` unwind info of a
//!   function) is reached together with its parent section.
//! - Everything not reached is discarded.
//!
//! Like mold, the traversal is a level-synchronous parallel BFS: each round
//! scans all sections found in the previous round in parallel, claiming newly
//! found sections with an atomic swap so each is visited exactly once.
//!
//! The same traversal also records which symbols are referenced from live
//! code, which decides e.g. which DLL imports get an IAT slot (so an import
//! used only by a discarded function is not imported).
//!
//! Design follows lld's `MarkLive.cpp`.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: lld/COFF/MarkLive.cpp)
//! SPDX-License-Identifier: MIT (mold: elf/gc_sections.rs)

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use rayon::prelude::*;

use crate::err;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{FileId, Idx, IndexVec, SymId};
use crate::resolve::{Linker, ObjSym};
use crate::symtab::SymKind;

/// A section of an input file: `(file, 0-based section index)`.
type SecRef = (FileId, u32);

/// Marks reachable sections, discards the rest (sets `live = false`) and
/// returns which symbols are referenced from live sections or roots.
///
/// Replaces the `referenced` flags computed by [`crate::layout::scan_references`],
/// which counted references from all sections, including ones discarded here.
pub fn mark_live(lk: &mut Linker) -> Result<IndexVec<SymId, bool>> {
    let lk_ro: &Linker = lk;

    // Flat "visited" flags: section `s` of file `f` is at `base[f] + s`.
    // Prefix sums of section counts, computed with `checked_add`; afterwards
    // `base[f] + s` (with `s` < that file's count) is <= `total`, so it cannot
    // overflow and plain `+` is used.
    let mut base = Vec::with_capacity(lk_ro.files.len() + 1);
    let mut total = 0usize;
    for f in lk_ro.files.iter() {
        base.push(total);
        total = total
            .checked_add(f.sections.len())
            .expect("section count overflow");
    }
    let visited: Vec<AtomicBool> = (0..total).map(|_| AtomicBool::new(false)).collect();
    let referenced: Vec<AtomicBool> = (0..lk_ro.symtab.syms.len())
        .map(|_| AtomicBool::new(false))
        .collect();

    // ASSOCIATIVE children per file, as (parent, child) sorted by parent, so the
    // children of a section are one `partition_point` range.
    let children: Vec<Vec<(u32, u32)>> = lk_ro
        .files
        .as_slice()
        .par_iter()
        .map(|f| {
            let mut v: Vec<(u32, u32)> = f
                .sections
                .iter()
                .enumerate()
                .filter(|(_, s)| s.assoc_parent != u32::MAX)
                // `i < sections.len()`, which came from a u32 section count.
                .map(|(i, s)| (s.assoc_parent, i as u32))
                .collect();
            v.sort_unstable();
            v
        })
        .collect();

    // Claims a section: true only for the first caller, and only if the section
    // was not already discarded (duplicate COMDAT, `.drectve`, ...).
    let claim = |(f, s): SecRef| -> bool {
        let file = &lk_ro.files[f];
        let Some(sec) = file.sections.get(s as usize) else {
            return false;
        };
        sec.live && !visited[base[f.index()] + s as usize].swap(true, Relaxed)
    };
    // The section defining a (resolved) symbol, if it is a regular section.
    let section_of = |id: SymId| -> Option<SecRef> {
        match lk_ro.symtab.get(lk_ro.symtab.resolve_alias(id)).kind {
            SymKind::Defined { file, section, .. } => {
                // `to_index` fails only for non-section numbers; the cast is
                // exact since a section index came from a u32 count.
                section.to_index().map(|i| (file, i as u32))
            }
            _ => None,
        }
    };
    let mark_sym = |id: SymId| {
        referenced[id.index()].store(true, Relaxed);
        referenced[lk_ro.symtab.resolve_alias(id).index()].store(true, Relaxed);
    };

    // --- Roots ------------------------------------------------------------
    let mut work: Vec<SecRef> = Vec::new();
    for (fi, f) in lk_ro.files.iter_enumerated() {
        for (si, s) in f.sections.iter().enumerate() {
            // `si` < section count (a u32): exact cast.
            if s.live && !s.is_comdat() && claim((fi, si as u32)) {
                work.push((fi, si as u32));
            }
        }
    }
    let mut root_syms: Vec<SymId> = lk_ro.roots.clone();
    for name in ["_tls_used", "_load_config_used"] {
        if let Some(id) = lk_ro
            .symtab
            .find(&crate::arch::c_symbol(lk_ro.machine, name))
        {
            root_syms.push(id);
        }
    }
    for id in root_syms {
        mark_sym(id);
        if let Some(r) = section_of(id).filter(|&r| claim(r)) {
            work.push(r);
        }
    }

    // --- Level-synchronous BFS ----------------------------------------------
    while !work.is_empty() {
        let next: Vec<Vec<SecRef>> = work
            .par_iter()
            .map(|&(fi, si)| -> Result<Vec<SecRef>> {
                let f = &lk_ro.files[fi];
                let mut found = Vec::new();
                // Associative children live and die with their parent.
                let kids = &children[fi.index()];
                let start = kids.partition_point(|&(p, _)| p < si);
                for &(_, c) in kids[start..].iter().take_while(|&&(p, _)| p == si) {
                    if claim((fi, c)) {
                        found.push((fi, c));
                    }
                }
                let hdr = &f.obj.sections[si as usize];
                let relocs = f.obj.relocations(hdr).map_err(|e| {
                    err!(
                        f.name,
                        Lnk::InvalidOrCorruptFile,
                        "invalid or corrupt file: {e}"
                    )
                })?;
                for r in relocs {
                    let target = match f.syms.get(r.symbol_index as usize).copied() {
                        Some(ObjSym::Local { section, .. }) => {
                            section.to_index().map(|i| (fi, i as u32))
                        }
                        Some(ObjSym::Global(id)) => {
                            mark_sym(id);
                            section_of(id)
                        }
                        _ => None,
                    };
                    if let Some(t) = target.filter(|&t| claim(t)) {
                        found.push(t);
                    }
                }
                Ok(found)
            })
            .collect::<Result<_>>()?;
        work = next.into_iter().flatten().collect();
    }

    // --- Sweep ----------------------------------------------------------------
    let mut discarded = 0usize;
    for (fi, f) in lk.files.iter_enumerated_mut() {
        let b = base[fi.index()];
        for (si, s) in f.sections.iter_mut().enumerate() {
            if s.live && !visited[b + si].load(Relaxed) {
                s.live = false;
                // Bounded by the total section count (a usize): no overflow.
                discarded = discarded.wrapping_add(1);
            }
        }
    }
    if lk.config.verbose {
        lk.config.diag.message(format_args!(
            "Discarded {discarded} unreferenced sections (/OPT:REF)"
        ));
    }

    Ok(IndexVec::from_vec(
        referenced.into_iter().map(AtomicBool::into_inner).collect(),
    ))
}

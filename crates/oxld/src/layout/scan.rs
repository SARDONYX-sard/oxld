// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The reference scan: which sections and symbols the output needs.

use rayon::prelude::*;
use rustc_hash::FxHashMap;

use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{FileId, Idx, IndexVec, SymId};
use crate::resolve::{Linker, ObjSym};
use crate::symtab::SymKind;
use crate::{bail, err};

/// Marks every global symbol referenced by a relocation in a live section, and
/// reports undefined ones (LNK2019 / LNK2001).
///
/// Returns `referenced[sym_id]`.
pub fn scan_references(lk: &mut Linker) -> Result<IndexVec<SymId, bool>> {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    // Files are scanned in parallel; "referenced" flags are set with atomic
    // stores (any thread may mark any symbol, and `true` is the only value
    // ever written, so `Relaxed` ordering is enough).
    let flags: Vec<AtomicBool> = (0..lk.symtab.syms.len())
        .map(|_| AtomicBool::new(false))
        .collect();
    let is_undef = |id: SymId| {
        matches!(
            lk.symtab.get(id).kind,
            SymKind::Undefined | SymKind::Lazy { .. }
        )
    };

    let per_file: Vec<Vec<(SymId, FileId)>> = lk
        .files
        .as_slice()
        .par_iter()
        .enumerate()
        .map(|(fi, f)| -> Result<Vec<(SymId, FileId)>> {
            let fi = FileId::from_usize(fi);
            let mut undefined = Vec::new();
            for (si, sec) in f.sections.iter().enumerate() {
                if !sec.live {
                    continue;
                }
                let hdr = &f.obj.sections[si];
                let relocs = f.obj.relocations(hdr).map_err(|e| {
                    err!(
                        f.name,
                        Lnk::InvalidOrCorruptFile,
                        "invalid or corrupt file: {e}"
                    )
                })?;
                for r in relocs {
                    let Some(ObjSym::Global(id)) = f.syms.get(r.symbol_index as usize).copied()
                    else {
                        continue;
                    };
                    let target = lk.symtab.resolve_alias(id);
                    flags[id.index()].store(true, Relaxed);
                    flags[target.index()].store(true, Relaxed);
                    if is_undef(target) {
                        undefined.push((id, fi));
                    }
                }
            }
            Ok(undefined)
        })
        .collect::<Result<_>>()?;

    let mut referenced: IndexVec<SymId, bool> =
        IndexVec::from_vec(flags.into_iter().map(AtomicBool::into_inner).collect());
    // First referencing file per undefined symbol (`NONE` = a root), for the error message.
    // Iterating files in order keeps the message deterministic.
    let mut undefined: FxHashMap<SymId, FileId> = FxHashMap::default();
    for (id, fi) in per_file.into_iter().flatten() {
        undefined.entry(id).or_insert(fi);
    }
    for &id in &lk.roots {
        let target = lk.symtab.resolve_alias(id);
        referenced[id] = true;
        referenced[target] = true;
        if matches!(
            lk.symtab.get(target).kind,
            SymKind::Undefined | SymKind::Lazy { .. }
        ) {
            undefined.entry(id).or_insert(FileId::NONE);
        }
    }

    if !undefined.is_empty() {
        let mut list: Vec<_> = undefined.into_iter().collect();
        list.sort_unstable();
        for &(id, file) in &list {
            let name = lk.symtab.get(id).name;
            let e = if file.is_none() {
                err!(
                    "LINK",
                    Lnk::UnresolvedExternal,
                    "unresolved external symbol {name}"
                )
            } else {
                err!(
                    lk.files[file].name,
                    Lnk::UnresolvedExternalReferenced,
                    "unresolved external symbol {name} referenced"
                )
            };
            // Reported as an error even with /FORCE (like link.exe), which
            // only lets the link continue and adds LNK4088 at the end.
            lk.config.diag.error(&e);
        }
        if lk.config.force {
            lk.forced = true;
        } else {
            bail!(
                "LINK",
                Lnk::UnresolvedExternals,
                "{} unresolved externals",
                list.len()
            );
        }
    }
    Ok(referenced)
}

// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Merging CodeView type records (`.debug$T`) into the PDB's TPI and IPI streams.
//!
//! # What is being merged
//!
//! Each object's `.debug$T` section is a list of type records, numbered from
//! 0x1000 in order: e.g. `0x1000 = LF_ARGLIST (int)`, `0x1001 =
//! LF_PROCEDURE (returns void, args 0x1000)`, `0x1002 = LF_STRUCTURE "Point"`.
//! Records refer to earlier records by these numbers ("type indices");
//! indices below 0x1000 are built-in types (`0x74` = `int`, `0x603` = `char*`).
//!
//! The PDB has two such lists for the whole program:
//!
//! - TPI: types (structs, pointers, function signatures, ...).
//! - IPI: "IDs" (`LF_FUNC_ID` = a function name + its type, `LF_STRING_ID`,
//!   `LF_BUILDINFO`, `LF_UDT_SRC_LINE`, ...), referenced by symbols such as
//!   inline sites.
//!
//! Every object declares the same common types (`std::string`, `Point` from a
//! shared header, ...). Merging appends each record to TPI or IPI after
//! rewriting the indices it contains into the merged numbering, and reuses an
//! existing record when an identical one (same bytes after rewriting) is
//! already there. Because a record only refers to earlier records,
//! processing in order is enough: identical types end up with identical bytes.
//!
//! The per-object result is a [`TypeMap`]: object index -> merged index, used
//! to rewrite the type indices inside that object's symbols.
//!
//! Objects compiled with `/Zi` (MSVC's default) keep their types in a
//! separate "type server" PDB instead: their `.debug$T` holds a single
//! `LF_TYPESERVER2` record naming it (e.g. `x64\Debug\vc140.pdb`). That
//! PDB's TPI and IPI are read and merged once for all objects that use it
//! (see [`TypeSource`]); if it is missing, link.exe's LNK4099 warning is
//! printed and the object's symbols lose type information. Objects using a
//! precompiled header's types (`LF_PRECOMP`) are not supported (same effect).
//!
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! The positions of type indices in each record follow LLVM's
//! `llvm/lib/DebugInfo/CodeView/TypeIndexDiscovery.cpp`; the TPI hash
//! values follow `llvm/lib/DebugInfo/PDB/Native/TpiHashing.cpp` and
//! `TpiStreamBuilder.cpp` (Copyright (c) LLVM Project contributors).

use rayon::prelude::*;

use ghash::merge_sources;
use source::{ObjTypes, TypeSource, object_types};
use type_server::load_type_server;

mod hash;
mod records;
mod source;
mod stream;
mod type_server;

pub(crate) use records::{FIRST_INDEX, LeafKind, RefKind, numeric_len};
pub(crate) use source::{MergedTypes, TypeMap};
pub(crate) use stream::TypeStream;
mod ghash;
#[cfg(test)]
mod tests;

use crate::error::Lnk;
use crate::ids::{FileId, Idx};
use crate::resolve::Linker;

/// Merges the types of every object, in command-line order (so the result
/// is deterministic). A type server is merged where the first object using
/// it is.
pub(crate) fn merge(lk: &Linker) -> MergedTypes {
    // Splitting into records is independent per object: do it in parallel.
    let found: Vec<ObjTypes> = lk
        .files
        .indices()
        .collect::<Vec<_>>()
        .into_par_iter()
        .map(|fi| object_types(lk, fi))
        .collect();

    // Type servers: load each distinct one once, in parallel.
    // Candidates, like link.exe: the recorded path, then the PDB's file name
    // next to the object (or its archive, wherever the `LIB` search found it).
    // - e.g. `C:\build\vc140.pdb` for `lib\a.lib(x.obj)`: `C:\build\vc140.pdb`,
    //   then `lib\vc140.pdb`.
    // - e.g. the x86 CRT's `libcmt.i386.pdb`, next to `...\lib\x86\LIBCMT.lib`.
    let mut servers: Vec<(&'static str, [u8; 16], std::path::PathBuf)> = Vec::new();
    let mut file_server: Vec<Option<usize>> = vec![None; found.len()];
    for (fi, t) in found.iter().enumerate() {
        let ObjTypes::Server { guid, name } = t else {
            continue;
        };
        let i = servers
            .iter()
            .position(|(n, g, _)| n == name && g == guid)
            .unwrap_or_else(|| {
                let obj = &lk.files[FileId::from_usize(fi)].name;
                // `lib\a.lib(x.obj)` -> `lib\a.lib`.
                let member_of = obj
                    .strip_suffix(')')
                    .and_then(|s| s.rsplit_once('('))
                    .map(|(lib, _)| lib);
                let container = match member_of {
                    Some(lib) => lk.archive_path(lib).unwrap_or(std::path::Path::new(lib)),
                    None => std::path::Path::new(obj.as_str()),
                };
                let dir = container.parent().unwrap_or(std::path::Path::new(""));
                let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
                servers.push((name, *guid, dir.join(file)));
                servers.len() - 1
            });
        file_server[fi] = Some(i);
    }
    let loaded: Vec<Result<TypeSource<'static>, (&'static str, std::path::PathBuf)>> = servers
        .par_iter()
        .map(|(name, guid, near)| {
            let first = std::path::Path::new(name);
            match load_type_server(first, guid) {
                Err("not found") => load_type_server(near, guid).map_err(|e| (e, near.clone())),
                r => r.map_err(|e| (e, first.to_path_buf())),
            }
        })
        .collect();
    let mut loaded: Vec<Option<Result<TypeSource<'static>, _>>> =
        loaded.into_iter().map(Some).collect();

    // Sources in command-line order.
    let mut sources: Vec<TypeSource<'static>> = Vec::new();
    let mut server_source: Vec<Option<usize>> = vec![None; servers.len()];
    let mut file_map: Vec<Option<usize>> = vec![None; found.len()];
    for (fi, t) in found.into_iter().enumerate() {
        match t {
            ObjTypes::None => {}
            ObjTypes::Inline(recs) => {
                sources.push(TypeSource { recs, split: None });
                file_map[fi] = Some(sources.len() - 1);
            }
            ObjTypes::Server { name, .. } => {
                let si = file_server[fi].expect("server assigned above");
                if let Some(r) = loaded[si].take() {
                    match r {
                        Ok(src) => {
                            sources.push(src);
                            server_source[si] = Some(sources.len() - 1);
                        }
                        Err(e) => loaded[si] = Some(Err(e)),
                    }
                }
                file_map[fi] = server_source[si];
                if let Some(Some(Err((why, path)))) = loaded.get(si) {
                    // Same wording as link.exe; the object still links, without types.
                    let obj = &lk.files[FileId::from_usize(fi)].name;
                    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
                    let (code, msg) = if *why == "not found" {
                        (
                            Lnk::PdbNotFound,
                            format!(
                                "PDB '{file}' was not found with '{obj}' or at '{}'; linking object as if no debug info",
                                path.display()
                            ),
                        )
                    } else {
                        (
                            Lnk::PdbMissingDebugInfo,
                            format!(
                                "'{}' is missing debugging information for referencing module ({why}); linking object as if no debug info",
                                path.display()
                            ),
                        )
                    };
                    lk.config.diag.warn(obj, code, msg);
                }
            }
        }
    }
    let (tpi, ipi, maps) = merge_sources(&sources);
    MergedTypes {
        tpi,
        ipi,
        maps,
        file_map,
    }
}

// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Program database (`.pdb`) writer: debug info for `/DEBUG`.
//!
//! # What a PDB is
//!
//! The compiler (`cl /Z7`, `rustc -g`, `clang-cl -g`) stores CodeView debug
//! info in each object: `.debug$S` (symbols: functions, variables, line
//! tables) and `.debug$T` (types). The linker collects it into a separate
//! file, the PDB, and leaves a pointer to it in the image (the *debug
//! directory*: PDB path + GUID + age). Debuggers, `dbghelp.dll` (used for
//! Rust panic backtraces) and profilers find the PDB through that pointer and
//! accept it only if GUID and age match.
//!
//! # Scope of this implementation
//!
//! - Written: functions and global/static variables (names, addresses),
//!   line tables (address -> `file:line`), public symbols, section info.
//! - Types: the objects' `.debug$T` records are merged into the TPI/IPI
//!   streams (see [`crate::typemerge`]) and the type indices in symbols are
//!   rewritten to the merged numbering, so debuggers show variables with
//!   their types, and inlined functions.
//! - Not yet: objects whose types live in a separate PDB (`cl /Zi`, type
//!   server) or a precompiled header; their symbols keep only built-in types.
//!   Frame data (`DEBUG_S_FRAMEDATA`, used for x86 only) is dropped.
//!
//! # File structure (MSF = "multi-stream file")
//!
//! A PDB is a tiny file system: the file is cut into 4 KiB blocks and holds
//! numbered *streams* (byte arrays), each stored in a list of blocks.
//!
//! ```text
//! block 0      super block: magic, block size, where the stream directory is
//! block 1, 2   free block maps (bit per block: 1 = free); repeated every 4096 blocks
//! blocks 3..   stream data, then the stream directory (sizes + block lists)
//! ```
//!
//! Streams written here:
//!
//! ```text
//! 0  old directory (empty)         5  /LinkInfo (empty)
//! 1  PDB info: GUID, age, names    6  /names: string table (source file names)
//! 2  TPI: types                    7  globals hash   8 publics hash
//! 3  DBI: modules, sections        9  symbol records (globals + publics)
//! 4  IPI: type IDs                 10 section headers
//!                                  11/12 TPI/IPI hashes   13.. one per module
//! ```
//!
//! A *module* is one object file (`foo.obj`, or `bar.obj` inside `x.lib`);
//! its stream holds its symbols and line tables.
//!
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Stream formats and their layout rules follow LLVM: `lld/COFF/PDB.cpp`,
//! `llvm/lib/DebugInfo/PDB/Native/*` (`MSFBuilder`, `InfoStreamBuilder`,
//! `NamedStreamMap`, `HashTable`, `PDBStringTableBuilder`, `DbiStreamBuilder`,
//! `DbiModuleDescriptorBuilder`, `GSIStreamBuilder`, `TpiStreamBuilder`,
//! `Hash.cpp`) and `llvm/lib/DebugInfo/CodeView/*`
//! (Copyright (c) LLVM Project contributors).

mod bytes;
mod dbi;
mod debug_dir;
mod gsi;
mod hash;
mod info;
mod module_builder;
mod modules;
mod msf;
mod symbols;
#[cfg(test)]
mod tests;

use rayon::prelude::*;
use rustc_hash::FxHashSet;

use crate::arch::Arch;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::Idx;
use crate::layout::{ChunkSource, Layout};
use crate::resolve::Linker;
use crate::typemerge;
use crate::writer::{RelocCtx, section_header};
use crate::{bail, err};

use bytes::len32;
use dbi::{Stream, dbi_stream};
use gsi::{collect_publics, gsi_hash, public_record, publics_stream};
use info::{NameTable, info_stream};
use module_builder::build_module;
use modules::{Module, SectionContrib, contrib_of, linker_module, module_names};
use msf::write_msf;
use symbols::global_name;

pub(crate) use bytes::{cstr_at, rd16, rd32, wr16, wr32};
pub(crate) use debug_dir::DebugDirectory;
pub(crate) use hash::{content_guid, hash_v1};

/// Writes the PDB for a linked image whose debug directory records `guid`.
pub fn write<A: Arch>(lk: &Linker, layout: &Layout, guid: [u8; 16]) -> Result<()> {
    let Some(dd) = layout.debug_dir.as_ref().and_then(|d| d.codeview.as_ref()) else {
        return Ok(());
    };
    if lk.files.len() >= 0xFFFF {
        bail!(
            "LINK",
            Lnk::PdbWrite,
            "too many object files for a PDB (max 65534)"
        );
    }
    let ctx = RelocCtx { lk, layout };

    // Types first: the modules' symbols are rewritten with the merged indices.
    let types = typemerge::merge(lk);

    // Modules: one per object file (converted in parallel), then the linker's.
    let mut modules: Vec<Module> = lk
        .files
        .indices()
        .collect::<Vec<_>>()
        .into_par_iter()
        .map(|fi| {
            let map = types.map(fi);
            build_module::<A>(&ctx, fi, layout, map, &types.ipi).unwrap_or_else(|e| {
                // Bad debug info must not fail the link (link.exe: LNK4099-like warning).
                lk.config.diag.warn(
                    &e.origin,
                    Lnk::PdbNotFound,
                    format_args!("debug info ignored: {}", e.message),
                );
                let (name, obj_name) = module_names(&lk.files[fi].name);
                let mut m = Module {
                    name,
                    obj_name,
                    sym_bytes: 4,
                    ..Default::default()
                };
                m.stream = vec![4, 0, 0, 0, 0, 0, 0, 0];
                m
            })
        })
        .collect();
    let linker_modi = modules.len() as u16;
    modules.push(linker_module(layout, &dd.pdb_path));

    // /names: source file names; patch their offsets into the module streams.
    let mut names = NameTable::default();
    for m in &mut modules {
        for &(pos, s) in &m.name_fixups {
            let o = names.insert(s)?;
            wr32(&mut m.stream, pos, o);
        }
    }

    // Section contributions of every chunk, by address.
    let mut contribs: Vec<SectionContrib> = layout
        .chunks
        .iter_enumerated()
        .filter(|(_, c)| c.size > 0)
        .map(|(ci, c)| {
            let (imod, chars) = match c.source {
                ChunkSource::Section { file, index } => (
                    file.index() as u16,
                    lk.files[file].sections[index as usize].characteristics,
                ),
                _ => (linker_modi, c.characteristics),
            };
            contrib_of(layout, ci, chars, imod)
        })
        .collect();
    contribs.par_sort_unstable_by_key(|c| (c.isect, c.off));

    // Symbol record stream: publics (sorted by name), then globals.
    let publics = collect_publics(lk, layout);
    let mut records: Vec<u8> = Vec::new();
    let mut pub_offsets = Vec::with_capacity(publics.len());
    for p in &publics {
        pub_offsets.push(len32(records.len())?);
        records.extend(public_record(p));
    }
    let mut seen: FxHashSet<&[u8]> = FxHashSet::default();
    let mut global_entries: Vec<(&[u8], u32)> = Vec::new();
    let mut global_records: Vec<u8> = Vec::new();
    let base = records.len();
    for m in &modules {
        let mut off = 0usize;
        while let Some(len) = rd16(&m.globals, off) {
            let end = off
                .wrapping_add(2)
                .wrapping_add(len as usize)
                .min(m.globals.len());
            let rec = &m.globals[off..end];
            off = end;
            if rec.len() < 4 || !seen.insert(rec) {
                continue;
            }
            global_entries.push((
                global_name(rec),
                len32(base.wrapping_add(global_records.len()))?,
            ));
            global_records.extend_from_slice(rec);
        }
    }
    let globals = gsi_hash(&global_entries);
    let publics_s = publics_stream(&publics, &pub_offsets);
    records.extend(global_records);

    let section_headers: Vec<u8> = layout.sections.iter().flat_map(section_header).collect();
    let dbi = dbi_stream::<A>(&modules, &contribs, layout, dd.age)?;
    let info = info_stream(
        layout.timestamp,
        dd.age,
        guid,
        &[
            ("/LinkInfo", u32::from(Stream::LinkInfo.as_u16())),
            ("/names", u32::from(Stream::Names.as_u16())),
        ],
        types.ipi.len() > 0,
    );
    for t in [&types.tpi, &types.ipi] {
        len32(t.bytes.len().saturating_add(56))?; // must fit the 32-bit header fields
    }
    let (tpi, tpi_hash) = types.tpi.serialize(Stream::TpiHash.as_u16());
    let (ipi, ipi_hash) = types.ipi.serialize(Stream::IpiHash.as_u16());

    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); Stream::ALL.len()];
    streams[Stream::OldDirectory.as_usize()] = Vec::new();
    streams[Stream::Info.as_usize()] = info;
    streams[Stream::Tpi.as_usize()] = tpi;
    streams[Stream::Dbi.as_usize()] = dbi;
    streams[Stream::Ipi.as_usize()] = ipi;
    streams[Stream::LinkInfo.as_usize()] = Vec::new();
    streams[Stream::Names.as_usize()] = names.serialize()?;
    streams[Stream::Globals.as_usize()] = globals;
    streams[Stream::Publics.as_usize()] = publics_s;
    streams[Stream::SymRecords.as_usize()] = records;
    streams[Stream::SectionHeaders.as_usize()] = section_headers;
    streams[Stream::TpiHash.as_usize()] = tpi_hash;
    streams[Stream::IpiHash.as_usize()] = ipi_hash;
    streams.extend(modules.into_iter().map(|m| m.stream));

    let file = write_msf(&streams)?;
    std::fs::write(&dd.pdb_path, file).map_err(|e| {
        err!(
            "LINK",
            Lnk::PdbWrite,
            "error writing to program database '{}'; {e}",
            dd.pdb_path.display()
        )
    })
}

// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Converts one object's `.debug$S` sections into its module stream.

use crate::arch::Arch;
use crate::bail;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::Idx;
use crate::layout::Layout;
use crate::typemerge::{self, RefKind, TypeMap, TypeStream};
use crate::writer::RelocCtx;

use super::bytes::Put;
use super::bytes::{cstr_at, len32, rd16, rd32, wr16, wr32};
use super::modules::{
    CV_SIGNATURE_C13, Module, SubsectionKind, contrib_of, find_string_table, module_names,
};
use super::symbols::{RecordKind, closes_scope, finish_record, opens_scope, symbol_type_refs};

/// Builder state while converting one module's `.debug$S` sections.
pub(super) struct ModuleBuilder<'a> {
    pub(super) modi: u16,
    /// The module's string table subsection (file names, `S_FILESTATIC` names).
    pub(super) strtab: &'static [u8],
    pub(super) syms: Vec<u8>,
    pub(super) c13: Vec<u8>,
    pub(super) sym_fixups: Vec<(usize, &'static [u8])>,
    pub(super) c13_fixups: Vec<(usize, &'static [u8])>,
    pub(super) files: Vec<&'static [u8]>,
    pub(super) globals: Vec<u8>,
    /// Stream offsets of open scope records.
    pub(super) scopes: Vec<usize>,
    /// > 0 while skipping an inline site and everything nested in it.
    pub(super) skip_depth: u32,
    /// The object's type map, if its types were merged.
    pub(super) types: Option<&'a TypeMap>,
    /// The merged IPI stream (to turn function IDs into function types).
    pub(super) ipi: &'a TypeStream,
    /// Scratch list of type index positions.
    pub(super) refs: Vec<(usize, RefKind)>,
}

impl ModuleBuilder<'_> {
    /// Rewrites one object type index into the merged numbering. Without
    /// merged types only built-in types (< 0x1000) survive.
    fn map_type(&self, ti: u32, kind: RefKind) -> u32 {
        match self.types {
            Some(m) => m.get(ti, kind),
            None if ti < typemerge::FIRST_INDEX => ti,
            None => 0,
        }
    }

    /// Adds the records of one `DEBUG_S_SYMBOLS` subsection.
    pub(super) fn add_symbols(&mut self, data: &[u8], strtab: &'static [u8]) {
        let mut off = 0usize;
        while let (Some(len), Some(kind)) = (
            rd16(data, off),
            rd16(data, off.wrapping_add(2)).map(RecordKind::from_u16),
        ) {
            // `off + 2 + len` stays far below usize::MAX (bounded by `data.len()`).
            let end = off.wrapping_add(2).wrapping_add(len as usize);
            let Some(rec) = data.get(off..end).filter(|_| len >= 2) else {
                break; // truncated record: ignore the rest
            };
            off = end;

            // Inline sites name their callee by an IPI ID; without merged
            // types, drop them with everything nested inside.
            if self.skip_depth > 0 {
                if opens_scope(kind) {
                    self.skip_depth = self.skip_depth.saturating_add(1);
                } else if closes_scope(kind) {
                    self.skip_depth = self.skip_depth.saturating_sub(1);
                }
                continue;
            }
            if self.types.is_none()
                && matches!(kind, RecordKind::INLINESITE | RecordKind::INLINESITE2)
            {
                self.skip_depth = 1;
                continue;
            }
            let id_kind = kind;

            // The `*_ID` forms reference IPI function IDs; the PDB uses the
            // plain forms (as lld and link.exe do).
            let kind = match kind {
                RecordKind::GPROC32_ID => RecordKind::GPROC32,
                RecordKind::LPROC32_ID => RecordKind::LPROC32,
                RecordKind::LPROC32_DPC_ID => RecordKind::LPROC32_DPC,
                RecordKind::PROC_ID_END => RecordKind::END,
                k => k,
            };
            let mut r = rec.to_vec();
            wr16(&mut r, 2, kind.as_u16());
            finish_record(&mut r);
            let mut refs = std::mem::take(&mut self.refs);
            refs.clear();
            let known = symbol_type_refs(id_kind, &r[4..], &mut refs);
            for &(off, k) in &refs {
                let pos = off.saturating_add(4);
                if let Some(ti) = rd32(&r, pos) {
                    wr32(&mut r, pos, self.map_type(ti, k));
                }
            }
            self.refs = refs;
            if matches!(
                id_kind,
                RecordKind::GPROC32_ID | RecordKind::LPROC32_ID | RecordKind::LPROC32_DPC_ID
            ) {
                // The plain form holds the function's *type*: take it from the
                // LF_FUNC_ID / LF_MFUNC_ID record (u32 at body+4 in both).
                let id = rd32(&r, 28).unwrap_or(0);
                let ty = self
                    .ipi
                    .record(id)
                    .filter(|f| {
                        matches!(
                            typemerge::LeafKind::of(f),
                            Some(typemerge::LeafKind::FUNC_ID | typemerge::LeafKind::MFUNC_ID)
                        )
                    })
                    .and_then(|f| rd32(f, 8))
                    .unwrap_or(0);
                wr32(&mut r, 28, ty);
            }
            let depth = self.scopes.len();
            match kind {
                // Global-only records: not in the module stream.
                RecordKind::GDATA32
                | RecordKind::GTHREAD32
                | RecordKind::PROCREF
                | RecordKind::LPROCREF
                    if known =>
                {
                    self.globals.extend_from_slice(&r);
                    continue;
                }
                // File-scope typedefs and constants: globals only (useless
                // without merged types).
                RecordKind::UDT | RecordKind::CONSTANT if depth == 0 => {
                    if self.types.is_some() {
                        self.globals.extend_from_slice(&r);
                    }
                    continue;
                }
                _ => {}
            }
            if !known {
                wr16(&mut r, 2, RecordKind::SKIP.as_u16());
            }
            let pos = self.syms.len();
            if kind == RecordKind::FILESTATIC {
                // ModFilenameOffset (offset in the module string table) at body+4.
                let name = cstr_at(strtab, rd32(&r, 8).unwrap_or(0) as usize);
                self.sym_fixups.push((pos.wrapping_add(8), name));
            }
            if opens_scope(kind) {
                let parent = self.scopes.last().copied().unwrap_or(0);
                wr32(&mut r, 4, parent as u32); // pParent
                wr32(&mut r, 8, 0); // pEnd, patched at the matching S_END
                if matches!(
                    kind,
                    RecordKind::GPROC32 | RecordKind::LPROC32 | RecordKind::LPROC32_DPC
                ) {
                    wr32(&mut r, 12, 0); // pNext
                }
                self.scopes.push(pos);
            } else if closes_scope(kind)
                && let Some(open) = self.scopes.pop()
            {
                wr32(&mut self.syms, open.wrapping_add(8), pos as u32);
            }
            if depth == 0 {
                match kind {
                    // Module-local statics are also findable by name globally.
                    RecordKind::LDATA32 | RecordKind::LTHREAD32 => {
                        self.globals.extend_from_slice(&r)
                    }
                    // Functions: a reference (module + offset) in the globals.
                    RecordKind::GPROC32 | RecordKind::LPROC32 => {
                        let mut g: Vec<u8> = Vec::new();
                        g.u16(0);
                        let ref_kind = if kind == RecordKind::GPROC32 {
                            RecordKind::PROCREF
                        } else {
                            RecordKind::LPROCREF
                        };
                        g.u16(ref_kind.as_u16());
                        g.u32(0); // SumName
                        g.u32(pos as u32); // SymOffset in the module stream
                        g.u16(self.modi.wrapping_add(1)); // 1-based module index
                        // Name after pParent..Segment(2)+Flags(1): body+35.
                        g.cstr(cstr_at(&r, 39));
                        finish_record(&mut g);
                        self.globals.extend_from_slice(&g);
                    }
                    _ => {}
                }
            }
            self.syms.extend_from_slice(&r);
        }
    }

    /// Appends a C13 subsection header + data (padded to 4) to the module.
    fn push_subsection(&mut self, kind: SubsectionKind, data: &[u8]) -> usize {
        self.c13.u32(kind.as_u32());
        self.c13.u32(data.len() as u32); // < section size, which is u32
        let start = self.c13.len();
        self.c13.extend_from_slice(data);
        self.c13.align4();
        start
    }

    /// Copies an inlinee lines subsection (where each inlined function is
    /// defined: function ID, file, line), rewriting the function IDs:
    /// `u32 Signature` (0, or 1 = entries list extra files), then entries of
    /// `u32 Inlinee, u32 FileId, u32 Line [, u32 Count, u32 Files[Count]]`.
    fn add_inlinee_lines(&mut self, data: &[u8]) {
        let mut v = data.to_vec();
        let extra = rd32(data, 0) == Some(1);
        let mut off = 4usize;
        while let Some(id) = rd32(&v, off) {
            let mapped = self.map_type(id, RefKind::Id);
            wr32(&mut v, off, mapped);
            off = off.saturating_add(12);
            if extra {
                let n = rd32(&v, off).unwrap_or(0) as usize;
                off = off.saturating_add(4).saturating_add(n.saturating_mul(4));
            }
        }
        self.push_subsection(SubsectionKind::INLINEELINES, &v);
    }

    /// Copies a file checksums subsection, recording each file name so its
    /// offset can be replaced by the /names offset. Entries keep their
    /// positions, so line tables referring to them stay valid:
    /// `u32 FileNameOffset, u8 ChecksumSize, u8 Kind, bytes, pad to 4`.
    fn add_checksums(&mut self, data: &[u8], strtab: &'static [u8]) {
        let start = self.push_subsection(SubsectionKind::FILECHKSMS, data);
        let mut off = 0usize;
        while let Some(name_off) = rd32(data, off) {
            let name = cstr_at(strtab, name_off as usize);
            self.c13_fixups.push((start.wrapping_add(off), name));
            self.files.push(name);
            let size = data.get(off.wrapping_add(4)).copied().unwrap_or(0);
            // Entry = 6 header bytes + checksum, aligned to 4; small numbers.
            off = off
                .wrapping_add(6)
                .wrapping_add(size as usize)
                .wrapping_add(3)
                & !3;
        }
    }
}

/// Converts the `.debug$S` sections of object `fi` into its module stream.
pub(super) fn build_module<A: Arch>(
    ctx: &RelocCtx<'_>,
    fi: crate::ids::FileId,
    layout: &Layout,
    types: Option<&TypeMap>,
    ipi: &TypeStream,
) -> Result<Module> {
    let lk = ctx.lk;
    let f = &lk.files[fi];
    let modi = fi.index() as u16; // module count is checked to fit in u16 by the caller
    let (name, obj_name) = module_names(&f.name);
    let mut m = Module {
        name,
        obj_name,
        ..Default::default()
    };
    if let Some(s) = f.sections.iter().find(|s| s.live && !s.chunk.is_none()) {
        m.first_contrib = contrib_of(layout, s.chunk, s.characteristics, modi);
    }

    // Debug sections to use: `.debug$S`, unless attached to a discarded COMDAT
    // (e.g. a duplicate inline function: its debug info belongs to the copy
    // that was kept, in another object).
    let debug: Vec<usize> = f
        .sections
        .iter()
        .enumerate()
        .filter(|(_, s)| s.name == ".debug$S")
        .filter(|(_, s)| {
            s.assoc_parent == u32::MAX
                || f.sections
                    .get(s.assoc_parent as usize)
                    .is_some_and(|p| p.live)
        })
        .map(|(i, _)| i)
        .collect();

    // Relocate each section (SECREL/SECTION relocations give the addresses
    // of functions and variables), then split it into subsections.
    let mut subsections: Vec<(SubsectionKind, Vec<u8>)> = Vec::new();
    for &si in &debug {
        let mut data = f.sections[si].data.to_vec();
        ctx.apply::<A>(fi, si as u32, 0, &mut data)?;
        if rd32(&data, 0) != Some(CV_SIGNATURE_C13) {
            continue; // old C7/C11 formats are not supported
        }
        let mut off = 4usize;
        while let (Some(kind), Some(len)) = (rd32(&data, off), rd32(&data, off.wrapping_add(4))) {
            let start = off.wrapping_add(8);
            let Some(body) = start
                .checked_add(len as usize)
                .and_then(|e| data.get(start..e))
            else {
                bail!(
                    f.name,
                    Lnk::PdbUnexpected,
                    "corrupt .debug$S subsection at {off:#x}"
                );
            };
            let kind = SubsectionKind::from_u32(kind);
            if !kind.is_ignored() {
                subsections.push((kind, body.to_vec()));
            }
            off = start.wrapping_add(len as usize).wrapping_add(3) & !3;
        }
    }
    // String table: needed by the checksums and S_FILESTATIC of every section,
    // including ones that come before it. Strings are kept as `'static`
    // slices into the input file (the table is never relocated).
    let strtab: &'static [u8] = debug
        .iter()
        .find_map(|&si| find_string_table(f.sections[si].data))
        .unwrap_or_default();

    let mut b = ModuleBuilder {
        modi,
        strtab,
        syms: CV_SIGNATURE_C13.to_le_bytes().to_vec(),
        c13: Vec::new(),
        sym_fixups: Vec::new(),
        c13_fixups: Vec::new(),
        files: Vec::new(),
        globals: Vec::new(),
        scopes: Vec::new(),
        skip_depth: 0,
        types,
        ipi,
        refs: Vec::new(),
    };
    for (kind, body) in &subsections {
        match *kind {
            SubsectionKind::SYMBOLS => b.add_symbols(body, b.strtab),
            SubsectionKind::LINES => {
                b.push_subsection(SubsectionKind::LINES, body);
            }
            SubsectionKind::FILECHKSMS => b.add_checksums(body, b.strtab),
            SubsectionKind::INLINEELINES if b.types.is_some() => b.add_inlinee_lines(body),
            // String table: replaced by /names. Frame data, cross-module
            // imports/exports: not supported (dropped).
            _ => {}
        }
    }
    let sym_bytes = b.syms.len();
    m.sym_bytes = len32(sym_bytes)?;
    m.c13_bytes = len32(b.c13.len())?;
    m.stream = b.syms;
    m.stream.extend_from_slice(&b.c13);
    m.stream.u32(0); // global refs: none
    m.name_fixups = b.sym_fixups;
    m.name_fixups.extend(
        b.c13_fixups
            .into_iter()
            .map(|(o, s)| (o.wrapping_add(sym_bytes), s)),
    );
    m.files = b.files;
    m.globals = b.globals;
    Ok(m)
}

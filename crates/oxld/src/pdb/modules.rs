// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Modules (one per object file): their descriptors, section contributions
//! and the linker's own module.

use std::path::Path;

use crate::ids::ChunkId;
use crate::layout::Layout;

use super::bytes::Put;
use super::bytes::rd32;
use super::symbols::{RecordKind, finish_record};

/// A `.debug$S` subsection kind (`DEBUG_S_SUBSECTION_TYPE` in `cvinfo.h`;
/// the constants drop its `DEBUG_S_` prefix).
///
/// A newtype rather than an enum: kinds come from input files, so unknown
/// ones must stay representable. It compiles to a plain `u32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub(super) struct SubsectionKind(u32);

impl SubsectionKind {
    pub(super) const SYMBOLS: Self = Self(0xF1);
    pub(super) const LINES: Self = Self(0xF2);
    const STRINGTABLE: Self = Self(0xF3);
    pub(super) const FILECHKSMS: Self = Self(0xF4);
    pub(super) const INLINEELINES: Self = Self(0xF6);
    /// High bit set: the linker must ignore the subsection.
    const IGNORE_BIT: u32 = 0x8000_0000;

    #[inline(always)]
    pub(super) const fn from_u32(v: u32) -> Self {
        Self(v)
    }

    #[inline(always)]
    pub(super) const fn as_u32(self) -> u32 {
        self.0
    }

    /// Whether the producer marked the subsection as one to skip.
    #[inline(always)]
    pub(super) const fn is_ignored(self) -> bool {
        self.0 & Self::IGNORE_BIT != 0
    }
}
/// First u32 of `.debug$S` and of a module stream: CodeView C13 format.
pub(super) const CV_SIGNATURE_C13: u32 = 4;

/// One section's contribution to the image, for the DBI stream (lets
/// debuggers map an address to the module that produced it).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SectionContrib {
    /// 1-based output section index.
    pub(super) isect: u16,
    /// Offset in the output section.
    pub(super) off: u32,
    pub(super) size: u32,
    pub(super) characteristics: u32,
    /// Module index.
    pub(super) imod: u16,
}

impl SectionContrib {
    /// 28 bytes: ISect u16, pad u16, Off i32, Size i32, Characteristics u32,
    /// Imod u16, pad u16, DataCrc u32, RelocCrc u32.
    pub(super) fn write(&self, v: &mut Vec<u8>) {
        v.u16(self.isect);
        v.u16(0);
        v.u32(self.off);
        v.u32(self.size);
        v.u32(self.characteristics);
        v.u16(self.imod);
        v.u16(0);
        v.u32(0);
        v.u32(0);
    }
}

/// A module's stream and the data the DBI and globals streams need from it.
#[derive(Default)]
pub(super) struct Module {
    /// Module name, e.g. `C:\src\a.obj`, or `b.obj` for an archive member.
    pub(super) name: String,
    /// Object file, e.g. `C:\src\a.obj`, or the archive `C:\lib\x.lib`.
    pub(super) obj_name: String,
    /// `u32 4`, symbol records (`sym_bytes` bytes incl. the 4), then C13
    /// subsections (`c13_bytes`), then `u32 0` (global refs size).
    pub(super) stream: Vec<u8>,
    pub(super) sym_bytes: u32,
    pub(super) c13_bytes: u32,
    /// Places in `stream` holding a /names offset, and the string to put there.
    pub(super) name_fixups: Vec<(usize, &'static [u8])>,
    /// Source files (from the checksums subsection), in order.
    pub(super) files: Vec<&'static [u8]>,
    /// Records for the globals stream, concatenated.
    pub(super) globals: Vec<u8>,
    /// First live section of the object (the module's "home" contribution).
    pub(super) first_contrib: SectionContrib,
}

/// Splits a display name like `x.lib(b.obj)` into (module, object file).
pub(super) fn module_names(display: &str) -> (String, String) {
    let abs = |p: &str| {
        std::path::absolute(p).map_or_else(|_| p.to_string(), |a| a.to_string_lossy().into_owned())
    };
    if let Some(inner) = display.strip_suffix(')')
        && let Some(i) = inner.rfind('(')
    {
        return (inner[i + 1..].to_string(), abs(&inner[..i]));
    }
    let a = abs(display);
    (a.clone(), a)
}

/// The data of the string table subsection of a raw `.debug$S` section.
pub(super) fn find_string_table(data: &'static [u8]) -> Option<&'static [u8]> {
    if rd32(data, 0) != Some(CV_SIGNATURE_C13) {
        return None;
    }
    let mut off = 4usize;
    while let (Some(kind), Some(len)) = (rd32(data, off), rd32(data, off.wrapping_add(4))) {
        let start = off.wrapping_add(8);
        let body = data.get(start..start.checked_add(len as usize)?)?;
        if SubsectionKind::from_u32(kind) == SubsectionKind::STRINGTABLE {
            return Some(body);
        }
        off = start.wrapping_add(len as usize).wrapping_add(3) & !3;
    }
    None
}

/// Section contribution of a chunk.
pub(super) fn contrib_of(
    layout: &Layout,
    chunk: ChunkId,
    characteristics: u32,
    imod: u16,
) -> SectionContrib {
    let c = &layout.chunks[chunk];
    let (isect, sec_rva) = layout.section_of(c.rva).unwrap_or((0, c.rva));
    SectionContrib {
        isect,
        // `c.rva >= sec_rva`: the section contains the chunk.
        off: c.rva.wrapping_sub(sec_rva),
        size: c.size,
        characteristics,
        imod,
    }
}

/// The `* Linker *` module: describes the link itself (tool, command line,
/// output sections), like link.exe's.
pub(super) fn linker_module(layout: &Layout, pdb_path: &Path) -> Module {
    let mut s: Vec<u8> = CV_SIGNATURE_C13.to_le_bytes().to_vec();
    let rec = |s: &mut Vec<u8>, kind: RecordKind, body: &[u8]| {
        let mut r: Vec<u8> = Vec::new();
        r.u16(0);
        r.u16(kind.as_u16());
        r.extend_from_slice(body);
        finish_record(&mut r);
        s.extend_from_slice(&r);
    };
    // S_OBJNAME: u32 Signature, Name.
    let mut b: Vec<u8> = Vec::new();
    b.u32(0);
    b.cstr(b"* Linker *");
    rec(&mut s, RecordKind::OBJNAME, &b);
    // S_COMPILE3: Flags (language 7 = linker), Machine 0xD0 (x64),
    // front-end version (4 x u16), back-end version (4 x u16), tool name.
    let mut b: Vec<u8> = Vec::new();
    b.u32(7);
    b.u16(0xD0);
    for v in [0u16, 0, 0, 0, 14, 10, 25019, 0] {
        b.u16(v);
    }
    b.cstr(concat!("oxld ", env!("CARGO_PKG_VERSION")).as_bytes());
    rec(&mut s, RecordKind::COMPILE3, &b);
    // S_ENVBLOCK: u8 flags, then key/value string pairs, then "".
    let cwd = std::env::current_dir().unwrap_or_default();
    let exe = std::env::current_exe().unwrap_or_default();
    let cmd = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    let mut b: Vec<u8> = vec![0];
    for (k, v) in [
        ("cwd", cwd.to_string_lossy().into_owned()),
        ("exe", exe.to_string_lossy().into_owned()),
        ("pdb", pdb_path.to_string_lossy().into_owned()),
        ("cmd", cmd),
    ] {
        b.cstr(k.as_bytes());
        b.cstr(v.as_bytes());
    }
    b.push(0);
    rec(&mut s, RecordKind::ENVBLOCK, &b);
    // S_SECTION per output section: u16 Number, u8 log2(Alignment), u8 0,
    // u32 Rva, u32 Length, u32 Characteristics, Name.
    for (i, sec) in layout.sections.iter().enumerate() {
        let mut b: Vec<u8> = Vec::new();
        b.u16((i as u16).wrapping_add(1));
        b.push(12); // 4096
        b.push(0);
        b.u32(sec.rva);
        b.u32(sec.virtual_size);
        b.u32(sec.characteristics);
        b.cstr(sec.name.as_bytes());
        rec(&mut s, RecordKind::SECTION, &b);
    }
    let mut m = Module {
        name: "* Linker *".into(),
        obj_name: String::new(),
        sym_bytes: s.len() as u32, // a few KiB
        ..Default::default()
    };
    m.stream = s;
    m.stream.u32(0);
    m
}

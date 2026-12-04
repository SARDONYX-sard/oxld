//! The DBI stream: modules, section contributions and the section map.

use super::bytes::Put;
use super::bytes::len32;
use super::info::NameTable;
use super::modules::{Module, SectionContrib};

use rustc_hash::FxHashMap;

use crate::arch::Arch;
use crate::error::Result;
use crate::layout::Layout;

/// Stream indices of this writer (see the module docs).
pub(super) mod stream {
    pub const OLD_DIRECTORY: u16 = 0;
    pub const INFO: u16 = 1;
    pub const TPI: u16 = 2;
    pub const DBI: u16 = 3;
    pub const IPI: u16 = 4;
    pub const LINK_INFO: u16 = 5;
    pub const NAMES: u16 = 6;
    pub const GLOBALS: u16 = 7;
    pub const PUBLICS: u16 = 8;
    pub const SYM_RECORDS: u16 = 9;
    pub const SECTION_HEADERS: u16 = 10;
    pub const TPI_HASH: u16 = 11;
    pub const IPI_HASH: u16 = 12;
    pub const FIRST_MODULE: u16 = 13;
}

/// The section map: one 20-byte entry per output section plus a final
/// "absolute" entry. Flags: 1 read, 2 write, 4 execute, 8 32-bit addresses,
/// 0x100 selector, 0x200 absolute.
fn section_map(layout: &Layout) -> Vec<u8> {
    let n = layout.sections.len() as u16 + 1; // <= 96 sections
    let mut v: Vec<u8> = Vec::new();
    v.u16(n); // Count
    v.u16(n); // LogCount
    let entry = |v: &mut Vec<u8>, flags: u16, frame: u16, len: u32| {
        v.u16(flags);
        v.u16(0); // Ovl
        v.u16(0); // Group
        v.u16(frame);
        v.u16(0xFFFF); // SecName
        v.u16(0xFFFF); // ClassName
        v.u32(0); // Offset
        v.u32(len); // SecByteLength
    };
    for (i, s) in layout.sections.iter().enumerate() {
        use oxld_coff::consts::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE};
        let mut f = 0x8 | 0x100;
        if s.characteristics & IMAGE_SCN_MEM_READ != 0 {
            f |= 1;
        }
        if s.characteristics & IMAGE_SCN_MEM_WRITE != 0 {
            f |= 2;
        }
        if s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
            f |= 4;
        }
        entry(&mut v, f, (i as u16).wrapping_add(1), s.virtual_size);
    }
    entry(&mut v, 0x8 | 0x200, n, u32::MAX);
    v
}

/// The DBI ("debug info") stream: modules, section contributions, section
/// map, source files, and the indices of the other streams.
pub(super) fn dbi_stream<A: Arch>(
    modules: &[Module],
    contribs: &[SectionContrib],
    layout: &Layout,
    age: u32,
) -> Result<Vec<u8>> {
    // Module info substream.
    let mut mi: Vec<u8> = Vec::new();
    for (i, m) in modules.iter().enumerate() {
        mi.u32(0); // Mod (unused)
        m.first_contrib.write(&mut mi);
        mi.u16(0); // Flags
        mi.u16(stream::FIRST_MODULE.wrapping_add(i as u16)); // ModDiStream
        mi.u32(m.sym_bytes);
        mi.u32(0); // C11Bytes
        mi.u32(m.c13_bytes);
        mi.u16(m.files.len().min(0xFFFF) as u16);
        mi.u16(0);
        mi.u32(0); // FileNameOffs
        mi.u32(0); // SrcFileNameNI
        mi.u32(0); // PdbFilePathNI
        mi.cstr(m.name.as_bytes());
        mi.cstr(m.obj_name.as_bytes());
        mi.align4();
    }
    // Section contributions, sorted by address.
    let mut sc: Vec<u8> = Vec::new();
    sc.u32(0xEFFE_0000u32.wrapping_add(19970605)); // Ver60
    for c in contribs {
        c.write(&mut sc);
    }
    let smap = section_map(layout);
    // File info: which source files each module was built from.
    let mut fi: Vec<u8> = Vec::new();
    let total_files: usize = modules.iter().map(|m| m.files.len()).sum();
    fi.u16(modules.len() as u16);
    fi.u16(total_files.min(0xFFFF) as u16); // informational; truncated like LLVM
    let mut start = 0usize;
    for m in modules {
        fi.u16(start.min(0xFFFF) as u16); // ModIndices: first file of each module
        start = start.saturating_add(m.files.len());
    }
    for m in modules {
        fi.u16(m.files.len().min(0xFFFF) as u16);
    }
    let mut names: Vec<u8> = Vec::new();
    let mut seen: FxHashMap<&[u8], u32> = FxHashMap::default();
    let mut offs: Vec<u8> = Vec::new();
    for f in modules.iter().flat_map(|m| &m.files) {
        let o = match seen.get(f) {
            Some(&o) => o,
            None => {
                let o = len32(names.len())?;
                names.cstr(f);
                seen.insert(f, o);
                o
            }
        };
        offs.u32(o);
    }
    fi.extend(offs);
    fi.extend(names);
    fi.align4();
    // EC substream: an empty string table.
    let ec = NameTable::default().serialize()?;
    // Optional debug header: stream indices; only the section header copy.
    let mut dbg: Vec<u8> = Vec::new();
    for i in 0..11 {
        dbg.u16(if i == 5 {
            stream::SECTION_HEADERS
        } else {
            0xFFFF
        });
    }

    let mut v: Vec<u8> = Vec::new();
    v.u32(0xFFFF_FFFF); // VersionSignature -1
    v.u32(19990903); // VersionHeader V70
    v.u32(age);
    v.u16(stream::GLOBALS);
    v.u16(0x8E0B); // BuildNumber: new format flag | 14.11
    v.u16(stream::PUBLICS);
    v.u16(0); // PdbDllVersion
    v.u16(stream::SYM_RECORDS);
    v.u16(0); // PdbDllRbld
    v.u32(len32(mi.len())?);
    v.u32(len32(sc.len())?);
    v.u32(len32(smap.len())?);
    v.u32(len32(fi.len())?);
    v.u32(0); // TypeServerMapSize
    v.u32(0); // MFCTypeServerIndex
    v.u32(len32(dbg.len())?);
    v.u32(len32(ec.len())?);
    v.u16(0); // Flags
    v.u16(A::MACHINE as u16); // Machine, e.g. 0x8664 = x64
    v.u32(0);
    for part in [mi, sc, smap, fi, ec, dbg] {
        v.extend(part);
    }
    Ok(v)
}

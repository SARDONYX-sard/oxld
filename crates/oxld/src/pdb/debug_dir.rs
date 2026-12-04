// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The debug directory in the image: where the PDB is (CodeView record) and
//! extended DLL characteristics (CET).

use std::path::{Path, PathBuf};

use crate::resolve::Linker;

use super::bytes::Put;
use super::hash::random_guid;

/// `IMAGE_DEBUG_TYPE_CODEVIEW`: the debug directory entry points at a PDB.
const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
/// `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`: extra DLL characteristics bits.
const IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;
/// `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT` (`/CETCOMPAT`).
const IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT: u32 = 1;
/// Size of one `IMAGE_DEBUG_DIRECTORY` entry.
const DEBUG_DIRECTORY_SIZE: u32 = 28;
/// `RSDS` record header: signature (4) + GUID (16) + age (4).
const RSDS_HEADER_SIZE: u32 = 24;

/// The image's debug directory, placed in `.rdata`: an array of
/// `IMAGE_DEBUG_DIRECTORY` entries, then the data each entry points at.
///
/// ```text
/// IMAGE_DEBUG_DIRECTORY (28 bytes each)   <- data directory DEBUG points here
///   u32 Characteristics 0, u32 TimeDateStamp, u16 Major 0, u16 Minor 0,
///   u32 Type, u32 SizeOfData, u32 AddressOfRawData (RVA),
///   u32 PointerToRawData (file offset)
/// CodeView record "RSDS" (type 2, /DEBUG)
///   "RSDS", GUID[16], u32 Age, PDB path (NUL-terminated, UTF-8)
/// extended DLL characteristics (type 20, e.g. /CETCOMPAT)
///   u32 IMAGE_DLLCHARACTERISTICS_EX_* bits
/// ```
///
/// e.g. `RSDS {6F3A...} 1 C:\work\app.pdb`. A debugger opens that path (or
/// searches the symbol path for `app.pdb`) and checks the GUID and age.
#[derive(Debug)]
pub struct DebugDirectory {
    /// The pointer to the PDB, with `/DEBUG`.
    pub codeview: Option<CodeView>,
    /// `IMAGE_DLLCHARACTERISTICS_EX_*` bits, or 0 for no such entry.
    /// e.g. 1 = CET_COMPAT (`/CETCOMPAT`): the image supports hardware
    /// shadow stacks, so Windows can enforce them.
    pub ex_dll_characteristics: u32,
}

/// The CodeView entry of the debug directory: where the PDB is.
#[derive(Debug)]
pub struct CodeView {
    /// Where the PDB file is written (absolute).
    pub pdb_path: PathBuf,
    /// The path recorded in the image: the PDB path, or `/PDBALTPATH`.
    recorded: Vec<u8>,
    /// Random, or all zero with `/Brepro` (filled with a content hash after
    /// the image is written, see `writer::write`).
    pub guid: [u8; 16],
    /// Incremented by incremental links on each update; always 1 here.
    pub age: u32,
}

impl CodeView {
    /// Bytes of the RSDS record: header + path + NUL.
    fn record_size(&self) -> u32 {
        // The path comes from a command-line argument: far below 4 GiB.
        RSDS_HEADER_SIZE
            .saturating_add(self.recorded.len() as u32)
            .saturating_add(1)
    }
}

impl DebugDirectory {
    /// The debug directory for this link, or `None` if it has no entry
    /// (neither `/DEBUG` nor `/CETCOMPAT`).
    pub fn for_link(lk: &Linker) -> Option<Self> {
        let codeview = lk.config.debug.then(|| {
            let out = lk.config.out.clone().unwrap_or_default();
            let pdb = lk
                .config
                .pdb
                .clone()
                .unwrap_or_else(|| out.with_extension("pdb"));
            // link.exe records an absolute path so debuggers find the PDB from any
            // working directory. `absolute` only fails for an empty path.
            let pdb = std::path::absolute(&pdb).unwrap_or(pdb);
            let recorded = match &lk.config.pdb_alt_path {
                Some(alt) => expand_alt_path(alt, &pdb, &out),
                None => pdb.to_string_lossy().into_owned(),
            };
            CodeView {
                pdb_path: pdb,
                recorded: recorded.into_bytes(),
                guid: if lk.config.brepro {
                    [0; 16]
                } else {
                    random_guid()
                },
                age: 1,
            }
        });
        let ex_dll_characteristics = if lk.config.cet_compat {
            IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT
        } else {
            0
        };
        (codeview.is_some() || ex_dll_characteristics != 0).then_some(Self {
            codeview,
            ex_dll_characteristics,
        })
    }

    fn entries(&self) -> u32 {
        u32::from(self.codeview.is_some()) + u32::from(self.ex_dll_characteristics != 0)
    }

    /// Offset of the extended DLL characteristics word: after the entries
    /// and the CodeView record, aligned to 4.
    fn ex_offset(&self) -> u32 {
        let end = self.directory_size() + self.codeview.as_ref().map_or(0, CodeView::record_size);
        end.next_multiple_of(4)
    }

    /// Bytes of the chunk.
    pub fn size(&self) -> u32 {
        if self.ex_dll_characteristics != 0 {
            self.ex_offset() + 4
        } else {
            self.directory_size() + self.codeview.as_ref().map_or(0, CodeView::record_size)
        }
    }

    /// Size recorded in the DEBUG data directory: the directory entries only.
    pub fn directory_size(&self) -> u32 {
        // At most 2 entries: no overflow.
        DEBUG_DIRECTORY_SIZE * self.entries()
    }

    /// Writes the chunk. `out` is exactly `size()` bytes at `rva` / `file_off`.
    pub fn write(&self, out: &mut [u8], rva: u32, file_off: u32, timestamp: u32) {
        let mut v: Vec<u8> = Vec::with_capacity(out.len());
        let entry = |v: &mut Vec<u8>, ty: u32, size: u32, data_off: u32| {
            v.u32(0); // Characteristics
            v.u32(timestamp);
            v.u16(0); // MajorVersion
            v.u16(0); // MinorVersion
            v.u32(ty);
            v.u32(size); // SizeOfData
            // saturating: the chunk is tiny and inside the image.
            v.u32(rva.saturating_add(data_off)); // AddressOfRawData
            v.u32(file_off.saturating_add(data_off)); // PointerToRawData
        };
        let records = self.directory_size();
        if let Some(cv) = &self.codeview {
            entry(&mut v, IMAGE_DEBUG_TYPE_CODEVIEW, cv.record_size(), records);
        }
        if self.ex_dll_characteristics != 0 {
            entry(
                &mut v,
                IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS,
                4,
                self.ex_offset(),
            );
        }
        if let Some(cv) = &self.codeview {
            v.extend_from_slice(b"RSDS");
            v.extend_from_slice(&cv.guid);
            v.u32(cv.age);
            v.cstr(&cv.recorded);
        }
        if self.ex_dll_characteristics != 0 {
            v.resize(self.ex_offset() as usize, 0);
            v.u32(self.ex_dll_characteristics);
        }
        let n = v.len().min(out.len());
        out[..n].copy_from_slice(&v[..n]);
    }

    /// Replaces the GUID in an already written chunk (`chunk` starts at it).
    pub fn patch_guid(&self, chunk: &mut [u8], guid: [u8; 16]) {
        // The RSDS record follows the entries; the GUID follows "RSDS".
        let off = (self.directory_size() as usize).wrapping_add(4);
        if let Some(g) = chunk.get_mut(off..off.wrapping_add(16)) {
            g.copy_from_slice(&guid);
        }
    }
}

/// Expands `/PDBALTPATH`: `%_PDB%` = PDB file name, `%_EXT%` = output extension.
/// e.g. `%_PDB%` with `/PDB:C:\x\app.pdb` => `app.pdb`.
pub(super) fn expand_alt_path(alt: &str, pdb: &Path, out: &Path) -> String {
    // Split on both separators so Windows paths work on any host (cross links).
    let file = |p: &Path| {
        let s = p.to_string_lossy();
        s.rsplit(['/', '\\']).next().unwrap_or_default().to_string()
    };
    let out_file = file(out);
    let ext = out_file.rsplit_once('.').map_or("", |(_, e)| e);
    alt.replace("%_PDB%", &file(pdb)).replace("%_EXT%", ext)
}

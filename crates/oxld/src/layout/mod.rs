//! Turning input sections into output sections and assigning addresses.
//!
//! # From input sections to output sections
//!
//! Each object contributes many small sections; the image has a handful of big
//! ones. Grouping rule (PE spec "Grouped Sections"):
//!
//! 1. Drop the `$` suffix: `.text$mn`, `.text$x` => `.text`; `.CRT$XCU` => `.CRT`.
//! 2. Apply `/MERGE` rules: `.xdata` => `.rdata`, `.bss` => `.data`, ...
//! 3. Inside one output section, order the pieces by their *full* name
//!    (stable, so equal names keep command-line order).
//!
//! Rule 3 is how the C runtime builds tables of constructor pointers: it puts a
//! start marker in `.CRT$XCA`, each global constructor pointer in `.CRT$XCU`,
//! and an end marker in `.CRT$XCZ`; sorting places all `XCU` entries between the
//! markers.
//!
//! # Addresses
//!
//! ```text
//! file offset 0      [ headers ......... ] RVA 0
//!             0x400  [ .text  raw data  ] RVA 0x1000   (sections start on 4 KiB pages in memory,
//!             0x600  [ .rdata raw data  ] RVA 0x2000    512-byte "file alignment" on disk)
//! ```
//!
//! *RVA* (relative virtual address) = offset from where the image is loaded.
//! *VA* = `ImageBase + RVA`. *Raw data* is what is stored in the file;
//! `.bss`-like data has a virtual size but no raw data (the loader zero-fills it).
//!
//! Section grouping and ordering heuristics follow lld's `Writer.cpp`.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: lld/COFF/Writer.cpp)

use rules::{add_u32, align_u32};

mod build;
mod rules;
mod scan;
#[cfg(test)]
mod tests;

pub use build::layout;
pub use rules::headers_size;
pub use scan::scan_references;

use oxld_coff::consts::{
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_DISCARDABLE,
    IMAGE_SCN_MEM_READ,
};

use crate::err;
use crate::error::Lnk;
use crate::error::Result;
use crate::exports::ExportTable;
use crate::ids::{ChunkId, FileId, ImportId, IndexVec, SectionNumber, SymId};
use crate::imports::ImportTables;
use crate::imports::NO_OFFSET;
use crate::resolve::Linker;
use crate::symtab::SymKind;

/// Memory page size: sections start on a page boundary in memory (`SectionAlignment`).
pub const SECTION_ALIGN: u32 = 0x1000;
/// Sector size: section data starts on a 512-byte boundary in the file (`FileAlignment`).
pub const FILE_ALIGN: u32 = 0x200;
/// Largest image we allow. x64 code reaches other code/data with signed 32-bit
/// PC-relative displacements (+-2 GiB), so a larger image could not be linked anyway.
pub const MAX_IMAGE_SIZE: u64 = 0x8000_0000;

/// Where a chunk's bytes come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkSource {
    /// An input section: `files[file].sections[index]` (0-based index into the section table).
    Section {
        file: FileId,
        index: u32,
    },
    /// Zero-filled storage for a common symbol.
    Common(SymId),
    /// All import thunks.
    Thunks,
    /// All import tables (`.idata`).
    ImportTables,
    /// The export table (`.edata`) of a DLL.
    Exports,
    /// The resource tree built from `.res` inputs and the manifest (`.rsrc`).
    Resources,
    /// The debug directory and CodeView record pointing at the PDB (`/DEBUG`).
    DebugDirectory,
    /// `/DELAYLOAD` tables (see [`crate::delayimp`]): read-only part
    /// (descriptors, names), IATs, code (load thunks, tail merges), the
    /// tail merges' `.pdata` entries and the module handles.
    DelayRdata,
    DelayData,
    DelayCode,
    DelayPdata,
    DelayHandles,
    /// A Control Flow Guard table (see [`crate::guard`]).
    GuardTable(crate::guard::Table),
    /// The x86 SafeSEH handler table (see [`crate::safeseh`]).
    SafeSehTable,
    /// Volatile metadata (see [`crate::volatile`]).
    VolatileMetadata,
}

/// The unit of layout: a contiguous block placed in an output section.
#[derive(Debug)]
pub struct Chunk {
    pub source: ChunkSource,
    /// Name used for grouping/sorting, e.g. `.text$mn`.
    pub name: &'static str,
    pub size: u32,
    /// Power of two, 1..=8192.
    pub align: u32,
    pub characteristics: u32,
    /// Assigned RVA.
    pub rva: u32,
    /// Assigned file offset (meaningless for uninitialized chunks).
    pub file_off: u32,
}

impl Chunk {
    /// Uninitialized data (`.bss`): occupies memory but not file space.
    pub fn is_uninit(&self) -> bool {
        self.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
            && self.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA == 0
    }
}

#[derive(Debug)]
pub struct OutputSection {
    /// e.g. `.text`. At most 8 bytes are written to the section header.
    pub name: String,
    /// Image section characteristics (object-only bits removed).
    pub characteristics: u32,
    pub chunks: Vec<ChunkId>,
    pub rva: u32,
    /// Size in memory (`VirtualSize`).
    pub virtual_size: u32,
    pub file_off: u32,
    /// Size in file (`SizeOfRawData`), a multiple of `FILE_ALIGN`.
    pub raw_size: u32,
    /// Generated contents for sections that are not made of chunks (`.reloc`).
    pub synthetic_data: Option<Vec<u8>>,
}

/// Result of layout.
pub struct Layout {
    pub chunks: IndexVec<ChunkId, Chunk>,
    pub sections: Vec<OutputSection>,
    pub imports: ImportTables,
    /// Chunks holding the import tables / thunks, or `ChunkId::NONE`.
    pub idata_chunk: ChunkId,
    pub thunks_chunk: ChunkId,
    /// `/DELAYLOAD` chunks (`ChunkId::NONE` without delay imports), in the
    /// order of the [`ChunkSource`] variants: read-only, IATs, code, pdata,
    /// module handles.
    pub delay_chunks: [ChunkId; 5],
    /// Export table layout and its chunk (`ChunkId::NONE` without exports).
    pub exports: Option<ExportTable>,
    pub edata_chunk: ChunkId,
    /// Resource tree (`.rsrc`), if there are `.res` inputs or an embedded manifest.
    pub resources: Option<crate::resources::ResourceTable>,
    /// Debug directory (PDB name and GUID) and its chunk, with `/DEBUG`.
    pub debug_dir: Option<crate::pdb::DebugDirectory>,
    pub debug_chunk: ChunkId,
    /// `/GUARD:CF` tables.
    pub guard: Option<crate::guard::GuardTables>,
    /// x86 SafeSEH table (`None` without one).
    pub safeseh: Option<crate::safeseh::SafeSeh>,
    pub volatile: Option<crate::volatile::VolatileMetadata>,
    /// `TimeDateStamp` of the image: seconds since 1970, or 0 with `/Brepro`.
    pub timestamp: u32,
    /// Size of all headers, rounded to `FILE_ALIGN`.
    pub headers_size: u32,
    pub image_size: u32,
    pub file_size: u32,
    pub image_base: u64,
}

/// A resolved symbol address.
#[derive(Debug, Clone, Copy)]
pub enum Addr {
    /// Relative to the image base; needs a base relocation if stored as a VA.
    Rva(u32),
    /// Absolute value, never relocated.
    Abs(u64),
    /// Undefined (already reported as an error, or tolerated with `/FORCE`).
    Undefined,
}

impl Layout {
    /// RVA where the next section would start (after the current last one).
    fn next_rva(&self) -> u32 {
        self.image_size
    }

    /// 1-based index of the output section containing `rva` and that section's
    /// RVA, e.g. for `SECTION`/`SECREL` relocations and PDB addresses.
    /// Binary search: sections are sorted by RVA.
    pub fn section_of(&self, rva: u32) -> Option<(u16, u32)> {
        let i = self
            .sections
            .partition_point(|s| s.rva <= rva)
            .checked_sub(1)?;
        let s = &self.sections[i];
        // `rva >= s.rva` by the partition point, so the subtraction cannot wrap.
        (rva.wrapping_sub(s.rva) < s.virtual_size.max(1))
            .then(|| ((i as u16).wrapping_add(1), s.rva))
    }

    /// Resolves a global symbol to an address.
    pub fn global_addr(&self, lk: &Linker, id: SymId) -> Addr {
        let id = lk.symtab.resolve_alias(id);
        let sym = lk.symtab.get(id);
        match sym.kind {
            SymKind::Defined {
                file,
                section,
                value,
                ..
            } => self.section_addr(lk, file, section, value),
            SymKind::Absolute { value, .. } => Addr::Abs(value),
            SymKind::Common { .. } if !sym.chunk.is_none() => Addr::Rva(self.chunks[sym.chunk].rva),
            SymKind::Import(i) => self.iat_slot_rva(i).map_or(Addr::Undefined, Addr::Rva),
            SymKind::Thunk(i)
                if !self.thunks_chunk.is_none() && self.imports.thunk_off[i] != NO_OFFSET =>
            {
                let off = self.imports.thunk_off[i];
                Addr::Rva(self.chunks[self.thunks_chunk].rva.wrapping_add(off))
            }
            SymKind::ImageBase => Addr::Rva(0),
            SymKind::LinkerChunk if !sym.chunk.is_none() => Addr::Rva(self.chunks[sym.chunk].rva),
            _ => Addr::Undefined,
        }
    }

    /// RVAs of the `/DELAYLOAD` load thunks.
    pub fn delay_load_thunk_rvas(&self) -> Vec<u32> {
        let Some(code) = self.delay_chunks[2].get() else {
            return Vec::new();
        };
        let rva = self.chunks[code].rva;
        // Chunk RVA + in-chunk offset: both < image size, no overflow.
        self.imports
            .delay
            .load_thunk_offsets()
            .map(|off| rva.wrapping_add(off))
            .collect()
    }

    /// RVA of import `i`'s IAT slot (`__imp_X`): in the delay IAT for a
    /// `/DELAYLOAD` DLL, else in `.idata`. `None` if the import is unused.
    pub fn iat_slot_rva(&self, i: ImportId) -> Option<u32> {
        // Chunk RVA + in-chunk offset: both < image size (< 2 GiB), no overflow.
        let delay = self.imports.delay.slot[i];
        if delay != NO_OFFSET && !self.delay_chunks[1].is_none() {
            return Some(self.chunks[self.delay_chunks[1]].rva.wrapping_add(delay));
        }
        let slot = self.imports.iat_slot[i];
        (slot != NO_OFFSET && !self.idata_chunk.is_none())
            .then(|| self.chunks[self.idata_chunk].rva.wrapping_add(slot))
    }

    /// Address of `value` bytes into `section` of `file`.
    pub fn section_addr(
        &self,
        lk: &Linker,
        file: FileId,
        section: SectionNumber,
        value: u32,
    ) -> Addr {
        // `to_index` rejects the invalid section number 0.
        let sec = section
            .to_index()
            .and_then(|s| lk.files[file].sections.get(s));
        match sec {
            Some(s) if !s.chunk.is_none() => {
                // wrapping: `value` is a file-derived offset, normally < section size.
                // A corrupt value yields a bogus address but cannot cause UB; the
                // displacement range checks in the writer catch most such cases.
                Addr::Rva(self.chunks[s.chunk].rva.wrapping_add(value))
            }
            _ => Addr::Undefined,
        }
    }

    /// Appends the `.reloc` section (base relocations) if `blocks` is non-empty.
    pub fn add_reloc_section(&mut self, data: Vec<u8>) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let size = u32::try_from(data.len())
            .map_err(|_| err!("LINK", Lnk::ImageTooLarge, ".reloc too large"))?;
        let rva = self.next_rva();
        let raw_size = align_u32(size, FILE_ALIGN)?;
        self.sections.push(OutputSection {
            name: ".reloc".into(),
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_DISCARDABLE,
            chunks: Vec::new(),
            rva,
            virtual_size: size,
            file_off: self.file_size,
            raw_size,
            synthetic_data: Some(data),
        });
        self.image_size = align_u32(add_u32(rva, size)?, SECTION_ALIGN)?;
        self.file_size = add_u32(self.file_size, raw_size)?;
        Ok(())
    }
}

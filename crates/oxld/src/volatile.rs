//! Volatile metadata: where the image's code reads or writes `volatile`
//! memory, for emulators that run x64 or x86 code on ARM64.
//!
//! # Why
//!
//! x86 and x64 order memory accesses strictly; ARM64 does not. An emulator
//! translating x64 code to ARM64 must therefore add barriers around memory
//! accesses, which is slow. A compiler that knows which accesses are to
//! `volatile` variables (or are otherwise order-sensitive, e.g. a hand-made
//! spin lock) can list them, and the emulator then adds barriers only
//! there. MSVC does so for x64 and x86 code (`/volatileMetadata`, the
//! default), in two parts:
//!
//! - the object's `@feat.00`-like symbol `@vol.md`: bit 0 set means "every
//!   order-sensitive access of this object's code is listed";
//! - per function, an associative `.voltbl` section listing those accesses
//!   as offsets in the function, each as wide as the section's alignment.
//!   e.g. `.voltbl` with 1-byte alignment `0d 1c 2e`: accesses at function
//!   offsets 0xd, 0x1c and 0x2e.
//!
//! The linker gathers them into one structure that the load config
//! structure points to (`__volatile_metadata`; link.exe's CRT falls back to
//! 0 through `/ALTERNATENAME:__volatile_metadata=__AbsoluteZero`):
//!
//! ```text
//! +0   u32 size (0x18)
//! +4   u16 min version, u16 max version (0x8003)
//! +8   u32 RVA, u32 size of the access table: sorted RVAs, 4 bytes each
//! +16  u32 RVA, u32 size of the range table: (RVA, size) pairs, the code
//!      for which the access table is complete
//! ```
//!
//! Code outside the ranges (e.g. assembly, or objects without `@vol.md`
//! bit 0) is treated conservatively by the emulator.
//!
//! Like link.exe, the structure is always emitted for x64 and x86, also
//! without `/GUARD:CF` or a load config structure to point to it, and with
//! empty tables if no object has `@vol.md` bit 0 (e.g. objects from an
//! older compiler, or `cl` without `/volatileMetadata`).

use oxld_coff::consts::Machine;

use crate::arch::c_symbol;
use crate::ids::{ChunkId, FileId, IndexVec, SectionNumber};
use crate::layout::{Addr, Chunk, ChunkSource, Layout, OutputSection};
use crate::resolve::{Linker, ObjFile};
use crate::symtab::{SymKind, leak};

/// `@vol.md` bit: the object lists all its order-sensitive accesses. e.g.
/// the x64 CRT's `libvcruntime.lib` objects have `@vol.md` = 3; those of
/// `libucrt.lib` have 2 and are left out (as by link.exe).
const VOL_MD_COMPLETE: u32 = 0x1;

/// Name of the chunk, sorted into `.rdata` like link.exe's.
pub const CHUNK_NAME: &str = ".rdata$voltmd";

/// Size of the fixed part (`IMAGE_VOLATILE_METADATA`).
pub const HEADER_SIZE: u32 = 0x18;
/// Minimum and maximum version: 3, with bit 15 set.
const VERSION: u16 = 0x8003;

/// One listed access: offset `offset` in section `section` (0-based) of `file`.
#[derive(Debug, Clone, Copy)]
struct Access {
    file: FileId,
    section: u32,
    offset: u32,
}

/// The volatile metadata of one link: accesses collected before layout,
/// RVAs after.
#[derive(Debug)]
pub struct VolatileMetadata {
    accesses: Vec<Access>,
    /// Number of ranges, set by layout once the order of the code is known
    /// (see [`VolatileMetadata::size`]).
    range_count: usize,
    /// Set by layout.
    pub chunk: ChunkId,
    /// Sorted, unique RVAs of the accesses, set by [`finalize`].
    access_rvas: Vec<u32>,
    /// (RVA, size) of each range of code with metadata, set by [`finalize`].
    ranges: Vec<(u32, u32)>,
}

/// Whether `f` was loaded and lists all its order-sensitive accesses.
fn has_metadata(f: &ObjFile) -> bool {
    f.vol_md & VOL_MD_COMPLETE != 0 && f.sections.iter().any(|s| s.live)
}

/// Whether a section holds code.
fn is_code(characteristics: u32) -> bool {
    use oxld_coff::consts::{IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE};
    characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE) != 0
}

impl VolatileMetadata {
    /// Size of the chunk, once layout has ordered the code (the ranges
    /// depend on which chunks end up next to each other, not on addresses).
    pub fn size(
        &mut self,
        lk: &Linker,
        sections: &[OutputSection],
        chunks: &IndexVec<ChunkId, Chunk>,
    ) -> u32 {
        self.range_count = runs(lk, sections, chunks).len();
        // At most one entry per `.voltbl` byte or input section: far below
        // 2^28; saturate instead of wrapping regardless.
        let n = |len: usize, size: u32| u32::try_from(len).unwrap_or(u32::MAX).saturating_mul(size);
        HEADER_SIZE
            .saturating_add(n(self.accesses.len(), 4))
            .saturating_add(n(self.range_count, 8))
    }

    /// Fills the chunk at `rva` (`buf` = [`Self::size`] bytes; if ICF
    /// merged two accesses, the rest stays 0).
    pub fn write(&self, buf: &mut [u8], rva: u32) {
        let put = |buf: &mut [u8], off: usize, v: u32| {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        buf.fill(0);
        // All sizes fit the chunk, whose RVA + size < SizeOfImage (u32).
        let access_size = (self.access_rvas.len() as u32).wrapping_mul(4);
        let range_size = (self.ranges.len() as u32).wrapping_mul(8);
        let access_rva = rva.wrapping_add(HEADER_SIZE);
        let range_rva = access_rva.wrapping_add(access_size);
        put(buf, 0, HEADER_SIZE);
        buf[4..6].copy_from_slice(&VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&VERSION.to_le_bytes());
        // An empty table has RVA 0 (link.exe).
        put(buf, 8, if access_size == 0 { 0 } else { access_rva });
        put(buf, 12, access_size);
        put(buf, 16, if range_size == 0 { 0 } else { range_rva });
        put(buf, 20, range_size);
        let mut off = HEADER_SIZE as usize;
        for &a in &self.access_rvas {
            put(buf, off, a);
            off += 4;
        }
        for &(start, size) in &self.ranges {
            put(buf, off, start);
            put(buf, off + 4, size);
            off += 8;
        }
    }
}

/// Collects the accesses (before layout, after `/OPT:REF`). `None` for
/// machines other than x64 and x86.
pub fn collect(lk: &Linker) -> Option<VolatileMetadata> {
    if !matches!(lk.machine, Machine::Amd64 | Machine::I386) {
        return None;
    }
    let mut accesses = Vec::new();
    for (fi, f) in lk.files.iter_enumerated() {
        if !has_metadata(f) {
            continue;
        }
        for s in &f.sections {
            // The function a `.voltbl` belongs to must be kept (the
            // `.voltbl` itself is never live: it is marked "remove").
            let parent = s.assoc_parent;
            if s.name != ".voltbl"
                || parent == u32::MAX
                || !f.sections.get(parent as usize).is_some_and(|p| p.live)
            {
                continue;
            }
            // Entries are as wide as the section's alignment: 1, 2 or 4 bytes.
            let width = s.align.clamp(1, 4) as usize;
            for e in s.data.chunks_exact(width) {
                let mut b = [0u8; 4];
                b[..width].copy_from_slice(e);
                accesses.push(Access {
                    file: fi,
                    section: parent,
                    offset: u32::from_le_bytes(b),
                });
            }
        }
    }
    Some(VolatileMetadata {
        accesses,
        range_count: 0,
        chunk: ChunkId::NONE,
        access_rvas: Vec::new(),
        ranges: Vec::new(),
    })
}

/// Points `__volatile_metadata` at the chunk (from layout).
pub fn define_symbol(lk: &mut Linker, t: &VolatileMetadata) {
    let (id, _) = lk
        .symtab
        .intern(leak(c_symbol(lk.machine, "__volatile_metadata")));
    let sym = lk.symtab.get_mut(id);
    sym.kind = SymKind::LinkerChunk;
    sym.chunk = t.chunk;
}

/// After layout: the access RVAs, and the ranges of code with metadata.
pub fn finalize(lk: &Linker, layout: &Layout, t: &mut VolatileMetadata) {
    let mut rvas: Vec<u32> = t
        .accesses
        .iter()
        .filter_map(|a| {
            // Section indices are < 2^31: `+ 1` cannot overflow.
            let section = SectionNumber(a.section.wrapping_add(1));
            match layout.section_addr(lk, a.file, section, a.offset) {
                Addr::Rva(rva) => Some(rva),
                _ => None,
            }
        })
        .collect();
    // `/OPT:ICF` can fold two functions (and their accesses) into one.
    rvas.sort_unstable();
    rvas.dedup();
    t.access_rvas = rvas;

    t.ranges = runs(lk, &layout.sections, &layout.chunks)
        .into_iter()
        .map(|(first, last)| {
            let start = layout.chunks[first].rva;
            let last = &layout.chunks[last];
            // In-image addresses, `last` at or after `first`: no overflow.
            (start, last.rva.wrapping_add(last.size).wrapping_sub(start))
        })
        .collect();
}

/// The ranges of code with metadata, as (first, last) chunk: runs of
/// consecutive code chunks from objects with metadata. The alignment
/// padding between them is part of a range; any other code chunk (e.g.
/// assembly, import thunks) ends it.
/// e.g. chunks f (0x1000..0x1028, with metadata), g (0x1030..0x1050,
/// with), h (0x1050..0x1060, without) => one range f..g = 0x1000..0x1050.
fn runs(
    lk: &Linker,
    sections: &[OutputSection],
    chunks: &IndexVec<ChunkId, Chunk>,
) -> Vec<(ChunkId, ChunkId)> {
    let mut runs = Vec::new();
    for s in sections.iter().filter(|s| is_code(s.characteristics)) {
        let mut open: Option<(ChunkId, ChunkId)> = None;
        for &ci in &s.chunks {
            let c = &chunks[ci];
            if c.size == 0 {
                continue;
            }
            let with = matches!(c.source, ChunkSource::Section { file, .. }
                if is_code(c.characteristics) && has_metadata(&lk.files[file]));
            open = match (with, open) {
                (true, Some((first, _))) => Some((first, ci)),
                (true, None) => Some((ci, ci)),
                (false, Some(run)) => {
                    runs.push(run);
                    None
                }
                (false, None) => None,
            };
        }
        runs.extend(open);
    }
    runs
}

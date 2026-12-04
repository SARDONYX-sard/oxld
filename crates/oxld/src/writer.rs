//! Writing the PE image: headers, section contents, relocations, `.reloc`.
//!
//! # PE file layout
//!
//! ```text
//! 0x00  DOS header ("MZ", e_lfanew = 0x80 at offset 0x3C)
//! 0x40  DOS stub program (prints "This program cannot be run in DOS mode.")
//! 0x80  "PE\0\0" signature
//! 0x84  COFF file header (20 bytes)
//! 0x98  Optional header (PE32+: 240 bytes, incl. 16 data directories)
//! 0x188 Section headers (40 bytes each)
//!  ...  padding to FileAlignment (0x200)
//!       section raw data ...
//! ```
//!
//! Field-by-field reference: <https://learn.microsoft.com/windows/win32/debug/pe-format>
//! Try `dumpbin /headers hello.exe` to see each field of a real image.

use std::path::Path;

use oxld_coff::bytes::{put_u16, put_u32, put_u64};
use oxld_coff::consts::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    PE32PLUS_MAGIC, Subsystem, amd64, base_reloc, dir, dll_chars, file_chars,
};
use rayon::prelude::*;

use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{ChunkId, FileId};
use crate::layout::{Addr, ChunkSource, FILE_ALIGN, Layout, SECTION_ALIGN, headers_size};
use crate::resolve::{Linker, ObjSym};
use crate::{bail, err};

/// Fixed offsets in our header layout (see the module docs).
const PE_SIG_OFF: usize = 0x80;
const COFF_HDR_OFF: usize = 0x84;
const OPT_HDR_RANGE: core::ops::Range<usize> = 0x98..0x188; // 240 bytes (PE32+)
const SECTION_HEADERS_OFF: usize = 0x188;

// ---------------------------------------------------------------------------
// Relocation application
// ---------------------------------------------------------------------------

/// Context needed to compute relocated values.
pub(crate) struct RelocCtx<'a> {
    pub lk: &'a Linker,
    pub layout: &'a Layout,
}

impl RelocCtx<'_> {
    /// VA of an address. `Undefined` becomes 0 (only reachable with `/FORCE`).
    fn va(&self, a: Addr) -> u64 {
        match a {
            // wrapping: ImageBase + RVA is how the hardware sees it; with a sane
            // /BASE (< 2^63) it never actually wraps.
            Addr::Rva(r) => self.layout.image_base.wrapping_add(r as u64),
            Addr::Abs(v) => v,
            Addr::Undefined => 0,
        }
    }

    /// 1-based index of the output section containing `rva` (for `SECTION` relocs),
    /// and that section's RVA (for `SECREL`).
    pub fn section_of(&self, rva: u32) -> Option<(u16, u32)> {
        self.layout.section_of(rva)
    }

    /// Patches all relocations of one input section into `out` (the chunk's bytes).
    /// Also used for `.debug$S` sections, which have no chunk (`chunk_rva` 0).
    pub fn apply(&self, file: FileId, index: u32, chunk_rva: u32, out: &mut [u8]) -> Result<()> {
        let f = &self.lk.files[file];
        let hdr = &f.obj.sections[index as usize];
        let corrupt = |e: oxld_coff::ParseError| {
            err!(
                f.name,
                Lnk::InvalidOrCorruptFile,
                "invalid or corrupt file: {e}"
            )
        };
        for r in f.obj.relocations(hdr).map_err(corrupt)? {
            let Some(width) = reloc_width(r.kind) else {
                continue;
            };
            // checked: `r.offset` is file-derived and must lie inside the section.
            let off = r.offset as usize;
            let Some(place) = off.checked_add(width).and_then(|end| out.get_mut(off..end)) else {
                bail!(
                    f.name,
                    Lnk::InvalidOrCorruptFile,
                    "relocation offset {:#x} out of range in section {}",
                    r.offset,
                    hdr.name
                );
            };
            let target = match f.syms.get(r.symbol_index as usize).copied() {
                Some(ObjSym::Local { section, value }) => {
                    self.layout.section_addr(self.lk, file, section, value)
                }
                Some(ObjSym::Abs(v)) => Addr::Abs(v as u64),
                Some(ObjSym::Global(id)) => self.layout.global_addr(self.lk, id),
                _ => bail!(
                    f.name,
                    Lnk::InvalidOrCorruptFile,
                    "relocation refers to invalid symbol index {}",
                    r.symbol_index
                ),
            };
            let s = self.va(target);
            // wrapping: `off` < section size < image size, so this is exact.
            let p = self.va(Addr::Rva(chunk_rva.wrapping_add(r.offset)));

            let target_section = match target {
                Addr::Rva(rva) => self.section_of(rva),
                _ => None,
            };
            let input = RelocInput {
                kind: r.kind,
                s,
                p,
                image_base: self.layout.image_base,
                target,
                target_section,
                num_sections: self.layout.sections.len(),
            };
            if let Err(e) = apply_amd64(&input, place) {
                bail!(f.name, e.code(), "{e} in section {}", hdr.name);
            }
        }
        Ok(())
    }
}

/// Everything needed to compute one relocation, independent of the linker state
/// (so it can be unit-tested with plain numbers).
#[derive(Debug, Clone, Copy)]
pub(crate) struct RelocInput {
    /// Relocation type, see [`amd64`].
    pub kind: u16,
    /// `S`: VA of the target symbol.
    pub s: u64,
    /// `P`: VA of the place being patched.
    pub p: u64,
    /// `B`: the image base.
    pub image_base: u64,
    /// The target as resolved (to tell absolute from relocatable targets).
    pub target: Addr,
    /// `(1-based output section index, section RVA)` containing the target, if any.
    pub target_section: Option<(u16, u32)>,
    /// Number of output sections (for `SECTION` relocations to absolute symbols).
    pub num_sections: usize,
}

/// Why a relocation could not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelocError {
    /// The relocation type is not implemented (or invalid for x64).
    Unsupported(u16),
    /// `REL32*` displacement does not fit in `i32` (target more than 2 GiB away).
    Rel32OutOfRange(i128),
    /// `ADDR32` value does not fit in `u32` (needs `/LARGEADDRESSAWARE:NO` + low base).
    Addr32OutOfRange(u64),
}

impl RelocError {
    /// link.exe error number for this failure.
    pub fn code(self) -> Lnk {
        match self {
            Self::Unsupported(_) => Lnk::InvalidOrCorruptFile,
            Self::Rel32OutOfRange(_) => Lnk::ImageTooLarge,
            Self::Addr32OutOfRange(_) => Lnk::Addr32InvalidWithoutLargeAddressAwareNo,
        }
    }
}

impl core::fmt::Display for RelocError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsupported(k) => write!(f, "unsupported x64 relocation type {k:#x}"),
            Self::Rel32OutOfRange(v) => write!(f, "relocation REL32 out of range ({v:#x})"),
            Self::Addr32OutOfRange(v) => {
                write!(
                    f,
                    "'ADDR32' relocation to {v:#x} invalid without /LARGEADDRESSAWARE:NO"
                )
            }
        }
    }
}

/// Applies one AMD64 relocation to `place`.
///
/// `place` must be exactly the relocation's width: 8 bytes for `ADDR64`, 2 for
/// `SECTION`, 4 otherwise. Its current contents are the addend `A` (COFF uses
/// implicit addends stored in the section data).
///
/// e.g. `call foo` at P = 0x140001000 (`E8` + 4 bytes, so the field is at
/// 0x140001001) to foo at S = 0x140001100 with A = 0:
/// `REL32 = S + A - (P_field + 4) = 0x140001100 - 0x140001005 = 0xFB`.
pub(crate) fn apply_amd64(r: &RelocInput, place: &mut [u8]) -> Result<(), RelocError> {
    let rd32 = |p: &[u8]| u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
    match r.kind {
        amd64::ABSOLUTE => {}
        // S + A (64-bit). Two's-complement add, so `wrapping_add`.
        amd64::ADDR64 => {
            let a = u64::from_le_bytes(place[..8].try_into().unwrap());
            place.copy_from_slice(&r.s.wrapping_add(a).to_le_bytes());
        }
        // S + A (32-bit). Valid only if the VA fits in 32 bits.
        amd64::ADDR32 => {
            let v = r.s.wrapping_add(rd32(place) as u64);
            let v = u32::try_from(v).map_err(|_| RelocError::Addr32OutOfRange(v))?;
            place.copy_from_slice(&v.to_le_bytes());
        }
        // S + A - B (32-bit RVA). wrapping: RVA arithmetic is modulo 2^32 by
        // definition; for absolute targets the result is meaningless but matches link.exe.
        amd64::ADDR32NB => {
            let rva = r.s.wrapping_sub(r.image_base) as u32;
            place.copy_from_slice(&rva.wrapping_add(rd32(place)).to_le_bytes());
        }
        // S + A - (P + 4 + n), must fit in a signed 32-bit displacement.
        amd64::REL32..=amd64::REL32_5 => {
            // 0..=5: the match arm bounds `kind`, so `wrapping_sub` never wraps.
            let n = r.kind.wrapping_sub(amd64::REL32) as i128;
            let a = rd32(place) as i32 as i128;
            // i128: no intermediate can overflow (u64 - u64 fits); then range-check.
            let v = r.s as i128 - r.p as i128 - 4 - n + a;
            let v = i32::try_from(v).map_err(|_| RelocError::Rel32OutOfRange(v))?;
            place.copy_from_slice(&v.to_le_bytes());
        }
        // 1-based output section index of the target (debug info).
        amd64::SECTION => {
            let idx = match (r.target, r.target_section) {
                (Addr::Rva(_), Some((i, _))) => i,
                (Addr::Rva(_), None) => 0,
                // link.exe/lld use "number of sections + 1" for absolute symbols.
                // saturating: > 65534 sections cannot occur (spec limit 96).
                _ => u16::try_from(r.num_sections)
                    .unwrap_or(u16::MAX)
                    .saturating_add(1),
            };
            place.copy_from_slice(&idx.to_le_bytes());
        }
        // Offset of the target from the start of its output section.
        // e.g. thread-local variables are addressed as `TLS block + SECREL(var)`.
        amd64::SECREL => {
            let v = match (r.target, r.target_section) {
                // `rva >= sec_rva` because the section contains the target: no wrap.
                (Addr::Rva(rva), Some((_, sec_rva))) => rva.wrapping_sub(sec_rva),
                (Addr::Abs(v), _) => v as u32, // truncation intended (32-bit field)
                _ => 0,
            };
            place.copy_from_slice(&v.wrapping_add(rd32(place)).to_le_bytes());
        }
        k => return Err(RelocError::Unsupported(k)),
    }
    Ok(())
}

/// Width in bytes of the field a relocation patches (`None` = nothing to patch).
pub(crate) fn reloc_width(kind: u16) -> Option<usize> {
    match kind {
        amd64::ABSOLUTE => None,
        amd64::ADDR64 => Some(8),
        amd64::SECTION => Some(2),
        _ => Some(4),
    }
}

// ---------------------------------------------------------------------------
// Base relocations
// ---------------------------------------------------------------------------

/// Builds the `.reloc` section contents.
///
/// # Why base relocations exist
///
/// A pointer stored in data (e.g. `void *p = &x;`) holds an absolute VA computed
/// for `ImageBase`. If ASLR loads the image `delta` bytes elsewhere, the loader
/// must add `delta` to every such pointer. `.reloc` lists their locations,
/// grouped by 4 KiB page:
///
/// ```text
/// block: u32 PageRVA, u32 BlockSize (incl. this 8-byte header),
///        u16 entries: (type << 12) | offset_in_page   ; type 10 = DIR64
/// ```
///
/// e.g. pointers at RVA 0x3010 and 0x3020 => one block
/// `{ 0x3000, 12, [0xA010, 0xA020] }`.
pub fn build_base_relocs(lk: &Linker, layout: &Layout) -> Result<Vec<u8>> {
    if lk.config.fixed {
        return Ok(Vec::new());
    }
    // Collect (rva, type) of every absolute-address relocation to a relocatable target.
    let per_chunk: Vec<Vec<(u32, u16)>> = layout
        .chunks
        .as_slice()
        .par_iter()
        .map(|c| -> Result<Vec<(u32, u16)>> {
            let ChunkSource::Section { file, index } = c.source else {
                return Ok(Vec::new());
            };
            let f = &lk.files[file];
            let hdr = &f.obj.sections[index as usize];
            let mut v = Vec::new();
            let relocs = f.obj.relocations(hdr).map_err(|e| {
                err!(
                    f.name,
                    Lnk::InvalidOrCorruptFile,
                    "invalid or corrupt file: {e}"
                )
            })?;
            for r in relocs {
                let ty = match r.kind {
                    amd64::ADDR64 => base_reloc::DIR64,
                    amd64::ADDR32 => base_reloc::HIGHLOW,
                    _ => continue,
                };
                let target = match f.syms.get(r.symbol_index as usize).copied() {
                    Some(ObjSym::Local { section, value }) => {
                        layout.section_addr(lk, file, section, value)
                    }
                    Some(ObjSym::Global(id)) => layout.global_addr(lk, id),
                    _ => continue,
                };
                // Absolute values do not move with the image.
                if matches!(target, Addr::Rva(_)) {
                    // wrapping: in-image RVA, cannot exceed u32 (checked at layout).
                    v.push((c.rva.wrapping_add(r.offset), ty));
                }
            }
            Ok(v)
        })
        .collect::<Result<_>>()?;
    let mut sites: Vec<(u32, u16)> = per_chunk.into_iter().flatten().collect();
    if !layout.delay_chunks[1].is_none() {
        let data_rva = layout.chunks[layout.delay_chunks[1]].rva;
        sites.extend(layout.imports.delay.base_reloc_sites(data_rva));
    }
    sites.par_sort_unstable();

    Ok(encode_base_relocs(&sites))
}

/// Encodes sorted `(rva, type)` sites into `.reloc` blocks (one block per 4 KiB page).
///
/// e.g. `[(0x3010, DIR64), (0x3020, DIR64)]` =>
/// `00 30 00 00 | 0C 00 00 00 | 10 A0 | 20 A0` (page 0x3000, size 12, two entries).
pub(crate) fn encode_base_relocs(sites: &[(u32, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    for page_sites in sites.chunk_by(|a, b| a.0 & !0xfff == b.0 & !0xfff) {
        let page = page_sites[0].0 & !0xfff;
        let start = out.len();
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&[0; 4]); // BlockSize, patched below
        for &(rva, ty) in page_sites {
            // `ty` < 16 and `rva & 0xfff` < 4096, so the u16 packing is exact.
            out.extend_from_slice(&((ty << 12) | (rva & 0xfff) as u16).to_le_bytes());
        }
        // Each block must be 4-byte aligned: pad with an ABSOLUTE (no-op) entry.
        // `out.len() >= start`, so `wrapping_sub` never wraps.
        if out.len().wrapping_sub(start) % 4 != 0 {
            out.extend_from_slice(&(base_reloc::ABSOLUTE << 12).to_le_bytes());
        }
        // Block sizes are tiny (<= 8 + 2 * 4096 + 2), so `as u32` is exact.
        let size = out.len().wrapping_sub(start) as u32;
        out[start..][4..8].copy_from_slice(&size.to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Image writing
// ---------------------------------------------------------------------------

/// The 64-byte DOS header + 64-byte DOS stub that every PE image starts with.
///
/// Only `e_magic` ("MZ") and `e_lfanew` (offset of "PE\0\0", here 0x80) matter to
/// Windows; the rest is a tiny 16-bit program that prints a message under MS-DOS.
fn dos_header() -> [u8; 0x80] {
    let mut h = [0u8; 0x80];
    h[..64].copy_from_slice(&[
        0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00,
        0x00, //
        0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, //
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, //
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00,
        0x00, //
    ]);
    // push cs; pop ds; mov dx, msg; mov ah, 9; int 21h (print); mov ax, 4C01h; int 21h (exit 1)
    let code = [
        0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21,
    ];
    let msg = b"This program cannot be run in DOS mode.\r\r\n$";
    // Constant-size arrays at constant offsets: no runtime arithmetic needed.
    let (stub_code, rest) = h[64..].split_at_mut(code.len());
    stub_code.copy_from_slice(&code);
    rest[..msg.len()].copy_from_slice(msg);
    h
}

/// Writes the image to `path`.
/// Writes the image. Returns the PDB GUID actually recorded in it (with
/// `/Brepro` it is a hash of the image, known only after writing), if any.
pub fn write(lk: &Linker, layout: &Layout, path: &Path, entry: Addr) -> Result<Option<[u8; 16]>> {
    let open_err = |e: std::io::Error| {
        err!(
            "LINK",
            Lnk::CannotOpenFile,
            "cannot open file '{}': {e}",
            path.display()
        )
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(open_err)?;
    file.set_len(layout.file_size as u64).map_err(open_err)?;
    // SAFETY: we created/truncated the file and nobody else writes it while we do.
    let mut map = unsafe { memmap2::MmapMut::map_mut(&file) }.map_err(open_err)?;
    let buf: &mut [u8] = &mut map;

    let result = write_into(lk, layout, buf, entry);
    // No `flush()`: forcing the data to disk synchronously costs milliseconds
    // and is unnecessary. The OS writes the mapped pages back on its own, and
    // other processes see the data immediately through the page cache
    // (link.exe and mold do not fsync either).
    if result.is_err() {
        drop(map);
        drop(file);
        let _ = std::fs::remove_file(path); // like link.exe: no half-written output
    }
    result
}

fn write_into(
    lk: &Linker,
    layout: &Layout,
    buf: &mut [u8],
    entry: Addr,
) -> Result<Option<[u8; 16]>> {
    // --- Section contents (parallel) -----------------------------------------
    // Code sections are padded with `int3` (0xCC) so stray jumps trap.
    for s in &layout.sections {
        if s.characteristics & IMAGE_SCN_CNT_CODE != 0 && s.raw_size > 0 {
            buf[s.file_off as usize..][..s.raw_size as usize].fill(0xcc);
        }
        if let Some(data) = &s.synthetic_data {
            buf[s.file_off as usize..][..data.len()].copy_from_slice(data);
        }
    }

    // Split the output buffer into one disjoint `&mut [u8]` per chunk so that
    // chunks can be written by many threads without locks.
    let mut order: Vec<ChunkId> = layout
        .chunks
        .indices()
        .filter(|&ci| {
            let c = &layout.chunks[ci];
            !c.is_uninit() && c.size > 0
        })
        .collect();
    order.sort_unstable_by_key(|&ci| layout.chunks[ci].file_off);
    let mut jobs: Vec<(ChunkId, &mut [u8])> = Vec::with_capacity(order.len());
    let mut rest: &mut [u8] = buf;
    let mut consumed = 0usize; // file offset where `rest` begins
    for ci in order {
        let c = &layout.chunks[ci];
        // Layout assigned increasing, non-overlapping offsets: `file_off >= consumed`.
        let skip = (c.file_off as usize)
            .checked_sub(consumed)
            .expect("chunks overlap");
        let (_, tail) = std::mem::take(&mut rest).split_at_mut(skip);
        let (mine, tail) = tail.split_at_mut(c.size as usize);
        jobs.push((ci, mine));
        rest = tail;
        // wrapping: the chunk was just split out of the buffer, so `file_off + size`
        // is an in-bounds end index and cannot overflow.
        consumed = (c.file_off as usize).wrapping_add(c.size as usize);
    }

    let ctx = RelocCtx { lk, layout };
    jobs.into_par_iter()
        .try_for_each(|(ci, out)| -> Result<()> {
            let c = &layout.chunks[ci];
            match c.source {
                ChunkSource::Section { file, index } => {
                    let data = lk.files[file].sections[index as usize].data;
                    let n = data.len().min(out.len());
                    out[..n].copy_from_slice(&data[..n]);
                    if c.characteristics & IMAGE_SCN_CNT_CODE == 0 {
                        out[n..].fill(0); // initialized data without raw bytes = zeros
                    }
                    ctx.apply(file, index, c.rva, out)
                }
                ChunkSource::ImportTables => {
                    layout.imports.write_idata(lk, out, c.rva);
                    Ok(())
                }
                ChunkSource::Thunks => {
                    let slot = |i| layout.iat_slot_rva(i).unwrap_or(0);
                    layout.imports.write_thunks(out, c.rva, slot);
                    Ok(())
                }
                ChunkSource::DelayRdata => {
                    let data_rva = layout.chunks[layout.delay_chunks[1]].rva;
                    layout.imports.delay.write_rdata(lk, out, c.rva, data_rva);
                    Ok(())
                }
                ChunkSource::DelayData => {
                    let code_rva = layout.chunks[layout.delay_chunks[2]].rva;
                    layout
                        .imports
                        .delay
                        .write_data(out, code_rva, layout.image_base);
                    Ok(())
                }
                ChunkSource::DelayCode => {
                    let rdata_rva = layout.chunks[layout.delay_chunks[0]].rva;
                    let data_rva = layout.chunks[layout.delay_chunks[1]].rva;
                    // Resolved through `/INCLUDE`, so normally defined; an
                    // undefined helper was already reported (or /FORCE).
                    let helper = lk
                        .symtab
                        .find(crate::delayimp::HELPER)
                        .map(|id| layout.global_addr(lk, id));
                    let helper_rva = match helper {
                        Some(Addr::Rva(rva)) => rva,
                        _ => 0,
                    };
                    layout
                        .imports
                        .delay
                        .write_code(out, c.rva, rdata_rva, data_rva, helper_rva);
                    Ok(())
                }
                ChunkSource::DelayPdata => {
                    let rdata_rva = layout.chunks[layout.delay_chunks[0]].rva;
                    let code_rva = layout.chunks[layout.delay_chunks[2]].rva;
                    layout.imports.delay.write_pdata(out, code_rva, rdata_rva);
                    Ok(())
                }
                ChunkSource::Exports => {
                    if let Some(t) = &layout.exports {
                        t.write(lk, layout, out, c.rva);
                    }
                    Ok(())
                }
                ChunkSource::Resources => {
                    if let Some(t) = &layout.resources {
                        t.write(out, c.rva);
                    }
                    Ok(())
                }
                ChunkSource::DebugDirectory => {
                    if let Some(d) = &layout.debug_dir {
                        d.write(out, c.rva, c.file_off, layout.timestamp);
                    }
                    Ok(())
                }
                ChunkSource::GuardTable(table) => {
                    // Sorted RVAs, 4 bytes each; the chunk may be longer
                    // (sized before ICF folding), the rest stays 0.
                    if let Some(g) = &layout.guard {
                        let (slots, _) = out.as_chunks_mut::<4>();
                        for (slot, rva) in slots.iter_mut().zip(&g.rvas[table as usize]) {
                            *slot = rva.to_le_bytes();
                        }
                    }
                    Ok(())
                }
                ChunkSource::Common(_) => Ok(()),
            }
        })?;

    sort_exception_table(layout, buf);

    // --- Headers ----------------------------------------------------------------
    write_headers(lk, layout, buf, entry)?;

    // --- PDB signature ------------------------------------------------------------
    let guid = pdb_guid(lk, layout, buf);
    // Last: the checksum covers every other byte of the file.
    if lk.config.release {
        let sum = pe_checksum(buf);
        put_u32(&mut buf[OPT_HDR_RANGE], 64, sum);
    }
    Ok(guid)
}

/// The GUID of the PDB the image points at, or `None` without `/DEBUG`.
fn pdb_guid(lk: &Linker, layout: &Layout, buf: &mut [u8]) -> Option<[u8; 16]> {
    let d = layout.debug_dir.as_ref()?;
    let cv = d.codeview.as_ref()?;
    if !lk.config.brepro {
        return Some(cv.guid);
    }
    // Reproducible build: the GUID is a hash of the image (written with a zero
    // GUID), so identical inputs give identical outputs, yet a changed image
    // gets a new GUID and never matches a stale PDB.
    let guid = crate::pdb::content_guid(buf);
    let off = layout.chunks[layout.debug_chunk].file_off as usize;
    d.patch_guid(&mut buf[off..], guid);
    Some(guid)
}

/// The PE image checksum (`CheckSum` in the optional header), as
/// `CheckSumMappedFile` (imagehlp) computes it:
///
/// 1. add up the file as little-endian 16-bit words, skipping the checksum
///    field itself, folding each carry back into the low 16 bits
///    (one's-complement style);
/// 2. add the file length.
///
/// Windows verifies it only for drivers and some system DLLs.
pub(crate) fn pe_checksum(file: &[u8]) -> u32 {
    // The 4-byte CheckSum field: optional header + 64.
    let skip = OPT_HDR_RANGE.start + 64..OPT_HDR_RANGE.start + 68;
    let (words, rest) = file.as_chunks::<2>();
    let mut sum: u32 = 0;
    for (i, w) in words.iter().enumerate() {
        // `i * 2` < file.len(): no overflow.
        if skip.contains(&(i * 2)) {
            continue;
        }
        // At most 0xFFFF + 0xFFFF before folding: fits in u32.
        sum += u32::from(u16::from_le_bytes(*w));
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    if let [b] = rest {
        sum += u32::from(*b);
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    // The image is < 4 GiB (PE limit); wrapping matches the reference algorithm.
    sum.wrapping_add(file.len() as u32)
}

/// Sorts `.pdata` by function start address.
///
/// `.pdata` is an array of `RUNTIME_FUNCTION { u32 BeginAddress; u32 EndAddress;
/// u32 UnwindInfoAddress; }` (RVAs), one per non-leaf function. When an
/// exception is thrown, Windows finds the entry for the current instruction
/// with a *binary search*, so the array must be sorted. Each object's `.pdata`
/// is sorted on its own, but concatenating objects breaks the global order.
///
/// e.g. without sorting, `throw` in C++ fails to find its handler and the
/// process dies with exception code 0xE06D7363.
///
/// Same approach as lld's `sortExceptionTable` (lld/COFF/Writer.cpp).
/// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
fn sort_exception_table(layout: &Layout, buf: &mut [u8]) {
    let Some(s) = layout.sections.iter().find(|s| s.name == ".pdata") else {
        return;
    };
    sort_pdata(&mut buf[s.file_off as usize..][..s.virtual_size as usize]);
}

/// Sorts a `.pdata` byte array (12-byte `RUNTIME_FUNCTION` entries) by `BeginAddress`.
pub(crate) fn sort_pdata(data: &mut [u8]) {
    const ENTRY: usize = 12;
    // Entries are 12 bytes; ignore a trailing partial entry (should not happen).
    // Round down to whole entries; the result is <= data.len(), so it cannot overflow.
    let (entries, _) = data.as_chunks_mut::<ENTRY>();
    entries.par_sort_unstable_by_key(|e| u32::from_le_bytes([e[0], e[1], e[2], e[3]]));
}

/// Looks up a symbol's RVA by name (for data directories).
fn symbol_rva(lk: &Linker, layout: &Layout, name: &str) -> Option<u32> {
    let id = lk.symtab.find(name)?;
    match layout.global_addr(lk, id) {
        Addr::Rva(r) => Some(r),
        _ => None,
    }
}

/// Translates an RVA to a file offset (only for initialized data).
fn rva_to_file_off(layout: &Layout, rva: u32) -> Option<usize> {
    layout.sections.iter().find_map(|s| {
        let delta = rva.checked_sub(s.rva)?; // `None` if rva is before this section
        // checked: `delta < raw_size` keeps it in the section, but stay explicit.
        (delta < s.raw_size).then(|| (s.file_off as usize).checked_add(delta as usize))?
    })
}

fn write_headers(lk: &Linker, layout: &Layout, buf: &mut [u8], entry: Addr) -> Result<()> {
    let cfg = &lk.config;
    let nsec = layout.sections.len();
    if headers_size(nsec as u32) > layout.headers_size {
        bail!("LINK", Lnk::ImageTooLarge, "too many sections ({nsec})");
    }
    buf[..0x80].copy_from_slice(&dos_header());
    buf[PE_SIG_OFF..COFF_HDR_OFF].copy_from_slice(b"PE\0\0");

    // --- COFF file header (20 bytes at 0x84) ---
    let large_address_aware = cfg.large_address_aware.unwrap_or(true);
    let mut characteristics = file_chars::EXECUTABLE_IMAGE;
    if large_address_aware {
        characteristics |= file_chars::LARGE_ADDRESS_AWARE;
    }
    if cfg.dll {
        characteristics |= file_chars::DLL;
    }
    if cfg.fixed {
        characteristics |= file_chars::RELOCS_STRIPPED;
    }
    let timestamp = layout.timestamp;
    let coff = &mut buf[COFF_HDR_OFF..OPT_HDR_RANGE.start];
    put_u16(coff, 0, lk.machine as u16); // Machine
    put_u16(coff, 2, nsec as u16); // NumberOfSections (<= 96 by spec; checked above)
    put_u32(coff, 4, timestamp); // TimeDateStamp
    put_u32(coff, 8, 0); // PointerToSymbolTable (images have no COFF symbol table)
    put_u32(coff, 12, 0); // NumberOfSymbols
    put_u16(coff, 16, 240); // SizeOfOptionalHeader (PE32+)
    put_u16(coff, 18, characteristics);

    // --- Optional header (PE32+, 240 bytes at 0x98) ---
    let mut size_of_code = 0u32;
    let mut size_of_init = 0u32;
    let mut size_of_uninit = 0u32;
    let mut base_of_code = 0u32;
    for s in &layout.sections {
        // saturating: these are informational totals; the image is < 2 GiB anyway.
        if s.characteristics & IMAGE_SCN_CNT_CODE != 0 {
            if base_of_code == 0 {
                base_of_code = s.rva;
            }
            size_of_code = size_of_code.saturating_add(s.raw_size);
        }
        if s.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA != 0 {
            size_of_init = size_of_init.saturating_add(s.raw_size);
        }
        if s.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            size_of_uninit = size_of_uninit.saturating_add(s.virtual_size);
        }
    }
    let entry_rva = match entry {
        Addr::Rva(r) => r,
        _ => 0,
    };
    let subsystem = cfg.subsystem.unwrap_or(Subsystem::WindowsCui);
    let (sub_major, sub_minor) = cfg.subsystem_version.unwrap_or((6, 0));
    let dynamic_base = cfg.dynamic_base && !cfg.fixed;
    let mut dllc = 0u16;
    if dynamic_base {
        dllc |= dll_chars::DYNAMIC_BASE;
        if cfg.high_entropy_va && large_address_aware {
            dllc |= dll_chars::HIGH_ENTROPY_VA;
        }
    }
    if cfg.nx_compat {
        dllc |= dll_chars::NX_COMPAT;
    }
    if cfg.guard.enabled() {
        dllc |= dll_chars::GUARD_CF;
    }
    if cfg.ts_aware && !cfg.dll {
        dllc |= dll_chars::TERMINAL_SERVER_AWARE;
    }

    let opt = &mut buf[OPT_HDR_RANGE];
    put_u16(opt, 0, PE32PLUS_MAGIC); // Magic: 0x20B = PE32+ (64-bit)
    opt[2] = 14; // MajorLinkerVersion (mimic MSVC 14.x)
    opt[3] = 0; // MinorLinkerVersion
    put_u32(opt, 4, size_of_code); // SizeOfCode
    put_u32(opt, 8, size_of_init); // SizeOfInitializedData
    put_u32(opt, 12, size_of_uninit); // SizeOfUninitializedData
    put_u32(opt, 16, entry_rva); // AddressOfEntryPoint (RVA)
    put_u32(opt, 20, base_of_code); // BaseOfCode
    put_u64(opt, 24, layout.image_base); // ImageBase
    put_u32(opt, 32, SECTION_ALIGN); // SectionAlignment
    put_u32(opt, 36, FILE_ALIGN); // FileAlignment
    put_u16(opt, 40, cfg.os_version.0); // MajorOperatingSystemVersion (/OSVERSION)
    put_u16(opt, 42, cfg.os_version.1); // MinorOperatingSystemVersion
    put_u16(opt, 44, cfg.version.0); // MajorImageVersion (/VERSION)
    put_u16(opt, 46, cfg.version.1); // MinorImageVersion
    put_u16(opt, 48, sub_major); // MajorSubsystemVersion
    put_u16(opt, 50, sub_minor); // MinorSubsystemVersion
    put_u32(opt, 52, 0); // Win32VersionValue (reserved, must be 0)
    put_u32(opt, 56, layout.image_size); // SizeOfImage (multiple of SectionAlignment)
    put_u32(opt, 60, layout.headers_size); // SizeOfHeaders (multiple of FileAlignment)
    put_u32(opt, 64, 0); // CheckSum: filled in at the very end with /RELEASE
    put_u16(opt, 68, subsystem as u16); // Subsystem
    put_u16(opt, 70, dllc); // DllCharacteristics
    put_u64(opt, 72, cfg.stack.0); // SizeOfStackReserve
    put_u64(opt, 80, cfg.stack.1); // SizeOfStackCommit
    put_u64(opt, 88, cfg.heap.0); // SizeOfHeapReserve
    put_u64(opt, 96, cfg.heap.1); // SizeOfHeapCommit
    put_u32(opt, 104, 0); // LoaderFlags (reserved)
    put_u32(opt, 108, dir::COUNT as u32); // NumberOfRvaAndSizes

    // Data directories: (RVA, size) pairs at opt[112..240].
    let mut dirs = [(0u32, 0u32); dir::COUNT];
    if let (Some(ci), Some(t)) = (layout.edata_chunk.get(), &layout.exports) {
        dirs[dir::EXPORT] = (layout.chunks[ci].rva, t.size);
    }
    if let Some(ci) = layout.idata_chunk.get() {
        let rva = layout.chunks[ci].rva;
        let t = &layout.imports;
        // wrapping: in-image offsets (< 2 GiB).
        dirs[dir::IMPORT] = (rva.wrapping_add(t.idt_off), t.idt_size);
        dirs[dir::IAT] = (rva.wrapping_add(t.iat_off), t.iat_size);
    }
    if !layout.delay_chunks[0].is_none() {
        // The descriptors start the read-only delay chunk.
        let rva = layout.chunks[layout.delay_chunks[0]].rva;
        dirs[dir::DELAY_IMPORT] = (rva, layout.imports.delay.dir_size);
    }
    if let (Some(ci), Some(d)) = (layout.debug_chunk.get(), &layout.debug_dir) {
        // Only the 28-byte IMAGE_DEBUG_DIRECTORY entry; the CodeView record follows it.
        dirs[dir::DEBUG] = (layout.chunks[ci].rva, d.directory_size());
    }
    // Resources: the whole `.rsrc` output section, whether built by oxld from
    // `.res` files or taken from objects made by cvtres.exe.
    if let Some(s) = layout.sections.iter().find(|s| s.name == ".rsrc") {
        dirs[dir::RESOURCE] = (s.rva, s.virtual_size);
    }
    if let Some(s) = layout.sections.iter().find(|s| s.name == ".pdata") {
        dirs[dir::EXCEPTION] = (s.rva, s.virtual_size);
    }
    if let Some(s) = layout.sections.iter().find(|s| s.name == ".reloc") {
        dirs[dir::BASERELOC] = (s.rva, s.virtual_size);
    }
    // TLS directory: the CRT defines `_tls_used` (an IMAGE_TLS_DIRECTORY64, 40 bytes).
    if let Some(rva) = symbol_rva(lk, layout, "_tls_used") {
        dirs[dir::TLS] = (rva, 40);
    }
    // Load config: `_load_config_used` from the CRT; its first u32 is its own size.
    if let Some(rva) = symbol_rva(lk, layout, "_load_config_used") {
        let off = rva_to_file_off(layout, rva);
        let size = off
            .and_then(|off| buf.get(off..off.checked_add(4)?))
            .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
        dirs[dir::LOAD_CONFIG] = (rva, size);
        // `/DEPENDENTLOADFLAG`: IMAGE_LOAD_CONFIG_DIRECTORY64.DependentLoadFlags,
        // a u16 at offset 78, present when the structure is at least 80 bytes.
        if let (Some(flags), Some(off)) = (cfg.dependent_load_flag, off)
            && size >= 80
            && let Some(field) = off
                .checked_add(78)
                .and_then(|o| buf.get_mut(o..o.checked_add(2)?))
        {
            field.copy_from_slice(&flags.to_le_bytes());
        }
    }
    // Data directories: 16 x (u32 RVA, u32 size) at the end of the optional header.
    let opt = &mut buf[OPT_HDR_RANGE];
    for (d, (rva, size)) in opt[112..].as_chunks_mut::<8>().0.iter_mut().zip(dirs) {
        put_u32(d, 0, rva);
        put_u32(d, 4, size);
    }

    // --- Section headers (40 bytes each, after the optional header) ---
    // The header area was sized for `nsec` headers (checked above), so `zip`
    // never runs out of slots before running out of sections.
    let (headers, _) = buf[SECTION_HEADERS_OFF..].as_chunks_mut::<40>();
    for (h, s) in headers.iter_mut().zip(&layout.sections) {
        *h = section_header(s);
    }
    Ok(())
}

/// The 40-byte image section header of `s` (also copied into the PDB).
pub(crate) fn section_header(s: &crate::layout::OutputSection) -> [u8; 40] {
    let mut h = [0u8; 40];
    let name = s.name.as_bytes();
    // Image section names are at most 8 bytes (longer names are truncated, like link.exe).
    h[..name.len().min(8)].copy_from_slice(&name[..name.len().min(8)]);
    put_u32(&mut h, 8, s.virtual_size); // VirtualSize
    put_u32(&mut h, 12, s.rva); // VirtualAddress
    put_u32(&mut h, 16, s.raw_size); // SizeOfRawData
    put_u32(&mut h, 20, s.file_off); // PointerToRawData
    // PointerToRelocations, PointerToLinenumbers, NumberOfRelocations,
    // NumberOfLinenumbers: all 0 in images.
    put_u32(&mut h, 36, s.characteristics);
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1_4000_0000;

    fn input(kind: u16, s: u64, p: u64) -> RelocInput {
        RelocInput {
            kind,
            s,
            p,
            image_base: BASE,
            target: Addr::Rva(s.wrapping_sub(BASE) as u32),
            target_section: Some((2, 0x2000)),
            num_sections: 4,
        }
    }

    fn apply(r: &RelocInput, init: &[u8]) -> Result<Vec<u8>, RelocError> {
        let mut place = init.to_vec();
        apply_amd64(r, &mut place).map(|()| place)
    }

    #[test]
    fn addr64_adds_addend() {
        let r = input(amd64::ADDR64, BASE + 0x2010, 0);
        let out = apply(&r, &8u64.to_le_bytes()).unwrap();
        assert_eq!(u64::from_le_bytes(out.try_into().unwrap()), BASE + 0x2018);
    }

    #[test]
    fn addr32nb_is_rva() {
        let r = input(amd64::ADDR32NB, BASE + 0x1234, 0);
        let out = apply(&r, &4u32.to_le_bytes()).unwrap();
        assert_eq!(u32::from_le_bytes(out.try_into().unwrap()), 0x1238);
    }

    #[test]
    fn rel32_call() {
        // call at 0x140001000: E8 <field at 0x140001001>; target 0x140001100.
        let r = input(amd64::REL32, BASE + 0x1100, BASE + 0x1001);
        let out = apply(&r, &[0; 4]).unwrap();
        assert_eq!(i32::from_le_bytes(out.try_into().unwrap()), 0xfb);
        // Backwards jump gives a negative displacement.
        let r = input(amd64::REL32, BASE + 0x1000, BASE + 0x1101);
        let out = apply(&r, &[0; 4]).unwrap();
        assert_eq!(i32::from_le_bytes(out.try_into().unwrap()), -0x105);
    }

    #[test]
    fn rel32_n_accounts_for_trailing_bytes() {
        // e.g. `cmp dword ptr [rip+x], imm8`: 1 byte after the displacement => REL32_1.
        let r = input(amd64::REL32_1, BASE + 0x2000, BASE + 0x1000);
        let out = apply(&r, &[0; 4]).unwrap();
        assert_eq!(
            i32::from_le_bytes(out.try_into().unwrap()),
            0x2000 - 0x1000 - 5
        );
    }

    #[test]
    fn rel32_out_of_range_is_error() {
        let r = input(amd64::REL32, BASE + 0x1_0000_0000, BASE);
        assert!(matches!(
            apply(&r, &[0; 4]),
            Err(RelocError::Rel32OutOfRange(_))
        ));
    }

    #[test]
    fn addr32_requires_low_address() {
        let r = input(amd64::ADDR32, BASE, 0);
        assert!(matches!(
            apply(&r, &[0; 4]),
            Err(RelocError::Addr32OutOfRange(_))
        ));
        let mut r = input(amd64::ADDR32, 0x40_1000, 0);
        r.image_base = 0x40_0000;
        assert_eq!(apply(&r, &[0; 4]).unwrap(), 0x40_1000u32.to_le_bytes());
    }

    #[test]
    fn section_and_secrel() {
        let r = input(amd64::SECTION, BASE + 0x2010, 0);
        assert_eq!(apply(&r, &[0; 2]).unwrap(), 2u16.to_le_bytes());
        let r = input(amd64::SECREL, BASE + 0x2010, 0);
        assert_eq!(
            apply(&r, &4u32.to_le_bytes()).unwrap(),
            0x14u32.to_le_bytes()
        );
        // Absolute symbol => "number of sections + 1".
        let mut r = input(amd64::SECTION, 0, 0);
        r.target = Addr::Abs(0);
        assert_eq!(apply(&r, &[0; 2]).unwrap(), 5u16.to_le_bytes());
    }

    #[test]
    fn unsupported_kind() {
        let r = input(0x99, 0, 0);
        assert_eq!(apply(&r, &[0; 4]), Err(RelocError::Unsupported(0x99)));
    }

    #[test]
    fn base_reloc_blocks() {
        use base_reloc::DIR64;
        assert!(encode_base_relocs(&[]).is_empty());
        let out = encode_base_relocs(&[(0x3010, DIR64), (0x3020, DIR64)]);
        assert_eq!(out, [0x00, 0x30, 0, 0, 12, 0, 0, 0, 0x10, 0xa0, 0x20, 0xa0]);
        // Odd entry count => padded with an ABSOLUTE entry; second page => second block.
        let out = encode_base_relocs(&[(0x3010, DIR64), (0x5008, DIR64)]);
        assert_eq!(
            out,
            [
                0x00, 0x30, 0, 0, 12, 0, 0, 0, 0x10, 0xa0, 0, 0, //
                0x00, 0x50, 0, 0, 12, 0, 0, 0, 0x08, 0xa0, 0, 0,
            ]
        );
    }

    #[test]
    fn pdata_sorted_by_begin_address() {
        let entry = |b: u32| {
            let mut e = [0u8; 12];
            e[..4].copy_from_slice(&b.to_le_bytes());
            e[4..8].copy_from_slice(&(b + 0x10).to_le_bytes());
            e
        };
        let mut data: Vec<u8> = [0x3000, 0x1000, 0x2000]
            .into_iter()
            .flat_map(entry)
            .collect();
        sort_pdata(&mut data);
        let begins: Vec<u32> = data
            .as_chunks::<12>()
            .0
            .iter()
            .map(|e| u32::from_le_bytes(e[..4].try_into().unwrap()))
            .collect();
        assert_eq!(begins, [0x1000, 0x2000, 0x3000]);
    }

    #[test]
    fn dos_stub() {
        let h = dos_header();
        assert_eq!(&h[..2], b"MZ");
        assert_eq!(
            u32::from_le_bytes(h[0x3c..0x40].try_into().unwrap()),
            0x80,
            "e_lfanew"
        );
        assert!(h.windows(10).any(|w| w == b"DOS mode.\r"));
    }
}

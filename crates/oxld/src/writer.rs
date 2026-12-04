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
    PE32_MAGIC, PE32PLUS_MAGIC, Subsystem, base_reloc, dir, dll_chars, file_chars,
};
use rayon::prelude::*;

use crate::arch::{Arch, RelocInput, c_symbol, fill_code, opt_header_size};
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{ChunkId, FileId};
use crate::layout::{Addr, ChunkSource, FILE_ALIGN, Layout, SECTION_ALIGN, headers_size};
use crate::resolve::{Linker, ObjSym};
use crate::{bail, err};

/// Fixed offsets in our header layout (see the module docs).
const PE_SIG_OFF: usize = 0x80;
const COFF_HDR_OFF: usize = 0x84;
/// The optional header starts here; it is 240 bytes for PE32+ and 224 for
/// PE32 ([`opt_header_size`]), and the section headers follow it.
const OPT_HDR_OFF: usize = 0x98;
/// `CheckSum` field: at the same offset in PE32 and PE32+.
const CHECKSUM_OFF: usize = OPT_HDR_OFF + 64;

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
    pub fn apply<A: Arch>(
        &self,
        file: FileId,
        index: u32,
        chunk_rva: u32,
        out: &mut [u8],
    ) -> Result<()> {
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
            let Some(width) = A::reloc_width(r.kind) else {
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
            if let Err(e) = A::apply_reloc(&input, place) {
                bail!(f.name, e.code(), "{e} in section {}", hdr.name);
            }
        }
        Ok(())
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
pub fn build_base_relocs<A: Arch>(lk: &Linker, layout: &Layout) -> Result<Vec<u8>> {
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
                let Some(ty) = A::base_reloc_type(r.kind) else {
                    continue;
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
    if let Some(ci) = layout.thunks_chunk.get() {
        let rva = layout.chunks[ci].rva;
        sites.extend(layout.imports.thunk_base_reloc_sites::<A>(rva));
    }
    if !layout.delay_chunks[1].is_none() {
        let data_rva = layout.chunks[layout.delay_chunks[1]].rva;
        let code_rva = layout.chunks[layout.delay_chunks[2]].rva;
        sites.extend(layout.imports.delay.base_reloc_sites(data_rva, code_rva));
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
pub fn write<A: Arch>(
    lk: &Linker,
    layout: &Layout,
    path: &Path,
    entry: Addr,
) -> Result<Option<[u8; 16]>> {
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

    let result = write_into::<A>(lk, layout, buf, entry);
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

fn write_into<A: Arch>(
    lk: &Linker,
    layout: &Layout,
    buf: &mut [u8],
    entry: Addr,
) -> Result<Option<[u8; 16]>> {
    // --- Section contents (parallel) -----------------------------------------
    // Code sections are padded with a trapping instruction (x64: `int3`), so
    // stray jumps into the gaps stop the program.
    for s in &layout.sections {
        if s.characteristics & IMAGE_SCN_CNT_CODE != 0 && s.raw_size > 0 {
            fill_code::<A>(&mut buf[s.file_off as usize..][..s.raw_size as usize]);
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
                    ctx.apply::<A>(file, index, c.rva, out)
                }
                ChunkSource::ImportTables => {
                    layout.imports.write_idata(lk, out, c.rva);
                    Ok(())
                }
                ChunkSource::Thunks => {
                    let slot = |i| layout.iat_slot_rva(i).unwrap_or(0);
                    layout
                        .imports
                        .write_thunks::<A>(out, c.rva, layout.image_base, slot);
                    Ok(())
                }
                ChunkSource::DelayRdata => {
                    let data_rva = layout.chunks[layout.delay_chunks[1]].rva;
                    let handles_rva = layout.chunks[layout.delay_chunks[4]].rva;
                    layout
                        .imports
                        .delay
                        .write_rdata(lk, out, c.rva, data_rva, handles_rva);
                    Ok(())
                }
                ChunkSource::DelayHandles => {
                    // Set by the helper when it loads the DLL.
                    out.fill(0);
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
                        .find(crate::delayimp::helper(A::MACHINE))
                        .map(|id| layout.global_addr(lk, id));
                    let helper_rva = match helper {
                        Some(Addr::Rva(rva)) => rva,
                        _ => 0,
                    };
                    layout.imports.delay.write_code(
                        out,
                        c.rva,
                        rdata_rva,
                        data_rva,
                        helper_rva,
                        layout.image_base,
                    );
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
                    // Sorted RVAs, each followed by its flag byte if entries
                    // have one; the chunk may be longer (sized for flag bytes,
                    // before ICF folding), the rest stays 0.
                    if let Some(g) = &layout.guard {
                        let slots = out.chunks_exact_mut(g.entry_size);
                        for (slot, &rva) in slots.zip(&g.rvas[table as usize]) {
                            slot[..4].copy_from_slice(&rva.to_le_bytes());
                            if let Some(f) = slot.get_mut(4) {
                                *f = g.flags(table, rva);
                            }
                        }
                    }
                    Ok(())
                }
                ChunkSource::SafeSehTable => {
                    // Sorted handler RVAs, 4 bytes each; like the guard
                    // tables, the chunk may be longer and ends in zeros.
                    if let Some(s) = &layout.safeseh {
                        let (slots, _) = out.as_chunks_mut::<4>();
                        for (slot, rva) in slots.iter_mut().zip(&s.rvas) {
                            *slot = rva.to_le_bytes();
                        }
                    }
                    Ok(())
                }
                ChunkSource::VolatileMetadata => {
                    if let Some(v) = &layout.volatile {
                        v.write(out, c.rva);
                    }
                    Ok(())
                }
                ChunkSource::Common(_) => Ok(()),
            }
        })?;

    sort_exception_table::<A>(layout, buf);

    // --- Headers ----------------------------------------------------------------
    write_headers::<A>(lk, layout, buf, entry)?;

    // --- PDB signature ------------------------------------------------------------
    let guid = pdb_guid(lk, layout, buf);
    // Last: the checksum covers every other byte of the file.
    if lk.config.release {
        let sum = pe_checksum(buf);
        put_u32(buf, CHECKSUM_OFF, sum);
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
    // The 4-byte CheckSum field.
    let skip = CHECKSUM_OFF..CHECKSUM_OFF + 4;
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
fn sort_exception_table<A: Arch>(layout: &Layout, buf: &mut [u8]) {
    let Some(s) = layout.sections.iter().find(|s| s.name == ".pdata") else {
        return;
    };
    A::sort_pdata(&mut buf[s.file_off as usize..][..s.virtual_size as usize]);
}

/// Sorts a `.pdata` byte array (`ENTRY`-byte `RUNTIME_FUNCTION` entries whose
/// first field is the `BeginAddress`) by `BeginAddress`.
pub(crate) fn sort_pdata<const ENTRY: usize>(data: &mut [u8]) {
    // Ignore a trailing partial entry (should not happen).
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

fn write_headers<A: Arch>(lk: &Linker, layout: &Layout, buf: &mut [u8], entry: Addr) -> Result<()> {
    let cfg = &lk.config;
    let nsec = layout.sections.len();
    let opt_size = opt_header_size::<A>();
    if headers_size(nsec as u32, opt_size) > layout.headers_size {
        bail!("LINK", Lnk::ImageTooLarge, "too many sections ({nsec})");
    }
    buf[..0x80].copy_from_slice(&dos_header());
    buf[PE_SIG_OFF..COFF_HDR_OFF].copy_from_slice(b"PE\0\0");

    // --- COFF file header (20 bytes at 0x84) ---
    // 64-bit code handles addresses above 2 GiB; 32-bit code must opt in
    // (`/LARGEADDRESSAWARE`), since it may use the top bit as a flag.
    let pe32 = A::PTR_SIZE == 4;
    let large_address_aware = cfg.large_address_aware.unwrap_or(!pe32);
    let mut characteristics = file_chars::EXECUTABLE_IMAGE;
    if pe32 {
        characteristics |= file_chars::MACHINE_32BIT;
    }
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
    let coff = &mut buf[COFF_HDR_OFF..OPT_HDR_OFF];
    put_u16(coff, 0, A::MACHINE as u16); // Machine
    put_u16(coff, 2, nsec as u16); // NumberOfSections (<= 96 by spec; checked above)
    put_u32(coff, 4, timestamp); // TimeDateStamp
    put_u32(coff, 8, 0); // PointerToSymbolTable (images have no COFF symbol table)
    put_u32(coff, 12, 0); // NumberOfSymbols
    put_u16(coff, 16, opt_size as u16); // SizeOfOptionalHeader (240 or 224)
    put_u16(coff, 18, characteristics);

    // --- Optional header (at 0x98) ---
    let mut size_of_code = 0u32;
    let mut size_of_init = 0u32;
    let mut size_of_uninit = 0u32;
    let mut base_of_code = 0u32;
    let mut base_of_data = 0u32;
    for s in &layout.sections {
        // saturating: these are informational totals; the image is < 2 GiB anyway.
        if s.characteristics & IMAGE_SCN_CNT_CODE != 0 {
            if base_of_code == 0 {
                base_of_code = s.rva;
            }
            size_of_code = size_of_code.saturating_add(s.raw_size);
        }
        if s.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA != 0 {
            if base_of_data == 0 {
                base_of_data = s.rva;
            }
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
        // High-entropy (64-bit) ASLR needs a 64-bit address space.
        if cfg.high_entropy_va && large_address_aware && !pe32 {
            dllc |= dll_chars::HIGH_ENTROPY_VA;
        }
    }
    if cfg.nx_compat {
        dllc |= dll_chars::NX_COMPAT;
    }
    if cfg.guard.enabled() {
        dllc |= dll_chars::GUARD_CF;
    }
    // x86: every object supports SafeSEH, yet there is no handler to list.
    if layout.safeseh.as_ref().is_some_and(|s| s.no_seh) {
        dllc |= dll_chars::NO_SEH;
    }
    if cfg.ts_aware && !cfg.dll {
        dllc |= dll_chars::TERMINAL_SERVER_AWARE;
    }

    let opt = &mut buf[OPT_HDR_OFF..][..opt_size as usize];
    // Magic: 0x20B = PE32+ (64-bit), 0x10B = PE32.
    put_u16(opt, 0, if pe32 { PE32_MAGIC } else { PE32PLUS_MAGIC });
    opt[2] = 14; // MajorLinkerVersion (mimic MSVC 14.x)
    opt[3] = 0; // MinorLinkerVersion
    put_u32(opt, 4, size_of_code); // SizeOfCode
    put_u32(opt, 8, size_of_init); // SizeOfInitializedData
    put_u32(opt, 12, size_of_uninit); // SizeOfUninitializedData
    put_u32(opt, 16, entry_rva); // AddressOfEntryPoint (RVA)
    put_u32(opt, 20, base_of_code); // BaseOfCode
    if pe32 {
        // PE32 splits the 8 bytes PE32+ uses for ImageBase.
        put_u32(opt, 24, base_of_data); // BaseOfData
        put_u32(opt, 28, layout.image_base as u32); // ImageBase (< 4 GiB for PE32)
    } else {
        put_u64(opt, 24, layout.image_base); // ImageBase
    }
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
    // SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve,
    // SizeOfHeapCommit: pointer-sized. Then LoaderFlags (reserved) and
    // NumberOfRvaAndSizes, followed by the data directories.
    let stack = cfg.stack.unwrap_or(crate::config::DEFAULT_STACK_HEAP);
    let heap = cfg.heap.unwrap_or(crate::config::DEFAULT_STACK_HEAP);
    let sizes = [stack.0, stack.1, heap.0, heap.1];
    let dirs_off = if pe32 {
        for (i, v) in sizes.into_iter().enumerate() {
            // `/STACK` and `/HEAP` values fit in 32 bits for a 32-bit image.
            put_u32(opt, 72 + i * 4, v as u32);
        }
        put_u32(opt, 88, 0);
        put_u32(opt, 92, dir::COUNT as u32);
        96
    } else {
        for (i, v) in sizes.into_iter().enumerate() {
            put_u64(opt, 72 + i * 8, v);
        }
        put_u32(opt, 104, 0);
        put_u32(opt, 108, dir::COUNT as u32);
        112
    };

    // Data directories: (RVA, size) pairs at the end of the optional header.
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
    // TLS directory: the CRT defines `_tls_used`, an IMAGE_TLS_DIRECTORY64
    // (40 bytes) or IMAGE_TLS_DIRECTORY32 (24 bytes: four pointers, two u32).
    if let Some(rva) = symbol_rva(lk, layout, &c_symbol(A::MACHINE, "_tls_used")) {
        dirs[dir::TLS] = (rva, if pe32 { 24 } else { 40 });
    }
    // Load config: `_load_config_used` from the CRT; its first u32 is its own size.
    if let Some(rva) = symbol_rva(lk, layout, &c_symbol(A::MACHINE, "_load_config_used")) {
        let off = rva_to_file_off(layout, rva);
        let size = off
            .and_then(|off| buf.get(off..off.checked_add(4)?))
            .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
        // x86: link.exe records 0x40, the size of the original (Windows XP)
        // structure, whatever the structure's own `Size` says; the loader
        // reads the real size from the structure.
        let dir_size = if pe32 { size.min(0x40) } else { size };
        dirs[dir::LOAD_CONFIG] = (rva, dir_size);
        // `/DEPENDENTLOADFLAG`: IMAGE_LOAD_CONFIG_DIRECTORY.DependentLoadFlags,
        // a u16 at offset 78 (64-bit) or 54 (32-bit), present when the
        // structure reaches past it.
        let field_off = if pe32 { 54 } else { 78 };
        if let (Some(flags), Some(off)) = (cfg.dependent_load_flag, off)
            && size >= field_off + 2
            && let Some(field) = off
                .checked_add(field_off as usize)
                .and_then(|o| buf.get_mut(o..o.checked_add(2)?))
        {
            field.copy_from_slice(&flags.to_le_bytes());
        }
    }
    // Data directories: 16 x (u32 RVA, u32 size) at the end of the optional header.
    let opt = &mut buf[OPT_HDR_OFF..][..opt_size as usize];
    for (d, (rva, size)) in opt[dirs_off..].as_chunks_mut::<8>().0.iter_mut().zip(dirs) {
        put_u32(d, 0, rva);
        put_u32(d, 4, size);
    }

    // --- Section headers (40 bytes each, after the optional header) ---
    // The header area was sized for `nsec` headers (checked above), so `zip`
    // never runs out of slots before running out of sections.
    let (headers, _) = buf[OPT_HDR_OFF + opt_size as usize..].as_chunks_mut::<40>();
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
        sort_pdata::<12>(&mut data);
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

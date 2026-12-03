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
use std::time::{SystemTime, UNIX_EPOCH};

use oxld_coff::bytes::{put_u16, put_u32, put_u64};
use oxld_coff::consts::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    PE32PLUS_MAGIC, Subsystem, amd64, base_reloc, dir, dll_chars, file_chars,
};
use rayon::prelude::*;

use crate::error::Result;
use crate::ids::{ChunkId, FileId};
use crate::layout::{Addr, ChunkSource, FILE_ALIGN, Layout, SECTION_ALIGN, headers_size};
use crate::resolve::{Linker, ObjSym};
use crate::{bail, err};

// ---------------------------------------------------------------------------
// Relocation application
// ---------------------------------------------------------------------------

/// Context needed to compute relocated values.
struct RelocCtx<'a> {
    lk: &'a Linker,
    layout: &'a Layout,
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
    fn section_of(&self, rva: u32) -> Option<(u16, u32)> {
        self.layout.sections.iter().enumerate().find_map(|(i, s)| {
            // wrapping_sub: `rva >= s.rva` is checked first, so no underflow.
            (rva >= s.rva && rva.wrapping_sub(s.rva) < s.virtual_size.max(1))
                .then(|| ((i as u16).wrapping_add(1), s.rva))
        })
    }

    /// Patches all relocations of one input section into `out` (the chunk's bytes).
    fn apply(&self, file: FileId, index: u32, chunk_rva: u32, out: &mut [u8]) -> Result<()> {
        let f = &self.lk.files[file];
        let hdr = &f.obj.sections[index as usize];
        let corrupt = |e: oxld_coff::ParseError| err!(f.name, 1107, "invalid or corrupt file: {e}");
        for r in f.obj.relocations(hdr).map_err(corrupt)? {
            let width = match r.kind {
                amd64::ABSOLUTE => continue,
                amd64::ADDR64 => 8,
                amd64::SECTION => 2,
                _ => 4,
            };
            // checked: `r.offset` is file-derived and must lie inside the section.
            let off = r.offset as usize;
            let Some(place) = off.checked_add(width).and_then(|end| out.get_mut(off..end)) else {
                bail!(
                    f.name,
                    1107,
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
                    1107,
                    "relocation refers to invalid symbol index {}",
                    r.symbol_index
                ),
            };
            let s = self.va(target);
            // wrapping: `off` < section size < image size, so this is exact.
            let p = self.va(Addr::Rva(chunk_rva.wrapping_add(r.offset)));

            match r.kind {
                // S + A (64-bit). Two's-complement add, so `wrapping_add`.
                amd64::ADDR64 => {
                    let a = u64::from_le_bytes(place[..8].try_into().unwrap());
                    place.copy_from_slice(&s.wrapping_add(a).to_le_bytes());
                }
                // S + A (32-bit). Valid only if the VA fits in 32 bits (/LARGEADDRESSAWARE:NO
                // with a low /BASE); otherwise link.exe reports LNK2017.
                amd64::ADDR32 => {
                    let a = u32::from_le_bytes(place[..4].try_into().unwrap()) as u64;
                    let v = s.wrapping_add(a);
                    let Ok(v) = u32::try_from(v) else {
                        bail!(
                            f.name,
                            2017,
                            "'ADDR32' relocation to {v:#x} invalid without /LARGEADDRESSAWARE:NO"
                        );
                    };
                    place.copy_from_slice(&v.to_le_bytes());
                }
                // S + A - ImageBase (32-bit RVA). wrapping: RVA arithmetic is modulo 2^32
                // by definition; for absolute targets the result is meaningless but
                // matches link.exe's behavior.
                amd64::ADDR32NB => {
                    let a = u32::from_le_bytes(place[..4].try_into().unwrap());
                    let rva = s.wrapping_sub(self.layout.image_base) as u32;
                    place.copy_from_slice(&rva.wrapping_add(a).to_le_bytes());
                }
                // S + A - (P + 4 + n), must fit in a signed 32-bit displacement.
                amd64::REL32..=amd64::REL32_5 => {
                    let n = (r.kind - amd64::REL32) as i64; // 0..=5, constant range
                    let a = i32::from_le_bytes(place[..4].try_into().unwrap()) as i64;
                    // i128 so that no intermediate can overflow; then range-check.
                    let v = s as i128 - p as i128 - 4 - n as i128 + a as i128;
                    let Ok(v) = i32::try_from(v) else {
                        bail!(
                            f.name,
                            1248,
                            "relocation REL32 out of range ({v:#x}) in section {}",
                            hdr.name
                        );
                    };
                    place.copy_from_slice(&v.to_le_bytes());
                }
                // 1-based output section index of the target (debug info).
                amd64::SECTION => {
                    let idx = match target {
                        Addr::Rva(rva) => self.section_of(rva).map_or(0, |(i, _)| i),
                        // lld/link.exe use "number of sections + 1" for absolute symbols.
                        _ => (self.layout.sections.len() as u16).wrapping_add(1),
                    };
                    place.copy_from_slice(&idx.to_le_bytes());
                }
                // Offset from the start of the target's output section.
                // e.g. thread-local variables are addressed as `TLS block + SECREL(var)`.
                amd64::SECREL => {
                    let a = u32::from_le_bytes(place[..4].try_into().unwrap());
                    let v = match target {
                        Addr::Rva(rva) => match self.section_of(rva) {
                            Some((_, sec_rva)) => rva.wrapping_sub(sec_rva),
                            None => 0,
                        },
                        Addr::Abs(v) => v as u32,
                        Addr::Undefined => 0,
                    };
                    place.copy_from_slice(&v.wrapping_add(a).to_le_bytes());
                }
                k => bail!(
                    f.name,
                    1107,
                    "unsupported x64 relocation type {k:#x} in section {}",
                    hdr.name
                ),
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
            let relocs = f
                .obj
                .relocations(hdr)
                .map_err(|e| err!(f.name, 1107, "invalid or corrupt file: {e}"))?;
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
    sites.par_sort_unstable();

    let mut out = Vec::new();
    let mut i = 0;
    while i < sites.len() {
        let page = sites[i].0 & !0xfff;
        let start = out.len();
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&[0; 4]); // size, patched below
        while i < sites.len() && sites[i].0 & !0xfff == page {
            let (rva, ty) = sites[i];
            out.extend_from_slice(&((ty << 12) | (rva & 0xfff) as u16).to_le_bytes());
            i += 1; // `i < sites.len()` so this cannot overflow
        }
        // Each block must be 4-byte aligned: pad with an ABSOLUTE (no-op) entry.
        if (out.len() - start) % 4 != 0 {
            out.extend_from_slice(&(base_reloc::ABSOLUTE << 12).to_le_bytes());
        }
        // Block sizes are tiny (<= 8 + 2 * 4096 + 2), so `as u32` is exact.
        let size = (out.len() - start) as u32;
        out[start + 4..start + 8].copy_from_slice(&size.to_le_bytes());
    }
    Ok(out)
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
    h[64..64 + code.len()].copy_from_slice(&code);
    h[64 + code.len()..64 + code.len() + msg.len()].copy_from_slice(msg);
    h
}

/// Writes the image to `path`.
pub fn write(lk: &Linker, layout: &Layout, path: &Path, entry: Addr) -> Result<()> {
    let open_err =
        |e: std::io::Error| err!("LINK", 1104, "cannot open file '{}': {e}", path.display());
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
    if result.is_ok() {
        map.flush().map_err(open_err)?;
    } else {
        drop(map);
        drop(file);
        let _ = std::fs::remove_file(path); // like link.exe: no half-written output
    }
    result
}

fn write_into(lk: &Linker, layout: &Layout, buf: &mut [u8], entry: Addr) -> Result<()> {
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
        consumed = c.file_off as usize + c.size as usize; // in-bounds index sum, cannot overflow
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
                    let idata_rva = layout.chunks[layout.idata_chunk].rva;
                    layout.imports.write_thunks(out, c.rva, idata_rva);
                    Ok(())
                }
                ChunkSource::Common(_) => Ok(()),
            }
        })?;

    sort_exception_table(layout, buf);

    // --- Headers ----------------------------------------------------------------
    write_headers(lk, layout, buf, entry)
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
    const ENTRY: usize = 12;
    let Some(s) = layout.sections.iter().find(|s| s.name == ".pdata") else {
        return;
    };
    // Entries are 12 bytes; ignore a trailing partial entry (should not happen).
    let len = (s.virtual_size as usize / ENTRY) * ENTRY;
    let data = &mut buf[s.file_off as usize..][..len];
    let mut entries: Vec<[u8; ENTRY]> = data
        .chunks_exact(ENTRY)
        .map(|c| c.try_into().unwrap())
        .collect();
    entries.par_sort_unstable_by_key(|e| u32::from_le_bytes([e[0], e[1], e[2], e[3]]));
    for (dst, e) in data.chunks_exact_mut(ENTRY).zip(&entries) {
        dst.copy_from_slice(e);
    }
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
        (delta < s.raw_size).then(|| s.file_off as usize + delta as usize)
    })
}

fn write_headers(lk: &Linker, layout: &Layout, buf: &mut [u8], entry: Addr) -> Result<()> {
    let cfg = &lk.config;
    let nsec = layout.sections.len();
    if headers_size(nsec as u32) > layout.headers_size {
        bail!("LINK", 1248, "too many sections ({nsec})");
    }
    buf[..0x80].copy_from_slice(&dos_header());
    buf[0x80..0x84].copy_from_slice(b"PE\0\0");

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
    // Seconds since 1970 as u32 (overflows in 2106). `/Brepro` => 0.
    let timestamp = if cfg.brepro {
        0
    } else {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as u32)
    };
    let coff = &mut buf[0x84..0x98];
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
    if cfg.ts_aware && !cfg.dll {
        dllc |= dll_chars::TERMINAL_SERVER_AWARE;
    }

    let opt = &mut buf[0x98..0x98 + 240];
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
    put_u16(opt, 40, 6); // MajorOperatingSystemVersion
    put_u16(opt, 42, 0); // MinorOperatingSystemVersion
    put_u16(opt, 44, 0); // MajorImageVersion (/VERSION)
    put_u16(opt, 46, 0); // MinorImageVersion
    put_u16(opt, 48, sub_major); // MajorSubsystemVersion
    put_u16(opt, 50, sub_minor); // MinorSubsystemVersion
    put_u32(opt, 52, 0); // Win32VersionValue (reserved, must be 0)
    put_u32(opt, 56, layout.image_size); // SizeOfImage (multiple of SectionAlignment)
    put_u32(opt, 60, layout.headers_size); // SizeOfHeaders (multiple of FileAlignment)
    put_u32(opt, 64, 0); // CheckSum (only verified for drivers; /RELEASE sets it)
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
    if let Some(ci) = layout.idata_chunk.get() {
        let rva = layout.chunks[ci].rva;
        let t = &layout.imports;
        // wrapping: in-image offsets (< 2 GiB).
        dirs[dir::IMPORT] = (rva.wrapping_add(t.idt_off), t.idt_size);
        dirs[dir::IAT] = (rva.wrapping_add(t.iat_off), t.iat_size);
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
        let size = rva_to_file_off(layout, rva)
            .and_then(|off| buf.get(off..off.checked_add(4)?))
            .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
        dirs[dir::LOAD_CONFIG] = (rva, size);
    }
    let opt = &mut buf[0x98..0x98 + 240];
    for (i, (rva, size)) in dirs.iter().enumerate() {
        // `i < 16`: offsets 112..240, constant range.
        let d = &mut opt[112 + i * 8..][..8];
        put_u32(d, 0, *rva);
        put_u32(d, 4, *size);
    }

    // --- Section headers (40 bytes each, after the optional header) ---
    for (i, s) in layout.sections.iter().enumerate() {
        // `i < nsec` and the header area was sized for nsec (checked above).
        let h = &mut buf[0x188 + i * 40..][..40];
        let name = s.name.as_bytes();
        // Image section names are at most 8 bytes (longer names are truncated, like link.exe).
        h[..name.len().min(8)].copy_from_slice(&name[..name.len().min(8)]);
        put_u32(h, 8, s.virtual_size); // VirtualSize
        put_u32(h, 12, s.rva); // VirtualAddress
        put_u32(h, 16, s.raw_size); // SizeOfRawData
        put_u32(h, 20, s.file_off); // PointerToRawData
        put_u32(h, 24, 0); // PointerToRelocations (none in images)
        put_u32(h, 28, 0); // PointerToLinenumbers (deprecated)
        put_u16(h, 32, 0); // NumberOfRelocations
        put_u16(h, 34, 0); // NumberOfLinenumbers
        put_u32(h, 36, s.characteristics);
    }
    Ok(())
}

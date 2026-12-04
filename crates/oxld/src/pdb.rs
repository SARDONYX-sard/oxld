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

use std::path::{Path, PathBuf};

use oxld_coff::consts::IMAGE_SCN_CNT_CODE;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::arch::Arch;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{ChunkId, Idx};
use crate::layout::{Addr, ChunkSource, Layout};
use crate::resolve::Linker;
use crate::symtab::SymKind;
use crate::typemerge::{self, RefKind, TypeMap, TypeStream};
use crate::writer::{RelocCtx, section_header};
use crate::{bail, err};

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

/// Little-endian appends to a growing buffer.
trait Put {
    fn u16(&mut self, v: u16);
    fn u32(&mut self, v: u32);
    /// NUL-terminated string.
    fn cstr(&mut self, s: &[u8]);
    /// Zero-pads to a multiple of 4 (most PDB structures are 4-aligned).
    fn align4(&mut self);
}

impl Put for Vec<u8> {
    fn u16(&mut self, v: u16) {
        self.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.extend_from_slice(&v.to_le_bytes());
    }
    fn cstr(&mut self, s: &[u8]) {
        self.extend_from_slice(s);
        self.push(0);
    }
    fn align4(&mut self) {
        while !self.len().is_multiple_of(4) {
            self.push(0);
        }
    }
}

pub(crate) fn rd16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn rd32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Overwrites a u32 at `off`. Callers only patch offsets inside records they
/// built (so in bounds); out-of-range writes are ignored instead of panicking.
pub(crate) fn wr32(b: &mut [u8], off: usize, v: u32) {
    if let Some(s) = off.checked_add(4).and_then(|e| b.get_mut(off..e)) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

pub(crate) fn wr16(b: &mut [u8], off: usize, v: u16) {
    if let Some(s) = off.checked_add(2).and_then(|e| b.get_mut(off..e)) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// NUL-terminated string starting at `off` (without the NUL; to the end if none).
pub(crate) fn cstr_at(b: &[u8], off: usize) -> &[u8] {
    let s = b.get(off..).unwrap_or_default();
    s.iter().position(|&c| c == 0).map_or(s, |n| &s[..n])
}

/// A length as u32. PDB sizes are 32-bit; anything over 4 GiB cannot be stored.
fn len32(n: usize) -> Result<u32> {
    u32::try_from(n).map_err(|_| err!("LINK", Lnk::PdbWrite, "PDB stream larger than 4 GiB"))
}

// ---------------------------------------------------------------------------
// Hashes
// ---------------------------------------------------------------------------

/// The PDB string hash ("V1", `hashStringV1` in LLVM, `Hasher::lhashPbCb` in
/// Microsoft's reference code). Used by the name tables and symbol hashes, so
/// it must match bit for bit or lookups fail.
///
/// XOR of the little-endian 32-bit words, then of a trailing 16-bit word and
/// byte; then case folding (`| 0x20202020`, so lookups ignore ASCII case) and
/// two shift-XOR mixing steps.
pub(crate) fn hash_v1(s: &[u8]) -> u32 {
    let mut r = 0u32;
    let (words, mut rem) = s.as_chunks::<4>();
    for w in words {
        r ^= u32::from_le_bytes(*w);
    }
    if rem.len() >= 2 {
        r ^= u32::from(u16::from_le_bytes([rem[0], rem[1]]));
        rem = &rem[2..];
    }
    if let [b] = rem {
        r ^= u32::from(*b);
    }
    r |= 0x2020_2020;
    r ^= r >> 11;
    r ^ (r >> 16)
}

/// Random-looking GUID for a normal link (a new one per link, so a stale
/// PDB never matches a new image). Built from std's per-process random hash
/// keys plus the time, to avoid a dependency on an RNG crate.
fn random_guid() -> [u8; 16] {
    use std::hash::{BuildHasher, Hasher};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut g = [0u8; 16];
    for (i, half) in g.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(nanos);
        h.write_u32(std::process::id());
        h.write_usize(i);
        half.copy_from_slice(&h.finish().to_le_bytes());
    }
    as_guid_v4(g)
}

/// GUID of a reproducible (`/Brepro`) image: a 128-bit hash of its bytes.
pub(crate) fn content_guid(image: &[u8]) -> [u8; 16] {
    as_guid_v4(xxhash_rust::xxh3::xxh3_128(image).to_le_bytes())
}

/// Sets the RFC 4122 "version 4 (random)" bits, like any generated GUID.
/// Byte 7 is the high byte of `Data3` (stored little-endian); byte 8 starts `Data4`.
fn as_guid_v4(mut g: [u8; 16]) -> [u8; 16] {
    g[7] = (g[7] & 0x0f) | 0x40;
    g[8] = (g[8] & 0x3f) | 0x80;
    g
}

// ---------------------------------------------------------------------------
// Debug directory in the image
// ---------------------------------------------------------------------------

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
fn expand_alt_path(alt: &str, pdb: &Path, out: &Path) -> String {
    // Split on both separators so Windows paths work on any host (cross links).
    let file = |p: &Path| {
        let s = p.to_string_lossy();
        s.rsplit(['/', '\\']).next().unwrap_or_default().to_string()
    };
    let out_file = file(out);
    let ext = out_file.rsplit_once('.').map_or("", |(_, e)| e);
    alt.replace("%_PDB%", &file(pdb)).replace("%_EXT%", ext)
}

// ---------------------------------------------------------------------------
// MSF container
// ---------------------------------------------------------------------------

/// MSF block size. 4096 is what link.exe/lld use (PDBs up to 4 GiB).
const BLOCK: usize = 4096;
/// `"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"`: the super block magic.
const MSF_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

/// Whether block `b` is reserved for a free block map. Every 4096-block
/// interval starts with: one data block, then FPM1 and FPM2.
fn is_fpm_block(b: u32) -> bool {
    matches!(b % BLOCK as u32, 1 | 2)
}

/// Lays out `streams` in an MSF file and returns the file bytes.
fn write_msf(streams: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut next = 3u32; // 0 = super block, 1/2 = FPM
    let mut alloc = |n: usize| -> Result<Vec<u32>> {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            while is_fpm_block(next) {
                next = next.wrapping_add(1); // bounded by the overflow check below
            }
            v.push(next);
            next = next
                .checked_add(1)
                .ok_or_else(|| err!("LINK", Lnk::PdbWrite, "PDB too large"))?;
        }
        Ok(v)
    };
    let blocks_for = |len: usize| len.div_ceil(BLOCK);

    let stream_blocks: Vec<Vec<u32>> = streams
        .iter()
        .map(|s| alloc(blocks_for(s.len())))
        .collect::<Result<_>>()?;

    // Stream directory: count, sizes, then every stream's block list.
    let mut dir: Vec<u8> = Vec::new();
    dir.u32(len32(streams.len())?);
    for s in streams {
        dir.u32(len32(s.len())?);
    }
    for b in stream_blocks.iter().flatten() {
        dir.u32(*b);
    }
    let dir_blocks = alloc(blocks_for(dir.len()))?;
    // The super block points at one "block map" block listing the directory's
    // blocks: up to 1024 of them = a 4 MiB directory = ~1M blocks of data.
    if dir_blocks.len() > BLOCK / 4 {
        bail!(
            "LINK",
            Lnk::PdbWrite,
            "PDB too large (stream directory over 4 MiB)"
        );
    }
    let map_block = alloc(1)?[0];
    let num_blocks = next;

    let total = (num_blocks as usize)
        .checked_mul(BLOCK)
        .ok_or_else(|| err!("LINK", Lnk::PdbWrite, "PDB too large"))?;
    let mut file = vec![0u8; total];
    let mut put = |blocks: &[u32], data: &[u8]| {
        for (&b, piece) in blocks.iter().zip(data.chunks(BLOCK)) {
            // `b < num_blocks`, so the block lies inside `file`.
            let off = b as usize * BLOCK;
            file[off..off + piece.len()].copy_from_slice(piece);
        }
    };
    for (blocks, s) in stream_blocks.iter().zip(streams) {
        put(blocks, s);
    }
    put(&dir_blocks, &dir);
    let map: Vec<u8> = dir_blocks.iter().flat_map(|b| b.to_le_bytes()).collect();
    put(&[map_block], &map);

    // Free block map: bit i = block i is free. Every block below `num_blocks`
    // is in use (0); bits past the end are marked free (1). FPM1 is stored in
    // block 1 of each interval, as many as needed to hold `num_blocks` bits.
    let bits_per_block = BLOCK * 8;
    let fpm_blocks = (num_blocks as usize).div_ceil(bits_per_block);
    for k in 0..fpm_blocks {
        let off = (k * BLOCK + 1) * BLOCK;
        let first_bit = k * bits_per_block;
        let page = &mut file[off..off + BLOCK];
        for (i, byte) in page.iter_mut().enumerate() {
            for bit in 0..8 {
                if first_bit + i * 8 + bit >= num_blocks as usize {
                    *byte |= 1 << bit;
                }
            }
        }
    }

    // Super block.
    let mut sb: Vec<u8> = MSF_MAGIC.to_vec();
    sb.u32(BLOCK as u32); // BlockSize
    sb.u32(1); // FreeBlockMapBlock: FPM1 is active
    sb.u32(num_blocks);
    sb.u32(len32(dir.len())?); // NumDirectoryBytes
    sb.u32(0); // Unknown
    sb.u32(map_block); // BlockMapAddr
    file[..sb.len()].copy_from_slice(&sb);
    Ok(file)
}

// ---------------------------------------------------------------------------
// String table (/names) and the named stream map
// ---------------------------------------------------------------------------

/// The `/names` stream: every distinct string (mostly source file paths),
/// referenced from elsewhere by byte offset, plus a hash table to find them.
///
/// ```text
/// u32 Signature 0xEFFEEFFE, u32 HashVersion 1, u32 ByteSize
/// strings: "\0" then each string NUL-terminated (offset 0 = "")
/// u32 BucketCount, u32 Buckets[BucketCount] (string offsets; 0 = empty)
/// u32 NameCount
/// ```
#[derive(Default)]
struct NameTable<'a> {
    buf: Vec<u8>,
    map: FxHashMap<&'a [u8], u32>,
    order: Vec<(&'a [u8], u32)>,
}

impl<'a> NameTable<'a> {
    /// Offset of `s`, adding it if new. e.g. first insert of `"a.c"` => 1.
    fn insert(&mut self, s: &'a [u8]) -> Result<u32> {
        if self.buf.is_empty() {
            self.buf.push(0);
        }
        if s.is_empty() {
            return Ok(0);
        }
        if let Some(&o) = self.map.get(s) {
            return Ok(o);
        }
        let o = len32(self.buf.len())?;
        self.buf.cstr(s);
        self.map.insert(s, o);
        self.order.push((s, o));
        Ok(o)
    }

    fn serialize(mut self) -> Result<Vec<u8>> {
        if self.buf.is_empty() {
            self.buf.push(0);
        }
        let n = self.order.len();
        let buckets = bucket_count(n);
        let mut table = vec![0u32; buckets];
        // Linear probing from `hash % buckets`. Lookups do the same, so the
        // insertion order does not matter.
        for &(s, off) in &self.order {
            let h = hash_v1(s) as usize;
            for i in 0..buckets {
                let slot = (h.wrapping_add(i)) % buckets;
                if table[slot] == 0 {
                    table[slot] = off;
                    break;
                }
            }
        }
        let mut v: Vec<u8> = Vec::new();
        v.u32(0xEFFE_EFFE);
        v.u32(1); // HashVersion: hash_v1
        v.u32(len32(self.buf.len())?);
        v.extend_from_slice(&self.buf);
        v.u32(len32(buckets)?);
        for b in table {
            v.u32(b);
        }
        v.u32(len32(n)?);
        Ok(v)
    }
}

/// Hash bucket count for `n` strings, from the table in LLVM's
/// `PDBStringTableBuilder` (which matches Microsoft's): the first entry whose
/// string count is >= `n`. Roughly 2n, so the table stays half empty.
fn bucket_count(n: usize) -> usize {
    const T: &[(usize, usize)] = &[
        (0, 1),
        (1, 2),
        (2, 4),
        (4, 7),
        (6, 11),
        (9, 17),
        (13, 26),
        (20, 40),
        (31, 61),
        (46, 92),
        (70, 139),
        (105, 209),
        (157, 314),
        (236, 472),
        (355, 709),
        (532, 1064),
        (799, 1597),
        (1198, 2396),
        (1798, 3595),
        (2697, 5393),
        (4045, 8090),
        (6068, 12136),
        (9103, 18205),
        (13654, 27308),
        (20482, 40963),
        (30723, 61445),
        (46084, 92168),
        (69127, 138253),
        (103690, 207380),
        (155536, 311071),
        (233304, 466607),
        (349956, 699911),
        (524934, 1049867),
        (787401, 1574801),
        (1181101, 2362202),
        (1771652, 3543304),
        (2657479, 5314957),
        (3986218, 7972436),
        (5979328, 11958655),
        (8968992, 17937983),
        (13453488, 26906975),
        (20180232, 40360463),
        (30270348, 60540695),
        (45405522, 90811043),
        (68108283, 136216565),
        (102162424, 204324848),
        (153243637, 306487273),
        (229865455, 459730910),
        (344798183, 689596366),
        (517197275, 1034394550),
        (775795913, 1551591826),
        (1163693870, 2327387740),
    ];
    let i = T.partition_point(|&(k, _)| k < n);
    T.get(i).map_or(usize::MAX / 2, |&(_, b)| b)
}

/// The named stream map in the PDB info stream: stream name -> stream index,
/// e.g. `"/names"` -> 6. Serialized as LLVM's/Microsoft's closed hash table:
///
/// ```text
/// u32 StringBytes, names (NUL-terminated)
/// u32 Size, u32 Capacity
/// present bit vector: u32 word count, words      (bit i = bucket i used)
/// deleted bit vector: u32 word count, words      (always empty here)
/// (u32 key = name offset, u32 value = stream index) per used bucket
/// ```
///
/// Capacity starts at 1 and grows to `2 * maxLoad` once `size >= maxLoad`
/// (`maxLoad = capacity * 2 / 3 + 1`), rehashing in bucket order; the bucket
/// is `(u16)hash_v1(name) % capacity` with linear probing.
fn named_stream_map(names: &[(&str, u32)]) -> Vec<u8> {
    let mut strings: Vec<u8> = Vec::new();
    let mut table: Vec<Option<(u32, u32)>> = vec![None; 1];
    let hash = |strings: &[u8], key: u32| u32::from(hash_v1(cstr_at(strings, key as usize)) as u16);
    let insert = |table: &mut Vec<Option<(u32, u32)>>, strings: &[u8], key: u32, val: u32| {
        let cap = table.len();
        let mut i = hash(strings, key) as usize % cap;
        while table[i].is_some() {
            i = (i + 1) % cap;
        }
        table[i] = Some((key, val));
    };
    let mut size = 0usize;
    for &(name, stream) in names {
        let key = strings.len() as u32; // a few short names
        strings.cstr(name.as_bytes());
        insert(&mut table, &strings, key, stream);
        size += 1;
        let max_load = table.len() * 2 / 3 + 1;
        if size >= max_load {
            let old = std::mem::replace(&mut table, vec![None; max_load * 2]);
            for (k, v) in old.into_iter().flatten() {
                insert(&mut table, &strings, k, v);
            }
        }
    }
    let mut v: Vec<u8> = Vec::new();
    v.u32(strings.len() as u32);
    v.extend_from_slice(&strings);
    v.u32(size as u32);
    v.u32(table.len() as u32);
    // Present bit vector: only as many words as needed for the last set bit.
    let last = table.iter().rposition(Option::is_some).map_or(0, |i| i + 1);
    let words = last.div_ceil(32);
    v.u32(words as u32);
    for w in 0..words {
        let mut word = 0u32;
        for b in 0..32 {
            if table.get(w * 32 + b).is_some_and(Option::is_some) {
                word |= 1 << b;
            }
        }
        v.u32(word);
    }
    v.u32(0); // deleted bit vector: no words
    for (k, val) in table.iter().flatten() {
        v.u32(*k);
        v.u32(*val);
    }
    v
}

/// PDB info stream (stream 1): identifies the PDB and lists named streams.
///
/// ```text
/// u32 Version 20000404 (VC70), u32 Signature (a timestamp), u32 Age, GUID[16]
/// named stream map, u32 0 ("niMac", unused)
/// u32 feature signatures: 20140508 (VC140) = the IPI stream is in use
/// ```
fn info_stream(
    signature: u32,
    age: u32,
    guid: [u8; 16],
    named: &[(&str, u32)],
    has_ipi: bool,
) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    v.u32(20000404);
    v.u32(signature);
    v.u32(age);
    v.extend_from_slice(&guid);
    v.extend(named_stream_map(named));
    v.u32(0);
    if has_ipi {
        v.u32(20140508);
    }
    v
}

// ---------------------------------------------------------------------------
// CodeView symbol records
// ---------------------------------------------------------------------------

/// CodeView symbol record kinds (`SYM_ENUM_e` in `cvinfo.h`).
///
/// A record is `u16 RecordLen` (bytes after this field), `u16 Kind`, then
/// kind-specific fields. Offsets in comments below count from after the
/// 4-byte prefix.
#[allow(
    dead_code,
    reason = "a reference table; not every kind is used by name"
)]
mod sym {
    pub const S_COMPILE: u16 = 0x0001;
    pub const S_END: u16 = 0x0006;
    pub const S_SKIP: u16 = 0x0007;
    pub const S_FRAMEPROC: u16 = 0x1012;
    pub const S_ANNOTATION: u16 = 0x1019;
    pub const S_OBJNAME: u16 = 0x1101;
    pub const S_THUNK32: u16 = 0x1102;
    pub const S_BLOCK32: u16 = 0x1103;
    pub const S_LABEL32: u16 = 0x1105;
    pub const S_REGISTER: u16 = 0x1106;
    pub const S_CONSTANT: u16 = 0x1107;
    pub const S_UDT: u16 = 0x1108;
    pub const S_BPREL32: u16 = 0x110b;
    pub const S_LDATA32: u16 = 0x110c;
    pub const S_GDATA32: u16 = 0x110d;
    pub const S_PUB32: u16 = 0x110e;
    pub const S_LPROC32: u16 = 0x110f;
    pub const S_GPROC32: u16 = 0x1110;
    pub const S_REGREL32: u16 = 0x1111;
    pub const S_LTHREAD32: u16 = 0x1112;
    pub const S_GTHREAD32: u16 = 0x1113;
    pub const S_COMPILE2: u16 = 0x1116;
    pub const S_UNAMESPACE: u16 = 0x1124;
    pub const S_PROCREF: u16 = 0x1125;
    pub const S_LPROCREF: u16 = 0x1127;
    pub const S_TRAMPOLINE: u16 = 0x112c;
    pub const S_SEPCODE: u16 = 0x1132;
    pub const S_SECTION: u16 = 0x1136;
    pub const S_COFFGROUP: u16 = 0x1137;
    pub const S_EXPORT: u16 = 0x1138;
    pub const S_CALLSITEINFO: u16 = 0x1139;
    pub const S_FRAMECOOKIE: u16 = 0x113a;
    pub const S_COMPILE3: u16 = 0x113c;
    pub const S_ENVBLOCK: u16 = 0x113d;
    pub const S_LOCAL: u16 = 0x113e;
    pub const S_DEFRANGE: u16 = 0x113f;
    pub const S_DEFRANGE_SUBFIELD: u16 = 0x1140;
    pub const S_DEFRANGE_REGISTER: u16 = 0x1141;
    pub const S_DEFRANGE_FRAMEPOINTER_REL: u16 = 0x1142;
    pub const S_DEFRANGE_SUBFIELD_REGISTER: u16 = 0x1143;
    pub const S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE: u16 = 0x1144;
    pub const S_DEFRANGE_REGISTER_REL: u16 = 0x1145;
    pub const S_LPROC32_ID: u16 = 0x1146;
    pub const S_GPROC32_ID: u16 = 0x1147;
    pub const S_BUILDINFO: u16 = 0x114c;
    pub const S_INLINESITE: u16 = 0x114d;
    pub const S_INLINESITE_END: u16 = 0x114e;
    pub const S_PROC_ID_END: u16 = 0x114f;
    pub const S_FILESTATIC: u16 = 0x1153;
    pub const S_LPROC32_DPC: u16 = 0x1155;
    pub const S_LPROC32_DPC_ID: u16 = 0x1156;
    pub const S_ARMSWITCHTABLE: u16 = 0x1159;
    pub const S_CALLEES: u16 = 0x115a;
    pub const S_CALLERS: u16 = 0x115b;
    pub const S_INLINESITE2: u16 = 0x115d;
    pub const S_HEAPALLOCSITE: u16 = 0x115e;
    pub const S_INLINEES: u16 = 0x1168;
    pub const S_REGREL32_INDIR: u16 = 0x1171;
    pub const S_DEFRANGE_REGISTER_REL_INDIR: u16 = 0x1177;
    pub const S_ASSOCIATION: u16 = 0x117c;
}
use sym::*;

/// Records that open a scope, closed by a matching `S_END`-like record.
/// Their first two fields are `u32 pParent` and `u32 pEnd` (module stream
/// offsets the linker fills in).
fn opens_scope(kind: u16) -> bool {
    matches!(
        kind,
        S_GPROC32
            | S_LPROC32
            | S_GPROC32_ID
            | S_LPROC32_ID
            | S_LPROC32_DPC
            | S_LPROC32_DPC_ID
            | S_BLOCK32
            | S_SEPCODE
            | S_THUNK32
            | S_INLINESITE
            | S_INLINESITE2
    )
}

fn closes_scope(kind: u16) -> bool {
    matches!(kind, S_END | S_PROC_ID_END | S_INLINESITE_END)
}

/// Appends the positions (offsets in the record body, after the 4-byte
/// prefix) of the type indices in a symbol record, and which stream they
/// point into. Returns `false` for kinds whose layout is unknown (they must
/// not be passed through, as they might hold type indices that would be wrong).
///
/// Positions are those of LLVM's `discoverTypeIndicesInSymbol`.
fn symbol_type_refs(kind: u16, body: &[u8], out: &mut Vec<(usize, RefKind)>) -> bool {
    use RefKind::{Id, Type};
    match kind {
        // Function type after pParent, pEnd, pNext, CodeSize, DbgStart, DbgEnd.
        S_GPROC32 | S_LPROC32 | S_LPROC32_DPC => out.push((24, Type)),
        // The `*_ID` forms hold a function ID (IPI) there instead.
        S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC_ID => out.push((24, Id)),
        // Type first: e.g. S_GDATA32 = Type, Offset, Segment, Name.
        S_UDT | S_GDATA32 | S_LDATA32 | S_GTHREAD32 | S_LTHREAD32 | S_FILESTATIC | S_LOCAL
        | S_REGISTER | S_CONSTANT => out.push((0, Type)),
        // Build info: an `LF_BUILDINFO` ID (compiler, flags, source file).
        S_BUILDINFO => out.push((0, Id)),
        // Offset, then Type.
        S_BPREL32 | S_REGREL32 | S_REGREL32_INDIR => out.push((4, Type)),
        // Offset u32, Section u16, pad/len u16, then Type.
        S_CALLSITEINFO | S_HEAPALLOCSITE => out.push((8, Type)),
        // pParent, pEnd, then the inlined function's ID.
        S_INLINESITE | S_INLINESITE2 => out.push((8, Id)),
        // u32 Count, then Count function IDs.
        S_CALLERS | S_CALLEES | S_INLINEES => {
            let n = rd32(body, 0).unwrap_or(0) as usize;
            for i in 0..n.min(body.len() / 4) {
                out.push((4usize.wrapping_add(i.wrapping_mul(4)), Id));
            }
        }
        // No type references.
        S_COMPILE
        | S_SKIP
        | S_END
        | S_SEPCODE
        | S_INLINESITE_END
        | S_PROC_ID_END
        | S_THUNK32
        | S_TRAMPOLINE
        | S_SECTION
        | S_COFFGROUP
        | S_EXPORT
        | S_ENVBLOCK
        | S_DEFRANGE
        | S_DEFRANGE_SUBFIELD
        | S_DEFRANGE_REGISTER
        | S_DEFRANGE_FRAMEPOINTER_REL
        | S_DEFRANGE_SUBFIELD_REGISTER
        | S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE
        | S_DEFRANGE_REGISTER_REL
        | S_DEFRANGE_REGISTER_REL_INDIR
        | S_BLOCK32
        | S_LABEL32
        | S_OBJNAME
        | S_COMPILE2
        | S_COMPILE3
        | S_FRAMEPROC
        | S_FRAMECOOKIE
        | S_UNAMESPACE
        | S_ANNOTATION
        | S_ARMSWITCHTABLE
        | S_ASSOCIATION
        | S_PUB32
        | S_PROCREF
        | S_LPROCREF => {}
        _ => return false,
    }
    true
}

/// Name of a record that goes to the globals stream (for its hash).
fn global_name(rec: &[u8]) -> &[u8] {
    let kind = rd16(rec, 2).unwrap_or(0);
    let off = match kind {
        // ProcRef: SumName u32, SymOffset u32, Module u16, Name.
        S_PROCREF | S_LPROCREF => 14,
        // Data: Type u32, Offset u32, Segment u16, Name.
        S_GDATA32 | S_LDATA32 | S_GTHREAD32 | S_LTHREAD32 => 14,
        // UDT: Type u32, Name.
        S_UDT => 8,
        // Constant: Type u32, Value (numeric leaf), Name.
        S_CONSTANT => {
            8usize.saturating_add(typemerge::numeric_len(rec.get(8..).unwrap_or_default()))
        }
        _ => return &[],
    };
    cstr_at(rec, off)
}

/// Pads a record to 4 bytes and fixes its length field.
fn finish_record(r: &mut Vec<u8>) {
    r.align4();
    let len = r.len().saturating_sub(2) as u16; // records are < 64 KiB by format
    wr16(r, 0, len);
}

// ---------------------------------------------------------------------------
// Modules
// ---------------------------------------------------------------------------

/// `.debug$S` subsection kinds (`DEBUG_S_SUBSECTION_TYPE`).
const DEBUG_S_SYMBOLS: u32 = 0xF1;
const DEBUG_S_LINES: u32 = 0xF2;
const DEBUG_S_STRINGTABLE: u32 = 0xF3;
const DEBUG_S_FILECHKSMS: u32 = 0xF4;
const DEBUG_S_INLINEELINES: u32 = 0xF6;
/// High bit set: the linker must ignore the subsection.
const DEBUG_S_IGNORE: u32 = 0x8000_0000;
/// First u32 of `.debug$S` and of a module stream: CodeView C13 format.
const CV_SIGNATURE_C13: u32 = 4;

/// One section's contribution to the image, for the DBI stream (lets
/// debuggers map an address to the module that produced it).
#[derive(Debug, Clone, Copy, Default)]
struct SectionContrib {
    /// 1-based output section index.
    isect: u16,
    /// Offset in the output section.
    off: u32,
    size: u32,
    characteristics: u32,
    /// Module index.
    imod: u16,
}

impl SectionContrib {
    /// 28 bytes: ISect u16, pad u16, Off i32, Size i32, Characteristics u32,
    /// Imod u16, pad u16, DataCrc u32, RelocCrc u32.
    fn write(&self, v: &mut Vec<u8>) {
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
struct Module {
    /// Module name, e.g. `C:\src\a.obj`, or `b.obj` for an archive member.
    name: String,
    /// Object file, e.g. `C:\src\a.obj`, or the archive `C:\lib\x.lib`.
    obj_name: String,
    /// `u32 4`, symbol records (`sym_bytes` bytes incl. the 4), then C13
    /// subsections (`c13_bytes`), then `u32 0` (global refs size).
    stream: Vec<u8>,
    sym_bytes: u32,
    c13_bytes: u32,
    /// Places in `stream` holding a /names offset, and the string to put there.
    name_fixups: Vec<(usize, &'static [u8])>,
    /// Source files (from the checksums subsection), in order.
    files: Vec<&'static [u8]>,
    /// Records for the globals stream, concatenated.
    globals: Vec<u8>,
    /// First live section of the object (the module's "home" contribution).
    first_contrib: SectionContrib,
}

/// Splits a display name like `x.lib(b.obj)` into (module, object file).
fn module_names(display: &str) -> (String, String) {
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

/// Builder state while converting one module's `.debug$S` sections.
struct ModuleBuilder<'a> {
    modi: u16,
    /// The module's string table subsection (file names, `S_FILESTATIC` names).
    strtab: &'static [u8],
    syms: Vec<u8>,
    c13: Vec<u8>,
    sym_fixups: Vec<(usize, &'static [u8])>,
    c13_fixups: Vec<(usize, &'static [u8])>,
    files: Vec<&'static [u8]>,
    globals: Vec<u8>,
    /// Stream offsets of open scope records.
    scopes: Vec<usize>,
    /// > 0 while skipping an inline site and everything nested in it.
    skip_depth: u32,
    /// The object's type map, if its types were merged.
    types: Option<&'a TypeMap>,
    /// The merged IPI stream (to turn function IDs into function types).
    ipi: &'a TypeStream,
    /// Scratch list of type index positions.
    refs: Vec<(usize, RefKind)>,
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
    fn add_symbols(&mut self, data: &[u8], strtab: &'static [u8]) {
        let mut off = 0usize;
        while let (Some(len), Some(kind)) = (rd16(data, off), rd16(data, off.wrapping_add(2))) {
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
            if self.types.is_none() && matches!(kind, S_INLINESITE | S_INLINESITE2) {
                self.skip_depth = 1;
                continue;
            }
            let id_kind = kind;

            // The `*_ID` forms reference IPI function IDs; the PDB uses the
            // plain forms (as lld and link.exe do).
            let kind = match kind {
                S_GPROC32_ID => S_GPROC32,
                S_LPROC32_ID => S_LPROC32,
                S_LPROC32_DPC_ID => S_LPROC32_DPC,
                S_PROC_ID_END => S_END,
                k => k,
            };
            let mut r = rec.to_vec();
            wr16(&mut r, 2, kind);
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
            if matches!(id_kind, S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC_ID) {
                // The plain form holds the function's *type*: take it from the
                // LF_FUNC_ID / LF_MFUNC_ID record (u32 at body+4 in both).
                let id = rd32(&r, 28).unwrap_or(0);
                let ty = self
                    .ipi
                    .record(id)
                    .filter(|f| {
                        matches!(
                            rd16(f, 2),
                            Some(typemerge::leaf::LF_FUNC_ID | typemerge::leaf::LF_MFUNC_ID)
                        )
                    })
                    .and_then(|f| rd32(f, 8))
                    .unwrap_or(0);
                wr32(&mut r, 28, ty);
            }
            let depth = self.scopes.len();
            match kind {
                // Global-only records: not in the module stream.
                S_GDATA32 | S_GTHREAD32 | S_PROCREF | S_LPROCREF if known => {
                    self.globals.extend_from_slice(&r);
                    continue;
                }
                // File-scope typedefs and constants: globals only (useless
                // without merged types).
                S_UDT | S_CONSTANT if depth == 0 => {
                    if self.types.is_some() {
                        self.globals.extend_from_slice(&r);
                    }
                    continue;
                }
                _ => {}
            }
            if !known {
                wr16(&mut r, 2, S_SKIP);
            }
            let pos = self.syms.len();
            if kind == S_FILESTATIC {
                // ModFilenameOffset (offset in the module string table) at body+4.
                let name = cstr_at(strtab, rd32(&r, 8).unwrap_or(0) as usize);
                self.sym_fixups.push((pos.wrapping_add(8), name));
            }
            if opens_scope(kind) {
                let parent = self.scopes.last().copied().unwrap_or(0);
                wr32(&mut r, 4, parent as u32); // pParent
                wr32(&mut r, 8, 0); // pEnd, patched at the matching S_END
                if matches!(kind, S_GPROC32 | S_LPROC32 | S_LPROC32_DPC) {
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
                    S_LDATA32 | S_LTHREAD32 => self.globals.extend_from_slice(&r),
                    // Functions: a reference (module + offset) in the globals.
                    S_GPROC32 | S_LPROC32 => {
                        let mut g: Vec<u8> = Vec::new();
                        g.u16(0);
                        g.u16(if kind == S_GPROC32 {
                            S_PROCREF
                        } else {
                            S_LPROCREF
                        });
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
    fn push_subsection(&mut self, kind: u32, data: &[u8]) -> usize {
        self.c13.u32(kind);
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
        self.push_subsection(DEBUG_S_INLINEELINES, &v);
    }

    /// Copies a file checksums subsection, recording each file name so its
    /// offset can be replaced by the /names offset. Entries keep their
    /// positions, so line tables referring to them stay valid:
    /// `u32 FileNameOffset, u8 ChecksumSize, u8 Kind, bytes, pad to 4`.
    fn add_checksums(&mut self, data: &[u8], strtab: &'static [u8]) {
        let start = self.push_subsection(DEBUG_S_FILECHKSMS, data);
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
fn build_module<A: Arch>(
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
    let mut subsections: Vec<(u32, Vec<u8>)> = Vec::new();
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
            if kind & DEBUG_S_IGNORE == 0 {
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
            DEBUG_S_SYMBOLS => b.add_symbols(body, b.strtab),
            DEBUG_S_LINES => {
                b.push_subsection(DEBUG_S_LINES, body);
            }
            DEBUG_S_FILECHKSMS => b.add_checksums(body, b.strtab),
            DEBUG_S_INLINEELINES if b.types.is_some() => b.add_inlinee_lines(body),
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

/// The data of the string table subsection of a raw `.debug$S` section.
fn find_string_table(data: &'static [u8]) -> Option<&'static [u8]> {
    if rd32(data, 0) != Some(CV_SIGNATURE_C13) {
        return None;
    }
    let mut off = 4usize;
    while let (Some(kind), Some(len)) = (rd32(data, off), rd32(data, off.wrapping_add(4))) {
        let start = off.wrapping_add(8);
        let body = data.get(start..start.checked_add(len as usize)?)?;
        if kind == DEBUG_S_STRINGTABLE {
            return Some(body);
        }
        off = start.wrapping_add(len as usize).wrapping_add(3) & !3;
    }
    None
}

/// Section contribution of a chunk.
fn contrib_of(layout: &Layout, chunk: ChunkId, characteristics: u32, imod: u16) -> SectionContrib {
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
fn linker_module(layout: &Layout, pdb_path: &Path) -> Module {
    let mut s: Vec<u8> = CV_SIGNATURE_C13.to_le_bytes().to_vec();
    let rec = |s: &mut Vec<u8>, kind: u16, body: &[u8]| {
        let mut r: Vec<u8> = Vec::new();
        r.u16(0);
        r.u16(kind);
        r.extend_from_slice(body);
        finish_record(&mut r);
        s.extend_from_slice(&r);
    };
    // S_OBJNAME: u32 Signature, Name.
    let mut b: Vec<u8> = Vec::new();
    b.u32(0);
    b.cstr(b"* Linker *");
    rec(&mut s, S_OBJNAME, &b);
    // S_COMPILE3: Flags (language 7 = linker), Machine 0xD0 (x64),
    // front-end version (4 x u16), back-end version (4 x u16), tool name.
    let mut b: Vec<u8> = Vec::new();
    b.u32(7);
    b.u16(0xD0);
    for v in [0u16, 0, 0, 0, 14, 10, 25019, 0] {
        b.u16(v);
    }
    b.cstr(concat!("oxld ", env!("CARGO_PKG_VERSION")).as_bytes());
    rec(&mut s, S_COMPILE3, &b);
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
    rec(&mut s, S_ENVBLOCK, &b);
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
        rec(&mut s, S_SECTION, &b);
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

// ---------------------------------------------------------------------------
// Publics and globals (GSI)
// ---------------------------------------------------------------------------

/// Number of hash buckets of a GSI hash table (`IPHR_HASH`).
const IPHR_HASH: usize = 4096;

/// GSI order within a bucket (`caseInsensitiveComparePchPchCchCch`): shorter
/// names first, then case-insensitive for ASCII (byte order otherwise).
fn gsi_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| {
        if a.is_ascii() && b.is_ascii() {
            let l = |c: &u8| c.to_ascii_lowercase();
            a.iter().map(l).cmp(b.iter().map(l))
        } else {
            a.cmp(b)
        }
    })
}

/// A GSI hash table over symbol records (`name`, offset in the symbol
/// record stream):
///
/// ```text
/// u32 VerSignature 0xFFFFFFFF, u32 VerHdr 0xEFFE0000 + 19990810,
/// u32 HrSize (records * 8), u32 NumBuckets (bytes of bitmap + buckets)
/// hash records: (u32 Off = record offset + 1, u32 CRef = 1), grouped by bucket
/// bitmap: 4096 + 1 bits (129 words), bit = bucket not empty
/// u32 per non-empty bucket: index of its first record * 12
/// ```
///
/// The bucket of a name is `hash_v1(name) % 4096`.
fn gsi_hash(entries: &[(&[u8], u32)]) -> Vec<u8> {
    let mut order: Vec<(usize, usize)> = entries
        .par_iter()
        .enumerate()
        .map(|(i, (name, _))| (hash_v1(name) as usize % IPHR_HASH, i))
        .collect();
    order.par_sort_unstable_by(|&(ba, ia), &(bb, ib)| {
        ba.cmp(&bb)
            .then_with(|| gsi_cmp(entries[ia].0, entries[ib].0))
            .then_with(|| entries[ia].1.cmp(&entries[ib].1))
    });
    let mut bucket_start = vec![u32::MAX; IPHR_HASH];
    for (pos, &(b, _)) in order.iter().enumerate().rev() {
        bucket_start[b] = pos as u32; // record count is far below 2^32
    }
    let words = (IPHR_HASH + 32) / 32;
    let mut bitmap = vec![0u32; words];
    let mut starts: Vec<u32> = Vec::new();
    for (b, &s) in bucket_start.iter().enumerate() {
        if s != u32::MAX {
            bitmap[b / 32] |= 1 << (b % 32);
            // "Offset" of the chain if records were 12 bytes (a 32-bit
            // in-memory struct of the reference implementation).
            starts.push(s.wrapping_mul(12));
        }
    }
    let mut v: Vec<u8> = Vec::new();
    v.u32(0xFFFF_FFFF);
    v.u32(0xEFFE_0000u32.wrapping_add(19990810));
    v.u32((order.len() as u32).wrapping_mul(8));
    v.u32(((words + starts.len()) as u32).wrapping_mul(4));
    for &(_, i) in &order {
        v.u32(entries[i].1.wrapping_add(1));
        v.u32(1);
    }
    for w in bitmap {
        v.u32(w);
    }
    for s in starts {
        v.u32(s);
    }
    v
}

/// A public symbol: an external name with its address (what `dumpbin
/// /symbols` calls "External"), so debuggers can name any function even
/// without full debug info.
struct Public {
    name: &'static str,
    /// 2 = function.
    flags: u32,
    segment: u16,
    offset: u32,
}

fn collect_publics(lk: &Linker, layout: &Layout) -> Vec<Public> {
    let mut v: Vec<Public> = lk
        .symtab
        .syms
        .indices()
        .filter_map(|id| {
            let sym = lk.symtab.get(id);
            // A weak alias (e.g. `??_E` vector deleting destructor -> `??_G`
            // scalar one) is listed under its own name, at its target.
            let target = lk.symtab.get(lk.symtab.resolve_alias(id));
            let flags = match target.kind {
                SymKind::Defined { file, section, .. } => {
                    let s = section
                        .to_index()
                        .and_then(|i| lk.files[file].sections.get(i))?;
                    if s.characteristics & IMAGE_SCN_CNT_CODE != 0 {
                        2
                    } else {
                        0
                    }
                }
                SymKind::Thunk(_) => 2,
                SymKind::Common { .. } | SymKind::Import(_) => 0,
                // Absolute: the linker's own (e.g. `__guard_flags`) and
                // objects' (e.g. `__AbsoluteZero`), like link.exe.
                SymKind::Absolute { .. } => 0,
                _ => return None,
            };
            let rva = match layout.global_addr(lk, id) {
                Addr::Rva(rva) => rva,
                // Absolute: in the section map's last ("absolute") entry,
                // e.g. `__guard_flags` = 0x100 -> segment n+1, offset 0x100.
                Addr::Abs(value) => {
                    return Some(Public {
                        name: sym.name,
                        flags: 0,
                        // Fewer than 96 sections (PE limit), so n+1 fits.
                        segment: (layout.sections.len() as u16).wrapping_add(1),
                        // Truncation intended: CodeView offsets are 32-bit.
                        offset: value as u32,
                    });
                }
                _ => return None,
            };
            let (segment, sec_rva) = layout.section_of(rva)?;
            Some(Public {
                name: sym.name,
                flags,
                segment,
                // The section contains `rva`.
                offset: rva.wrapping_sub(sec_rva),
            })
        })
        .filter(|p| !p.name.is_empty())
        .collect();
    // The import tables' own names (they are built by the linker here, not
    // taken from the import libraries' objects that define them for link.exe).
    if !layout.idata_chunk.is_none() {
        let base = layout.chunks[layout.idata_chunk].rva;
        for (name, off) in layout.imports.table_symbols() {
            // Both terms are < image size (< 2 GiB): no overflow.
            if let Some((segment, sec_rva)) = layout.section_of(base.wrapping_add(off)) {
                v.push(Public {
                    name: crate::symtab::leak(name),
                    flags: 0,
                    segment,
                    offset: base.wrapping_add(off).wrapping_sub(sec_rva),
                });
            }
        }
    }
    v.par_sort_unstable_by(|a, b| {
        a.name
            .cmp(b.name)
            .then(a.segment.cmp(&b.segment))
            .then(a.offset.cmp(&b.offset))
    });
    v
}

/// `S_PUB32`: u32 Flags, u32 Offset, u16 Segment, Name.
fn public_record(p: &Public) -> Vec<u8> {
    let mut r: Vec<u8> = Vec::new();
    r.u16(0);
    r.u16(S_PUB32);
    r.u32(p.flags);
    r.u32(p.offset);
    r.u16(p.segment);
    r.cstr(p.name.as_bytes());
    finish_record(&mut r);
    r
}

/// Publics stream: header, GSI hash, then the address map (record offsets
/// sorted by address, for address -> name lookups).
///
/// ```text
/// u32 SymHash (GSI bytes), u32 AddrMap (bytes), u32 NumThunks 0,
/// u32 SizeOfThunk 0, u16 ISectThunkTable 0, u16 pad, u32 OffThunkTable 0,
/// u32 NumSections 0
/// ```
fn publics_stream(publics: &[Public], offsets: &[u32]) -> Vec<u8> {
    let entries: Vec<(&[u8], u32)> = publics
        .iter()
        .zip(offsets)
        .map(|(p, &o)| (p.name.as_bytes(), o))
        .collect();
    let hash = gsi_hash(&entries);
    let mut addr: Vec<usize> = (0..publics.len()).collect();
    addr.par_sort_unstable_by(|&a, &b| {
        let (pa, pb) = (&publics[a], &publics[b]);
        (pa.segment, pa.offset, pa.name).cmp(&(pb.segment, pb.offset, pb.name))
    });
    let mut v: Vec<u8> = Vec::new();
    v.u32(hash.len() as u32);
    v.u32((addr.len() as u32).wrapping_mul(4));
    v.u32(0);
    v.u32(0);
    v.u16(0);
    v.u16(0);
    v.u32(0);
    v.u32(0);
    v.extend(hash);
    for i in addr {
        v.u32(offsets[i]);
    }
    v
}

// ---------------------------------------------------------------------------
// DBI stream
// ---------------------------------------------------------------------------

/// Stream indices of this writer (see the module docs).
mod stream {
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
fn dbi_stream<A: Arch>(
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

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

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
            ("/LinkInfo", u32::from(stream::LINK_INFO)),
            ("/names", u32::from(stream::NAMES)),
        ],
        types.ipi.len() > 0,
    );
    for t in [&types.tpi, &types.ipi] {
        len32(t.bytes.len().saturating_add(56))?; // must fit the 32-bit header fields
    }
    let (tpi, tpi_hash) = types.tpi.serialize(stream::TPI_HASH);
    let (ipi, ipi_hash) = types.ipi.serialize(stream::IPI_HASH);

    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); stream::FIRST_MODULE as usize];
    streams[stream::OLD_DIRECTORY as usize] = Vec::new();
    streams[stream::INFO as usize] = info;
    streams[stream::TPI as usize] = tpi;
    streams[stream::DBI as usize] = dbi;
    streams[stream::IPI as usize] = ipi;
    streams[stream::LINK_INFO as usize] = Vec::new();
    streams[stream::NAMES as usize] = names.serialize()?;
    streams[stream::GLOBALS as usize] = globals;
    streams[stream::PUBLICS as usize] = publics_s;
    streams[stream::SYM_RECORDS as usize] = records;
    streams[stream::SECTION_HEADERS as usize] = section_headers;
    streams[stream::TPI_HASH as usize] = tpi_hash;
    streams[stream::IPI_HASH as usize] = ipi_hash;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_v1_matches_llvm() {
        // Case-insensitive for ASCII letters in whole words.
        assert_eq!(hash_v1(b"ABCD"), hash_v1(b"abcd"));
        // Word, half-word and byte paths.
        let h = |s: &[u8]| {
            let mut r = 0u32;
            let mut i = 0;
            while i + 4 <= s.len() {
                r ^= u32::from_le_bytes(s[i..i + 4].try_into().unwrap());
                i += 4;
            }
            if s.len() - i >= 2 {
                r ^= u16::from_le_bytes([s[i], s[i + 1]]) as u32;
                i += 2;
            }
            if i < s.len() {
                r ^= s[i] as u32;
            }
            r |= 0x2020_2020;
            r ^= r >> 11;
            r ^ (r >> 16)
        };
        for s in [
            &b""[..],
            b"/names",
            b"/LinkInfo",
            b"a.c",
            b"main",
            b"xyzzy12",
        ] {
            assert_eq!(hash_v1(s), h(s));
        }
    }

    #[test]
    fn bucket_counts() {
        assert_eq!(bucket_count(0), 1);
        assert_eq!(bucket_count(1), 2);
        assert_eq!(bucket_count(3), 7);
        assert_eq!(bucket_count(4), 7);
        assert_eq!(bucket_count(5), 11);
    }

    #[test]
    fn name_table_layout() {
        let mut t = NameTable::default();
        assert_eq!(t.insert(b"a.c").unwrap(), 1);
        assert_eq!(t.insert(b"b.h").unwrap(), 5);
        assert_eq!(t.insert(b"a.c").unwrap(), 1, "deduplicated");
        assert_eq!(t.insert(b"").unwrap(), 0);
        let v = t.serialize().unwrap();
        assert_eq!(rd32(&v, 0), Some(0xEFFE_EFFE));
        assert_eq!(rd32(&v, 8), Some(9)); // "\0a.c\0b.h\0"
        assert_eq!(&v[12..21], b"\0a.c\0b.h\0");
        assert_eq!(rd32(&v, 21), Some(4)); // 2 strings -> 4 buckets
        let buckets: Vec<u32> = (0..4).map(|i| rd32(&v, 25 + i * 4).unwrap()).collect();
        assert_eq!(buckets.iter().filter(|&&b| b != 0).count(), 2);
        let slot = hash_v1(b"a.c") as usize % 4;
        assert!(buckets[slot] == 1 || buckets.contains(&1));
        assert_eq!(rd32(&v, 41), Some(2)); // NameCount
    }

    #[test]
    fn named_stream_map_grows_like_llvm() {
        // Capacity 1 -> after the first insert size 1 >= maxLoad(1) = 1 -> 2;
        // second insert: size 2 >= maxLoad(2) = 2 -> 4.
        let v = named_stream_map(&[("/LinkInfo", 5), ("/names", 6)]);
        let strings = rd32(&v, 0).unwrap() as usize;
        assert_eq!(strings, "/LinkInfo\0/names\0".len());
        let h = 4 + strings;
        assert_eq!(rd32(&v, h), Some(2)); // Size
        assert_eq!(rd32(&v, h + 4), Some(4)); // Capacity
        assert_eq!(rd32(&v, h + 8), Some(1)); // one present word
        let present = rd32(&v, h + 12).unwrap();
        assert_eq!(present.count_ones(), 2);
        assert_eq!(rd32(&v, h + 16), Some(0)); // no deleted words
        // Each name sits in its home bucket or the next free one.
        let slot = |s: &str| (hash_v1(s.as_bytes()) as u16) as u32 % 4;
        assert!(
            present & (1 << slot("/names")) != 0
                || present & (1 << ((slot("/names") + 1) % 4)) != 0
        );
    }

    #[test]
    fn gsi_bucket_order() {
        use std::cmp::Ordering::*;
        assert_eq!(gsi_cmp(b"ab", b"abc"), Less, "shorter first");
        assert_eq!(gsi_cmp(b"ABC", b"abd"), Less, "case-insensitive");
        assert_eq!(gsi_cmp(b"abc", b"ABC"), Equal);

        let v = gsi_hash(&[(b"main", 0), (b"foo", 20)]);
        assert_eq!(rd32(&v, 0), Some(0xFFFF_FFFF));
        assert_eq!(rd32(&v, 8), Some(16)); // 2 records
        // Records carry offset + 1.
        let offs: Vec<u32> = (0..2).map(|i| rd32(&v, 16 + i * 8).unwrap()).collect();
        assert!(offs.contains(&1) && offs.contains(&21));
        let bitmap_words = 129;
        let nonempty = if hash_v1(b"main") % 4096 == hash_v1(b"foo") % 4096 {
            1
        } else {
            2
        };
        assert_eq!(rd32(&v, 12), Some((bitmap_words + nonempty) * 4));
    }

    #[test]
    fn msf_round_trip() {
        let streams = vec![vec![], vec![1u8; 10], vec![2u8; BLOCK + 1]];
        let f = write_msf(&streams).unwrap();
        assert_eq!(&f[..32], MSF_MAGIC);
        let num_blocks = rd32(&f, 40).unwrap() as usize;
        assert_eq!(f.len(), num_blocks * BLOCK);
        let dir_bytes = rd32(&f, 44).unwrap() as usize;
        let map = rd32(&f, 52).unwrap() as usize;
        // Read the directory back through the block map.
        let dir_block = rd32(&f, map * BLOCK).unwrap() as usize;
        assert!(dir_bytes <= BLOCK);
        let dir = &f[dir_block * BLOCK..dir_block * BLOCK + dir_bytes];
        assert_eq!(rd32(dir, 0), Some(3));
        assert_eq!(rd32(dir, 8), Some(10));
        assert_eq!(rd32(dir, 12), Some(BLOCK as u32 + 1));
        let b1 = rd32(dir, 16).unwrap() as usize; // stream 1's only block
        assert_eq!(&f[b1 * BLOCK..b1 * BLOCK + 10], &[1u8; 10]);
        let b2 = rd32(dir, 24).unwrap() as usize; // stream 2's second block
        assert_eq!(f[b2 * BLOCK], 2);
        assert!(!is_fpm_block(b1 as u32) && !is_fpm_block(b2 as u32));
        // FPM: blocks in use are 0 bits, the rest of the page is free (1).
        assert_eq!(f[BLOCK], 0);
        assert_eq!(f[2 * BLOCK - 1], 0xFF);
    }

    #[test]
    fn symbols_scopes_and_globals() {
        // S_GPROC32_ID "f" { S_LOCAL } S_PROC_ID_END, then S_GDATA32 "g".
        let mut data: Vec<u8> = Vec::new();
        let mut rec = |kind: u16, body: &[u8]| {
            let mut r: Vec<u8> = Vec::new();
            r.u16((body.len() + 2) as u16);
            r.u16(kind);
            r.extend_from_slice(body);
            data.extend(r);
        };
        let mut proc_body = vec![0u8; 35];
        proc_body[24..28].copy_from_slice(&0x1003u32.to_le_bytes()); // func ID
        proc_body.extend(b"f\0");
        rec(S_GPROC32_ID, &proc_body);
        let mut local = 0x74u32.to_le_bytes().to_vec(); // int: kept
        local.extend([0, 0]);
        local.extend(b"x\0");
        rec(S_LOCAL, &local);
        rec(S_PROC_ID_END, &[]);
        let mut gdata = 0x1004u32.to_le_bytes().to_vec();
        gdata.extend([0; 6]);
        gdata.extend(b"g\0");
        rec(S_GDATA32, &gdata);
        rec(0x7777, &[1, 2]); // unknown kind -> S_SKIP

        let mut b = ModuleBuilder {
            modi: 2,
            strtab: &[],
            syms: vec![4, 0, 0, 0],
            c13: Vec::new(),
            sym_fixups: Vec::new(),
            c13_fixups: Vec::new(),
            files: Vec::new(),
            globals: Vec::new(),
            scopes: Vec::new(),
            skip_depth: 0,
            types: None,
            ipi: &TypeStream::default(),
            refs: Vec::new(),
        };
        b.add_symbols(&data, &[]);
        let s = &b.syms;
        assert_eq!(rd16(s, 6), Some(S_GPROC32));
        assert_eq!(rd32(s, 4 + 4 + 24), Some(0), "function ID cleared");
        let plen = rd16(s, 4).unwrap() as usize + 2;
        assert_eq!(plen % 4, 0, "records are 4-aligned");
        let local_off = 4 + plen;
        assert_eq!(rd16(s, local_off + 2), Some(S_LOCAL));
        assert_eq!(rd32(s, local_off + 4), Some(0x74), "built-in type kept");
        let end_off = local_off + rd16(s, local_off).unwrap() as usize + 2;
        assert_eq!(rd16(s, end_off + 2), Some(S_END));
        assert_eq!(rd32(s, 4 + 8), Some(end_off as u32), "pEnd -> S_END");
        let skip_off = end_off + 4;
        assert_eq!(rd16(s, skip_off + 2), Some(S_SKIP));
        // Globals: S_PROCREF for f (module 3, offset 4), then S_GDATA32 g.
        let g = &b.globals;
        assert_eq!(rd16(g, 2), Some(S_PROCREF));
        assert_eq!(rd32(g, 8), Some(4));
        assert_eq!(rd16(g, 12), Some(3));
        assert_eq!(global_name(g), b"f");
        let second = rd16(g, 0).unwrap() as usize + 2;
        assert_eq!(rd16(g, second + 2), Some(S_GDATA32));
        assert_eq!(rd32(g, second + 4), Some(0), "UDT type cleared");
        assert_eq!(global_name(&g[second..]), b"g");
    }

    #[test]
    fn alt_path_expansion() {
        let p = expand_alt_path("%_PDB%", Path::new(r"C:\x\app.pdb"), Path::new("app.exe"));
        assert_eq!(p, "app.pdb");
        let p = expand_alt_path(
            r"D:\sym\%_PDB%.%_EXT%",
            Path::new("a.pdb"),
            Path::new("a.dll"),
        );
        assert_eq!(p, r"D:\sym\a.pdb.dll");
    }

    #[test]
    fn module_name_split() {
        let (m, o) = module_names("x.lib(b.obj)");
        assert_eq!(m, "b.obj");
        assert!(o.ends_with("x.lib"));
        let (m, o) = module_names("a.obj");
        assert_eq!(m, o);
        assert!(m.ends_with("a.obj"));
    }
}

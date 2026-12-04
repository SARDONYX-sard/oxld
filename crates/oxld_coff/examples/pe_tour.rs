// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A guided tour of a PE image (`.exe`/`.dll`), byte by byte.
//!
//! ```text
//! cargo run -p oxld_coff --example pe_tour             # inspect this program itself
//! cargo run -p oxld_coff --example pe_tour -- app.exe  # inspect another image
//! ```
//!
//! It parses the file with nothing but byte slices (no library), so every
//! offset is visible. When it inspects itself on Windows, it also compares the
//! file with the running process to show what the loader did:
//!
//! 1. Headers and the section table (RVA, file offset, permissions).
//! 2. A function of this program: its RVA, first code bytes, its `.pdata`
//!    entry (found by binary search, like the OS) and decoded `.xdata`
//!    unwind info.
//! 3. A pointer stored in data: its base relocation, and the value in the
//!    file vs. in memory.
//! 4. Imports: the IAT holds name RVAs in the file, real addresses in memory.
//! 5. Statics: which section each kind lands in (`static`, `static mut`,
//!    atomics, zero-initialized), and a RIP-relative instruction that
//!    accesses one.
//!
//! Terms are explained in `docs/glossary.md`.
//!
//! # Byte cheat sheet
//!
//! All numbers are little-endian: `e8 c3 02 00` is `0x0002c3e8`.
//!
//! ```text
//! File start (DOS header, 64 bytes, kept for compatibility):
//!   0000: 4d 5a ...                       "MZ"
//!   003c: 80 00 00 00                     offset of the PE header (0x80)
//! PE header:
//!   0080: 50 45 00 00                     "PE\0\0"
//!   0084: 64 86                           machine 0x8664 (x64)
//!   0086: 05 00                           5 sections
//!   0094: f0 00                           optional header size 0xf0
//!   0098: 0b 02                           magic 0x20b (PE32+, 64-bit)
//!   00a8: 50 b6 02 00                     AddressOfEntryPoint (an RVA)
//!   00b0: 00 00 00 40 01 00 00 00         ImageBase 0x140000000
//!
//! A section header (40 bytes), e.g. `.text`:
//!   2e 74 65 78 74 00 00 00   name ".text", NUL-padded to 8 bytes
//!   e8 c3 02 00               VirtualSize       0x2c3e8 (bytes in memory)
//!   00 10 00 00               VirtualAddress    0x1000  (its RVA)
//!   00 c4 02 00               SizeOfRawData     0x2c400 (bytes in the file)
//!   00 04 00 00               PointerToRawData  0x400   (file offset)
//!   00 00 00 00  00 00 00 00  (object-file only fields)
//!   00 00  00 00
//!   20 00 00 60               Characteristics: code (0x20) | execute
//!                             (0x20000000) | read (0x40000000)
//!
//! Instructions that come up below (x64):
//!   48 83 ec 28             sub rsp, 0x28          48 = REX.W (64-bit operand),
//!                                                  83 /5 ib = sub r/m64, imm8
//!   48 81 ec f8 00 00 00    sub rsp, 0xf8          81 /5 id = sub r/m64, imm32
//!   e8 xx xx xx xx          call rel32             target = next instruction + rel32
//!   ff 25 xx xx xx xx       jmp [rip + disp32]     an import thunk: jump through the IAT
//!   48 8d 0d xx xx xx xx    lea rcx, [rip + disp32]
//!   f0 0f c1 05 xx xx xx xx lock xadd [rip + disp32], eax   (AtomicU32::fetch_add)
//!                           f0 = lock prefix; ModRM 05 = "[rip + disp32]"
//! RIP-relative: address = (address of the next instruction) + disp32. The
//! linker computes disp32 from RVAs, so it holds at any load address.
//! ```

use std::hint::black_box;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// Little-endian readers. `get(off..)?.get(..n)` avoids `off + n` overflowing.
// ---------------------------------------------------------------------------

fn u8_at(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}
fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..)?.get(..2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..)?.get(..4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..)?.get(..8)?.try_into().ok()?))
}
/// A NUL-terminated string (e.g. a DLL or function name).
fn cstr_at(b: &[u8], off: usize) -> Option<&str> {
    let s = b.get(off..)?;
    let end = s.iter().position(|&c| c == 0)?;
    std::str::from_utf8(&s[..end]).ok()
}

// ---------------------------------------------------------------------------
// The image
// ---------------------------------------------------------------------------

struct Section {
    name: String,
    /// Where it is in memory, relative to the image start.
    rva: u32,
    virtual_size: u32,
    /// Where its bytes are in the file.
    file_off: u32,
    raw_size: u32,
    characteristics: u32,
}

struct Image<'a> {
    bytes: &'a [u8],
    image_base: u64,
    entry_rva: u32,
    /// Data directories: (RVA, size) of the import table, exception table, ...
    dirs: Vec<(u32, u32)>,
    sections: Vec<Section>,
}

// Data directory indices (PE spec "Optional Header Data Directories").
const DIR_IMPORT: usize = 1;
const DIR_EXCEPTION: usize = 3;
const DIR_BASERELOC: usize = 5;

impl<'a> Image<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        // DOS header: "MZ", and at 0x3c the file offset of the PE header.
        if bytes.get(..2)? != b"MZ" {
            return None;
        }
        let pe = u32_at(bytes, 0x3c)? as usize;
        if bytes.get(pe..)?.get(..4)? != b"PE\0\0" {
            return None;
        }
        // COFF file header (20 bytes after the signature).
        let coff = pe.checked_add(4)?;
        let nsections = u16_at(bytes, coff + 2)?;
        let opt_size = u16_at(bytes, coff + 16)? as usize;
        // Optional header (PE32+ for 64-bit images: magic 0x20b).
        let opt = coff + 20;
        if u16_at(bytes, opt)? != 0x20b {
            return None;
        }
        let entry_rva = u32_at(bytes, opt + 16)?;
        let image_base = u64_at(bytes, opt + 24)?;
        let ndirs = u32_at(bytes, opt + 108)?.min(16) as usize;
        let dirs = (0..ndirs)
            .map(|i| {
                Some((
                    u32_at(bytes, opt + 112 + i * 8)?,
                    u32_at(bytes, opt + 116 + i * 8)?,
                ))
            })
            .collect::<Option<_>>()?;
        // Section table: 40 bytes per section, right after the optional header.
        let table = opt.checked_add(opt_size)?;
        let sections = (0..usize::from(nsections))
            .map(|i| {
                let h = bytes.get(table + i * 40..)?.get(..40)?;
                Some(Section {
                    name: String::from_utf8_lossy(&h[..8])
                        .trim_end_matches('\0')
                        .to_string(),
                    virtual_size: u32_at(h, 8)?,
                    rva: u32_at(h, 12)?,
                    raw_size: u32_at(h, 16)?,
                    file_off: u32_at(h, 20)?,
                    characteristics: u32_at(h, 36)?,
                })
            })
            .collect::<Option<_>>()?;
        Some(Self {
            bytes,
            image_base,
            entry_rva,
            dirs,
            sections,
        })
    }

    /// The section containing `rva`.
    fn section_of(&self, rva: u32) -> Option<&Section> {
        self.sections
            .iter()
            .find(|s| rva >= s.rva && rva - s.rva < s.virtual_size.max(s.raw_size))
    }

    /// RVA (address in memory) => offset in the file. Sections sit at
    /// different places in memory and in the file, so this needs the section
    /// table. Returns `None` for e.g. `.bss`, which has no bytes in the file.
    fn rva_to_off(&self, rva: u32) -> Option<usize> {
        let s = self.section_of(rva)?;
        let delta = rva - s.rva;
        (delta < s.raw_size).then(|| (s.file_off + delta) as usize)
    }

    fn dir(&self, index: usize) -> Option<(u32, u32)> {
        self.dirs.get(index).copied().filter(|&(rva, _)| rva != 0)
    }
}

// ---------------------------------------------------------------------------
// The running process (Windows only)
// ---------------------------------------------------------------------------

/// Where this program was loaded, if the inspected file is this program.
#[cfg(windows)]
fn runtime_base(inspecting_self: bool) -> Option<usize> {
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
    }
    // SAFETY: a null name asks for the module of the running .exe.
    let base = unsafe { GetModuleHandleW(core::ptr::null()) } as usize;
    (inspecting_self && base != 0).then_some(base)
}

#[cfg(not(windows))]
fn runtime_base(_: bool) -> Option<usize> {
    None
}

/// Reads 8 bytes of this process's memory at `base + rva`.
fn read_memory(base: usize, rva: u32) -> u64 {
    // SAFETY: `rva` comes from the image's own tables, so the address is
    // inside the loaded image, which stays mapped while the program runs.
    unsafe { ((base + rva as usize) as *const u64).read_unaligned() }
}

// ---------------------------------------------------------------------------
// Things to look at
// ---------------------------------------------------------------------------

/// A function with a stack frame: its prolog reserves stack space, so it has
/// unwind info. `inline(never)` keeps it a real function with its own address.
#[inline(never)]
fn demo(x: u64) -> u64 {
    let mut buf = [0u64; 8];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = black_box(x.wrapping_add(i as u64));
    }
    black_box(&buf).iter().sum()
}

/// A pointer stored in data. The file can only hold "preferred ImageBase +
/// RVA of `demo`"; if the image is loaded elsewhere, the loader patches it,
/// so it gets a base relocation.
static TABLE: [fn(u64) -> u64; 1] = [demo];

/// Where statics go. The linker only sees "read-only or writable" and
/// "initial bytes or all zeros":
///
/// - `static` without interior mutability: read-only => `.rdata`.
/// - `static mut`, and atomics (`AtomicU32` contains an `UnsafeCell`, so it
///   may change although the `static` is not `mut`): writable => `.data`.
///   For the image the two are the same; the difference exists only in
///   Rust's type system (atomics are safe to share).
/// - Writable and all zeros: `.bss`, which has no bytes in the file (merged
///   at the end of `.data`, where the loader zero-fills it).
static READ_ONLY: u32 = 0x1122_3344;
static mut MUTABLE: u32 = 0x5566_7788;
static ATOMIC: AtomicU32 = AtomicU32::new(0x99aa_bbcc);
/// 8 KiB, so that its end is past the file part of `.data` (which is padded
/// to 512 bytes and may hold the start of `.bss` as padding zeros).
static ZEROED: [AtomicU64; 1024] = [const { AtomicU64::new(0) }; 1024];

/// An atomic increment: `lock xadd [rip + disp32], eax` in release builds.
#[inline(never)]
fn bump() -> u32 {
    ATOMIC.fetch_add(1, Ordering::Relaxed)
}

fn main() {
    let path = std::env::args_os()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::current_exe().expect("current exe"));
    let inspecting_self = std::env::args_os().nth(1).is_none();
    let bytes = std::fs::read(&path).expect("read the image");
    let Some(img) = Image::parse(&bytes) else {
        eprintln!("{} is not a 64-bit PE image", path.display());
        std::process::exit(1);
    };
    let base = runtime_base(inspecting_self);

    println!("== {}", path.display());
    println!("preferred ImageBase (in the file) {:#x}", img.image_base);
    match base {
        Some(b) => {
            println!("actual load address (ASLR)        {b:#x}   => VA = load address + RVA")
        }
        None => println!("(not running it: only the file is shown)"),
    }
    println!("entry point RVA                   {:#x}", img.entry_rva);

    headers(&img);
    if let Some(base) = base {
        function(&img, base);
        relocation(&img, base);
        statics(&img, base);
    }
    imports(&img, base);
}

/// 1. The section table.
fn headers(img: &Image) {
    println!("\n== 1. Sections: where each one is in memory (RVA) and in the file");
    println!("  name      RVA       size      file off  file size perms");
    for s in &img.sections {
        let c = s.characteristics;
        let perm = |bit: u32, ch| if c & bit != 0 { ch } else { '-' };
        println!(
            "  {:<8}  {:#08x}  {:#08x}  {:#08x}  {:#08x}  {}{}{}{}",
            s.name,
            s.rva,
            s.virtual_size,
            s.file_off,
            s.raw_size,
            perm(0x4000_0000, 'r'),
            perm(0x8000_0000, 'w'),
            perm(0x2000_0000, 'x'),
            // Uninitialized data (e.g. `.bss` merged at the end of `.data`):
            // memory larger than the file part, zero-filled by the loader.
            if s.virtual_size > s.raw_size {
                " +zero-filled"
            } else {
                ""
            },
        );
    }
}

/// 2. `demo`: address, code bytes, `.pdata` entry, `.xdata` unwind info.
fn function(img: &Image, base: usize) {
    let va = demo as fn(u64) -> u64 as usize;
    let rva = (va - base) as u32;
    println!("\n== 2. The function `demo`");
    println!("  address {va:#x} - load address {base:#x} = RVA {rva:#x}");
    if let Some(s) = img.section_of(rva) {
        println!("  in section {}", s.name);
    }
    if let Some(off) = img.rva_to_off(rva) {
        let code = &img.bytes[off..(off + 16).min(img.bytes.len())];
        println!("  file offset {off:#x}, first bytes: {}", hex(code));
        println!("  (the prolog: e.g. `48 83 ec 28` = sub rsp, 0x28)");
    }
    // The OS finds a function's unwind info by binary search in `.pdata`,
    // an array of 12-byte entries (start RVA, end RVA, unwind info RVA).
    let Some((pdata_rva, pdata_size)) = img.dir(DIR_EXCEPTION) else {
        return;
    };
    let Some(pdata) = img.rva_to_off(pdata_rva) else {
        return;
    };
    let n = (pdata_size / 12) as usize;
    let entry = |i: usize| -> Option<(u32, u32, u32)> {
        let o = pdata + i * 12;
        Some((
            u32_at(img.bytes, o)?,
            u32_at(img.bytes, o + 4)?,
            u32_at(img.bytes, o + 8)?,
        ))
    };
    // Last entry starting at or before `rva`.
    let (mut lo, mut hi) = (0, n);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if entry(mid).is_some_and(|e| e.0 <= rva) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let Some((start, end, unwind)) = lo.checked_sub(1).and_then(entry) else {
        println!("  no .pdata entry (a leaf function: no stack frame, no unwind info)");
        return;
    };
    if rva >= end {
        println!("  no .pdata entry (a leaf function: no stack frame, no unwind info)");
        return;
    }
    println!(
        "  .pdata has {n} entries; entry #{} (binary search): start {start:#x} end {end:#x} unwind info {unwind:#x}",
        lo - 1
    );
    if let Some(off) = img.rva_to_off(unwind) {
        decode_unwind(img.bytes, off);
    }
}

/// Decodes an `UNWIND_INFO` record (in `.xdata`).
fn decode_unwind(b: &[u8], off: usize) {
    let (Some(h0), Some(prolog), Some(count), Some(frame)) = (
        u8_at(b, off),
        u8_at(b, off + 1),
        u8_at(b, off + 2),
        u8_at(b, off + 3),
    ) else {
        return;
    };
    let count = usize::from(count);
    let header = &b[off..off + 4];
    println!(
        "  .xdata unwind info at file offset {off:#x}: {}",
        hex(header)
    );
    println!(
        "    version {}, flags {:#x}, prolog {prolog} bytes, {count} code slot(s), frame register {}",
        h0 & 7,
        h0 >> 3,
        if frame & 15 == 0 {
            "none".to_string()
        } else {
            reg(frame & 15).to_string()
        }
    );
    println!("    codes (last prolog instruction first; undo them in this order to unwind):");
    let mut i = 0;
    while i < count {
        let o = off + 4 + i * 2;
        let (Some(at), Some(op_info)) = (u8_at(b, o), u8_at(b, o + 1)) else {
            return;
        };
        let (op, info) = (op_info & 15, op_info >> 4);
        let slot = |k: usize| u16_at(b, off + 4 + (i + k) * 2).unwrap_or(0);
        let (text, slots) = match op {
            0 => (format!("push {}", reg(info)), 1),
            1 if info == 0 => (format!("sub rsp, {:#x}", u32::from(slot(1)) * 8), 2),
            1 => (
                format!(
                    "sub rsp, {:#x}",
                    u32::from(slot(1)) | u32::from(slot(2)) << 16
                ),
                3,
            ),
            2 => (format!("sub rsp, {:#x}", u32::from(info) * 8 + 8), 1),
            3 => ("set frame register (mov rbp, rsp + offset)".into(), 1),
            4 => (
                format!("mov [rsp + {:#x}], {}", u32::from(slot(1)) * 8, reg(info)),
                2,
            ),
            5 => (
                format!(
                    "mov [rsp + {:#x}], {}",
                    u32::from(slot(1)) | u32::from(slot(2)) << 16,
                    reg(info)
                ),
                3,
            ),
            8 => (
                format!("movaps [rsp + {:#x}], xmm{info}", u32::from(slot(1)) * 16),
                2,
            ),
            9 => (
                format!(
                    "movaps [rsp + {:#x}], xmm{info}",
                    u32::from(slot(1)) | u32::from(slot(2)) << 16
                ),
                3,
            ),
            10 => ("push machine frame (interrupt)".into(), 1),
            _ => (format!("op {op} (epilog info, version 2)"), 1),
        };
        println!(
            "      {} => at prolog offset {at:>2}: {text}",
            hex(&b[o..o + 2 * slots])
        );
        i += slots;
    }
    // Language handler (e.g. `__CxxFrameHandler4` for C++, Rust's panics use
    // `__CxxFrameHandler3`), present if flag 1 or 2 is set.
    let after = off + 4 + count.next_multiple_of(2) * 2;
    if h0 >> 3 & 3 != 0
        && let Some(handler) = u32_at(b, after)
    {
        println!("    exception handler at RVA {handler:#x}");
    }
}

/// Register names in unwind codes (x64 register numbers).
fn reg(n: u8) -> &'static str {
    const R: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    R[usize::from(n & 15)]
}

/// 3. `TABLE[0]`: a pointer in data, fixed up through a base relocation.
fn relocation(img: &Image, base: usize) {
    let slot_rva = (black_box(&TABLE) as *const _ as usize - base) as u32;
    let demo_rva = (demo as fn(u64) -> u64 as usize - base) as u32;
    println!("\n== 3. A pointer in data: `static TABLE = [demo]`");
    println!(
        "  TABLE[0] is at RVA {slot_rva:#x} (section {})",
        img.section_of(slot_rva).map_or("?", |s| &s.name)
    );
    if let Some(off) = img.rva_to_off(slot_rva) {
        let in_file = u64_at(img.bytes, off).unwrap_or(0);
        println!(
            "  in the file:   {in_file:#x} = preferred ImageBase {:#x} + RVA of demo {demo_rva:#x}",
            img.image_base
        );
    }
    println!(
        "  in memory:     {:#x} = load address {base:#x} + RVA of demo (patched by the loader)",
        read_memory(base, slot_rva)
    );
    // `.reloc`: blocks of (page RVA, block size, 2-byte entries). Each entry
    // is type (high 4 bits) and offset in the page (low 12 bits); type 10
    // (DIR64) means "add (load address - preferred ImageBase) to these 8 bytes".
    let Some((rva, size)) = img.dir(DIR_BASERELOC) else {
        return;
    };
    let Some(start) = img.rva_to_off(rva) else {
        return;
    };
    let (mut o, end, mut total) = (start, start + size as usize, 0);
    let mut found = None;
    while o + 8 <= end {
        let (Some(page), Some(block)) = (u32_at(img.bytes, o), u32_at(img.bytes, o + 4)) else {
            break;
        };
        if block < 8 {
            break;
        }
        for e in (o + 8..o + block as usize).step_by(2) {
            let v = u16_at(img.bytes, e).unwrap_or(0);
            if v >> 12 == 10 {
                total += 1;
                if page + u32::from(v & 0xfff) == slot_rva {
                    found = Some((page, v));
                }
            }
        }
        o += block as usize;
    }
    match found {
        Some((page, v)) => println!(
            "  .reloc ({total} DIR64 entries) lists it: page {page:#x}, entry {v:#06x} = type {} offset {:#x}",
            v >> 12,
            v & 0xfff
        ),
        None => println!("  not found among the {total} DIR64 entries of .reloc"),
    }
}

/// 4. The import table and the IAT.
fn imports(img: &Image, base: Option<usize>) {
    let Some((rva, _)) = img.dir(DIR_IMPORT) else {
        return;
    };
    let Some(mut desc) = img.rva_to_off(rva) else {
        return;
    };
    println!("\n== 4. Imports: one 20-byte descriptor per DLL");
    // Descriptor: name table RVA, timestamp, forwarder, DLL name RVA, IAT RVA.
    // An all-zero descriptor ends the list.
    while let (Some(int), Some(name), Some(iat)) = (
        u32_at(img.bytes, desc),
        u32_at(img.bytes, desc + 12),
        u32_at(img.bytes, desc + 16),
    ) {
        if name == 0 {
            break;
        }
        let dll = img
            .rva_to_off(name)
            .and_then(|o| cstr_at(img.bytes, o))
            .unwrap_or("?");
        println!("  {dll}: IAT at RVA {iat:#x}");
        // The first few slots. In the file, a slot (like the name table entry)
        // holds the RVA of "hint (2 bytes) + name"; the loader overwrites the
        // IAT copy with the function's real address.
        let lookup = if int != 0 { int } else { iat };
        for k in 0..3u32 {
            let (Some(lo), Some(io)) =
                (img.rva_to_off(lookup + k * 8), img.rva_to_off(iat + k * 8))
            else {
                break;
            };
            let (Some(entry), Some(in_file)) = (u64_at(img.bytes, lo), u64_at(img.bytes, io))
            else {
                break;
            };
            if entry == 0 {
                break;
            }
            let func = if entry >> 63 == 1 {
                format!("ordinal {}", entry & 0xffff)
            } else {
                img.rva_to_off(entry as u32)
                    .and_then(|o| cstr_at(img.bytes, o + 2))
                    .unwrap_or("?")
                    .to_string()
            };
            match base {
                Some(b) => println!(
                    "    {func:<32} file {in_file:#x} (name RVA) -> memory {:#x} (address in {dll})",
                    read_memory(b, iat + k * 8)
                ),
                None => println!("    {func:<32} file {in_file:#x} (name RVA)"),
            }
        }
        desc += 20;
    }
}

/// 5. Statics, and an instruction that reaches one RIP-relatively.
fn statics(img: &Image, base: usize) {
    println!(
        "
== 5. Statics: which section, and the bytes in the file"
    );
    let rva_of = |p: *const u8| (p as usize - base) as u32;
    let items: [(&str, u32); 4] = [
        (
            "static READ_ONLY: u32 = 0x11223344",
            rva_of(black_box(&READ_ONLY) as *const u32 as *const u8),
        ),
        (
            "static mut MUTABLE: u32 = 0x55667788",
            rva_of(black_box(&raw const MUTABLE) as *const u8),
        ),
        (
            "static ATOMIC: AtomicU32 = new(0x99aabbcc)",
            rva_of(black_box(&ATOMIC) as *const _ as *const u8),
        ),
        (
            "static ZEROED: [AtomicU64; 1024], last item",
            rva_of(black_box(&ZEROED[1023]) as *const _ as *const u8),
        ),
    ];
    for (what, rva) in items {
        let section = img.section_of(rva).map_or("?", |s| &s.name);
        let bytes = match img.rva_to_off(rva) {
            Some(off) => format!("file bytes {}", hex(&img.bytes[off..off + 4])),
            None => "no bytes in the file (.bss: zero-filled by the loader)".into(),
        };
        println!("  {what:<44} RVA {rva:#07x} {section:<6} {bytes}");
    }

    // Find the RIP-relative operand in `bump` that points at ATOMIC: a 4-byte
    // displacement `disp` at offset `p` with (RVA after it) + disp = RVA of ATOMIC.
    let _ = bump();
    let fn_rva = (bump as fn() -> u32 as usize - base) as u32;
    let target = rva_of(&ATOMIC as *const _ as *const u8);
    let Some(off) = img.rva_to_off(fn_rva) else {
        return;
    };
    let code = &img.bytes[off..(off + 64).min(img.bytes.len())];
    println!(
        "  `bump` (ATOMIC.fetch_add) at RVA {fn_rva:#x}: {}",
        hex(&code[..code.len().min(24)])
    );
    for p in 0..code.len().saturating_sub(4) {
        let disp = i32::from_le_bytes(code[p..p + 4].try_into().unwrap());
        // Assumes the displacement is the instruction's last field (true for
        // `lock xadd [rip + disp32], reg`, `lea`, `mov`).
        let next = fn_rva as i64 + p as i64 + 4;
        if next + i64::from(disp) == i64::from(target) {
            let start = p.saturating_sub(4);
            println!(
                "    bytes {} end with disp32 {disp:#x}: next instruction RVA {next:#x} + {disp:#x} = {target:#x} = ATOMIC",
                hex(&code[start..p + 4])
            );
            break;
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `/MAP`: a text file listing where everything ended up in the image.
//!
//! Useful to find which object a function came from, why the image is large,
//! or which function contains a crash address. The format is link.exe's, e.g.:
//!
//! ```text
//!  hello
//!
//!  Timestamp is 6b12ad68 (Fri Dec  4 21:09:12 2026)
//!
//!  Preferred load address is 0000000140000000
//!
//!  Start         Length     Name                   Class
//!  0001:00000000 00013e50H .text$mn                CODE
//!  ...
//!
//!   Address         Publics by Value              Rva+Base               Lib:Object
//!
//!  0000:00000000       __ImageBase                0000000140000000     <linker-defined>
//!  0001:00000010       add1                       0000000140001010 f   hello.obj
//!  0001:000003d0       mainCRTStartup             00000001400013d0 f   LIBCMT:exe_main.obj
//!  ...
//!
//!  entry point at        0001:000003d0
//!
//!  Static symbols
//!
//!  0001:00000140       sq                         0000000140001140 f   hello.obj
//! ```
//!
//! - `0001:00000010` is "output section 1, offset 0x10" (section 0 = not in a
//!   section, e.g. an absolute value).
//! - The first table lists the input section groups (e.g. all `.text$mn`
//!   pieces) in each output section.
//! - `f` marks a function, `i` (roughly) an inline function or one folded by
//!   `/OPT:ICF`; `LIBCMT:exe_main.obj` is member
//!   `exe_main.obj` of library `LIBCMT.lib`.

use std::fmt::Write as _;
use std::path::Path;

use oxld_coff::consts::{IMAGE_SCN_CNT_CODE, Machine, comdat_select, sym_class};
use rustc_hash::FxHashSet;

use crate::error::{Lnk, Result};
use crate::ids::{FileId, SectionNumber};
use crate::layout::{Addr, Layout};
use crate::resolve::{Linker, ObjSym};
use crate::symtab::SymKind;

/// One line of the "Publics by Value" or "Static symbols" table.
struct Entry {
    /// `ImageBase + RVA`, or the value of an absolute symbol (the sort key).
    va: u64,
    /// 1-based output section (0 = none) and offset within it.
    section: u16,
    offset: u32,
    name: &'static str,
    function: bool,
    inline: bool,
    /// e.g. `hello.obj`, `LIBCMT:exe_main.obj`, `<absolute>`.
    origin: String,
}

/// Writes the map file of the image `out` to `path`.
pub fn write(lk: &Linker, layout: &Layout, out: &Path, path: &Path, entry: Addr) -> Result<()> {
    let text = render(lk, layout, out, entry);
    std::fs::write(path, text).map_err(|e| {
        crate::err!(
            "LINK",
            Lnk::CannotOpenFile,
            "cannot open file '{}': {e}",
            path.display()
        )
    })
}

fn render(lk: &Linker, layout: &Layout, out: &Path, entry: Addr) -> String {
    let mut s = String::new();
    let stem = out.file_stem().unwrap_or_default().to_string_lossy();
    // Hex digits of an address: 16 in a 64-bit image, 8 in a PE32 (x86) one,
    // e.g. `0000000140001000` / `00401000`, like link.exe.
    let w: usize = if lk.machine == Machine::I386 { 8 } else { 16 };
    // `write!` to a `String` cannot fail.
    let _ = write!(s, " {stem}\r\n\r\n");
    let _ = write!(
        s,
        " Timestamp is {:08x} ({})\r\n\r\n",
        layout.timestamp,
        ctime(layout.timestamp)
    );
    let _ = write!(
        s,
        " Preferred load address is {:0w$x}\r\n\r\n",
        layout.image_base
    );

    // --- Input section groups per output section -------------------------------
    s.push_str(" Start         Length     Name                   Class\r\n");
    for (i, sec) in layout.sections.iter().enumerate() {
        let class = if sec.characteristics & IMAGE_SCN_CNT_CODE != 0 {
            "CODE"
        } else {
            "DATA"
        };
        // Chunks are sorted by name within a section, so equal names are adjacent.
        let mut k = 0;
        while k < sec.chunks.len() {
            let first = &layout.chunks[sec.chunks[k]];
            let mut end = first.rva.wrapping_add(first.size);
            let mut j = k.wrapping_add(1);
            while let Some(&c) = sec.chunks.get(j)
                && layout.chunks[c].name == first.name
            {
                // Chunk RVA + size: within the image (< 2 GiB), no overflow.
                end = end.max(layout.chunks[c].rva.wrapping_add(layout.chunks[c].size));
                j = j.wrapping_add(1);
            }
            // At most 96 sections, so `i + 1` fits in u16; RVAs are in the section.
            let _ = write!(
                s,
                " {:04x}:{:08x} {:08x}H {:<23} {class}\r\n",
                i.wrapping_add(1),
                first.rva.wrapping_sub(sec.rva),
                end.wrapping_sub(first.rva),
                first.name
            );
            k = j;
        }
    }

    // --- Symbols -----------------------------------------------------------------
    let (mut publics, mut statics) = collect(lk, layout);
    publics.sort_by(|a, b| (a.va, a.name).cmp(&(b.va, b.name)));
    statics.sort_by(|a, b| (a.va, a.name).cmp(&(b.va, b.name)));

    // The `Lib:Object` column starts after the address column.
    let pad = " ".repeat(w.saturating_sub(1));
    let _ = write!(
        s,
        "\r\n  Address         Publics by Value              Rva+Base{pad}Lib:Object\r\n\r\n"
    );
    for e in &publics {
        line(&mut s, e, w);
    }
    let (sec, off) = match entry {
        Addr::Rva(rva) => position(layout, rva),
        _ => (0, 0),
    };
    let _ = write!(s, "\r\n entry point at        {sec:04x}:{off:08x}\r\n\r\n");
    s.push_str(" Static symbols\r\n\r\n");
    for e in &statics {
        line(&mut s, e, w);
    }

    // --- Exports (`/MAPINFO:EXPORTS`) --------------------------------------------
    if lk.config.map_exports && !lk.exports.is_empty() {
        s.push_str("\r\n Exports\r\n\r\n  ordinal    name\r\n\r\n");
        let mut exports: Vec<_> = lk.exports.iter().map(|e| &e.spec).collect();
        exports.sort_by_key(|e| e.ordinal);
        for e in exports {
            let internal = e.forward_to.as_deref().unwrap_or(&e.internal);
            let _ = write!(s, "{:>9}    {internal}\r\n", e.ordinal);
            if e.name != internal {
                let _ = write!(s, "               exported name: {}\r\n", e.name);
            }
        }
    }
    s
}

/// ` 0001:00000010       add1                       0000000140001010 f   hello.obj`
/// (`w` address digits: 16, or 8 on x86, e.g. `00401010`).
fn line(s: &mut String, e: &Entry, w: usize) {
    let _ = write!(
        s,
        " {:04x}:{:08x}       {:<26} {:0w$x} {} {} {}\r\n",
        e.section,
        e.offset,
        e.name,
        e.va,
        if e.function { 'f' } else { ' ' },
        if e.inline { 'i' } else { ' ' },
        e.origin
    );
}

/// Output section (1-based) and offset of `rva`; `(0, rva)` outside sections.
fn position(layout: &Layout, rva: u32) -> (u16, u32) {
    match layout.section_of(rva) {
        // `rva >= section RVA` (`section_of` guarantees it): no wrap.
        Some((sec, sec_rva)) => (sec, rva.wrapping_sub(sec_rva)),
        None => (0, rva),
    }
}

/// The public and the static symbols of the image.
fn collect(lk: &Linker, layout: &Layout) -> (Vec<Entry>, Vec<Entry>) {
    let base = layout.image_base;
    let at_rva = |rva: u32, name, function, inline, origin| {
        let (section, offset) = position(layout, rva);
        Entry {
            va: base.wrapping_add(u64::from(rva)),
            section,
            offset,
            name,
            function,
            inline,
            origin,
        }
    };
    let mut publics = Vec::new();
    let mut statics = Vec::new();

    // Sections whose symbols get `i`. link.exe does not document the flag;
    // this approximates it: COMDATs of inline functions (selection other than
    // NODUPLICATES; `/Gy` puts every function in a NODUPLICATES COMDAT), e.g.
    // `printf` (inline in <stdio.h>), and the sections /OPT:ICF folded.
    let mut chosen: FxHashSet<(FileId, usize)> = FxHashSet::default();
    for &((f, s), (kf, ks)) in &lk.icf_folds {
        chosen.insert((f, s as usize));
        chosen.insert((kf, ks as usize));
    }
    // (defining section, is public, entry); `inline` is set at the end.
    let mut found: Vec<((FileId, usize), bool, Entry)> = Vec::new();

    // Symbols defined in objects, read from their symbol tables (which know
    // whether a symbol is a function).
    for (fi, f) in lk.files.iter_enumerated() {
        let origin = lib_object(&f.name);
        for s in f.obj.symbols().flatten() {
            if s.section_number <= 0 {
                continue;
            }
            // A section definition symbol (e.g. `.text$mn` with an aux record).
            if s.storage_class == sym_class::STATIC
                && s.number_of_aux > 0
                && let Ok(Some(aux)) = f.obj.section_definition_aux(&s)
            {
                // `section_number > 0` (checked above), so `- 1` cannot wrap.
                let i = (s.section_number as usize).wrapping_sub(1);
                if f.sections.get(i).is_some_and(|x| x.is_comdat())
                    && aux.selection != comdat_select::NODUPLICATES
                {
                    chosen.insert((fi, i));
                }
                continue;
            }
            // `section_number > 0`: the cast is exact.
            let section = SectionNumber(s.section_number as u32);
            let Some(index) = section.to_index() else {
                continue;
            };
            let public = match s.storage_class {
                sym_class::EXTERNAL => {
                    let Some(&ObjSym::Global(id)) = f.syms.get(s.index as usize) else {
                        continue;
                    };
                    let SymKind::Defined {
                        file,
                        section: sec,
                        value,
                        ..
                    } = lk.symtab.get(id).kind
                    else {
                        continue;
                    };
                    // Only the definition in use (e.g. one copy of a COMDAT).
                    if (file, sec, value) != (fi, section, s.value) {
                        continue;
                    }
                    true
                }
                // Not section-definition symbols (`.text$mn` with an aux
                // record), nor code labels (`LABEL`, e.g. in assembly).
                sym_class::STATIC if s.number_of_aux == 0 => false,
                _ => continue,
            };
            let Addr::Rva(rva) = layout.section_addr(lk, fi, section, s.value) else {
                continue; // removed by /OPT:REF or a discarded COMDAT
            };
            let e = at_rva(rva, s.name, s.typ & 0x30 == 0x20, false, origin.clone());
            found.push(((fi, index), public, e));
        }
    }
    for (key, public, mut e) in found {
        e.inline = chosen.contains(&key);
        if public {
            publics.push(e);
        } else {
            statics.push(e);
        }
    }

    // Symbols that do not come from an object's symbol table.
    for id in lk.symtab.syms.indices() {
        let sym = lk.symtab.get(id);
        let e = match sym.kind {
            SymKind::Absolute { value, .. } => Entry {
                va: value,
                section: 0,
                offset: value as u32, // low 32 bits, like link.exe
                name: sym.name,
                function: false,
                inline: false,
                origin: "<absolute>".into(),
            },
            SymKind::ImageBase => Entry {
                va: base,
                section: 0,
                offset: 0,
                name: sym.name,
                function: false,
                inline: false,
                origin: "<linker-defined>".into(),
            },
            SymKind::LinkerChunk
            | SymKind::Common { .. }
            | SymKind::Import(_)
            | SymKind::Thunk(_) => {
                let Addr::Rva(rva) = layout.global_addr(lk, id) else {
                    continue;
                };
                let (function, origin) = match sym.kind {
                    SymKind::LinkerChunk => (false, "<linker-defined>".into()),
                    SymKind::Common { .. } => (false, "<common>".into()),
                    SymKind::Import(i) => (false, lib_object(&lk.imports[i].source)),
                    SymKind::Thunk(i) => (true, lib_object(&lk.imports[i].source)),
                    _ => continue,
                };
                at_rva(rva, sym.name, function, false, origin)
            }
            _ => continue,
        };
        publics.push(e);
    }
    (publics, statics)
}

/// `hello.obj` => `hello.obj`; `LIBCMT.lib(d:\work\exe_main.obj)` =>
/// `LIBCMT:exe_main.obj`; `kernel32.lib(KERNEL32.dll)` => `kernel32:KERNEL32.dll`.
fn lib_object(display: &str) -> String {
    let file_name = |p: &str| p.rsplit(['\\', '/']).next().unwrap_or(p).to_string();
    match display.strip_suffix(')').and_then(|d| d.split_once('(')) {
        Some((lib, member)) => {
            let lib = Path::new(lib)
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy();
            format!("{lib}:{}", file_name(member))
        }
        None => file_name(display),
    }
}

// Date arithmetic below uses plain `i64` operations: every value derives
// from a `u32` timestamp (at most ~50,000 days), far from overflowing.

/// `TimeDateStamp` like C's `ctime` in local time: `Fri Dec  4 21:09:12 2026`.
fn ctime(timestamp: u32) -> String {
    let secs = i64::from(timestamp).saturating_add(local_offset_secs(timestamp));
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    // 1970-01-01 was a Thursday.
    let weekday = (days.rem_euclid(7) + 4) % 7;
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // `weekday` in 0..7 and `m` in 1..=12 by construction.
    format!(
        "{} {} {d:>2} {:02}:{:02}:{:02} {y}",
        DAYS[weekday as usize],
        MONTHS[(m - 1) as usize],
        tod / 3600,
        tod / 60 % 60,
        tod % 60
    )
}

/// Days since 1970-01-01 => (year, month 1..=12, day 1..=31), proleptic
/// Gregorian. Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Local time minus UTC at `timestamp`, in seconds (daylight saving included).
#[cfg(windows)]
fn local_offset_secs(timestamp: u32) -> i64 {
    /// Win32 `SYSTEMTIME`.
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    unsafe extern "system" {
        fn SystemTimeToTzSpecificLocalTime(
            tz: *const core::ffi::c_void,
            utc: *const SystemTime,
            local: *mut SystemTime,
        ) -> i32;
    }
    let to_secs = |t: &SystemTime| {
        // Days from the civil date (inverse of `civil_from_days`), then seconds.
        let (y, m, d) = (i64::from(t.year), i64::from(t.month), i64::from(t.day));
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        days * 86_400 + i64::from(t.hour) * 3600 + i64::from(t.minute) * 60 + i64::from(t.second)
    };
    let secs = i64::from(timestamp);
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let tod = secs.rem_euclid(86_400);
    // Year < 2107 and the other fields are small: the casts are exact.
    let utc = SystemTime {
        year: y as u16,
        month: m as u16,
        day: d as u16,
        hour: (tod / 3600) as u16,
        minute: (tod / 60 % 60) as u16,
        second: (tod % 60) as u16,
        ..SystemTime::default()
    };
    let mut local = SystemTime::default();
    // SAFETY: both pointers are valid `SYSTEMTIME`s; a null time zone means
    // the current one.
    if unsafe { SystemTimeToTzSpecificLocalTime(core::ptr::null(), &utc, &mut local) } == 0 {
        return 0;
    }
    to_secs(&local) - to_secs(&utc)
}

#[cfg(not(windows))]
fn local_offset_secs(_: u32) -> i64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        // 2026-12-04 (link.exe printed "Fri Dec  4" for 0x6b12ad68).
        assert_eq!(civil_from_days(0x6b12ad68 / 86_400), (2026, 12, 4));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn lib_object_names() {
        assert_eq!(lib_object("hello.obj"), "hello.obj");
        assert_eq!(lib_object(r"d:\x\hello.obj"), "hello.obj");
        assert_eq!(
            lib_object(r"LIBCMT.lib(D:\a\objr\amd64\exe_main.obj)"),
            "LIBCMT:exe_main.obj"
        );
        assert_eq!(
            lib_object("kernel32.lib(KERNEL32.dll)"),
            "kernel32:KERNEL32.dll"
        );
    }
}

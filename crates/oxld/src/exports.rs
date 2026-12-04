// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! DLL exports: `/EXPORT`, `.def` files, the export table (`.edata`) and the
//! import library (`/IMPLIB`).
//!
//! # What exports are
//!
//! A DLL lists the functions and variables other modules may use in its
//! *export table*. When a program that imports `add` from `math.dll` starts,
//! the Windows loader opens `math.dll`, looks `add` up in that table and writes
//! the address it finds into the program's import address table (IAT).
//!
//! The export table (`IMAGE_EXPORT_DIRECTORY`, data directory 0) has:
//!
//! - the export directory: 40 bytes with the counts and RVAs below;
//! - the export address table (EAT): one u32 RVA per ordinal, indexed by
//!   `ordinal - OrdinalBase`. An *ordinal* is a 16-bit export number;
//!   importers may use it instead of the name (e.g. `GetProcAddress(h, (LPCSTR)5)`);
//! - the name pointer table: RVAs of the export names, **sorted** (the loader
//!   binary-searches it with `strcmp`), and the parallel ordinal table: for
//!   each name, its index into the EAT;
//! - the strings: DLL name, export names and forwarder strings.
//!
//! A *forwarder* is an export whose EAT entry points at a string such as
//! `"NTDLL.RtlAllocateHeap"` instead of code: the loader resolves it in the
//! other DLL. e.g. kernel32's `HeapAlloc` is forwarded to ntdll.
//!
//! # Where exports come from
//!
//! - `/EXPORT:...` on the command line;
//! - the `EXPORTS` section of a `.def` file (`/DEF:`), e.g. from rustc;
//! - `/EXPORT:...` directives in objects: `__declspec(dllexport) int add(int, int);`
//!   makes cl.exe put `/EXPORT:add` into the object's `.drectve`.
//!
//! Design and edge-case rules (deduplication, ordinal assignment) follow lld.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: lld/COFF/Driver.cpp, lld/COFF/DLL.cpp, lld/COFF/SymbolTable.cpp, llvm/lib/Object/COFFModuleDefinition.cpp)

use std::path::Path;

use oxld_coff::builder::{
    archive, import_descriptor, import_descriptor_names, import_object, null_import_descriptor,
    null_thunk,
};
use oxld_coff::bytes::{put_u16, put_u32};
use oxld_coff::consts::Machine;
use oxld_coff::import::ImportNameType;

use crate::config::{Config, parse_int, parse_size_pair};
use crate::diag::Diag;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::SymId;
use crate::layout::{Addr, Layout};
use crate::mangle;
use crate::resolve::Linker;
use crate::{bail, err};

/// One export request, as written in `/EXPORT` or a `.def` file.
///
/// e.g. `/EXPORT:plus=add,@3,DATA` => `name = "plus"`, `internal = "add"`,
/// `ordinal = 3`, `data = true`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportSpec {
    /// Name other modules see (the name in the export table).
    pub name: String,
    /// Symbol in this image that the export refers to; usually equals `name`.
    pub internal: String,
    /// For a forwarder: `"OTHERDLL.func"` (or `"OTHERDLL.#12"` by ordinal).
    /// Written as `/EXPORT:name=OTHERDLL.func`: a `.` in the target means forwarding.
    pub forward_to: Option<String>,
    /// Requested ordinal (1..=65535), or 0 = assign one automatically.
    pub ordinal: u16,
    /// `NONAME`: export by ordinal only (no entry in the name table).
    pub noname: bool,
    /// `DATA`: a variable, not a function. Importers get only `__imp_name`
    /// (a pointer to the variable), no call thunk `name`.
    pub data: bool,
    /// `PRIVATE`: exported, but left out of the import library.
    pub private: bool,
}

impl ExportSpec {
    /// Parses the value of `/EXPORT:`:
    /// `entryname[=internal][,@ordinal[,NONAME]][,DATA][,PRIVATE]`.
    pub fn parse(v: &str) -> Result<Self> {
        let syntax = || {
            err!(
                "LINK",
                Lnk::OptionSyntax,
                "syntax error in option 'EXPORT:{v}'"
            )
        };
        let mut parts = v.split(',');
        let head = parts.next().unwrap_or("");
        let mut e = match head.split_once('=') {
            Some((name, target)) => Self::with_target(name, target),
            None => Self::with_target(head, head),
        };
        if e.name.is_empty() || e.internal.is_empty() {
            return Err(syntax());
        }
        for p in parts {
            if let Some(n) = p.strip_prefix('@') {
                e.ordinal = parse_ordinal(n).ok_or_else(syntax)?;
                continue;
            }
            match p.to_ascii_uppercase().as_str() {
                "NONAME" => e.noname = true,
                "DATA" | "CONSTANT" => e.data = true,
                "PRIVATE" => e.private = true,
                _ => return Err(syntax()),
            }
        }
        if e.noname && e.ordinal == 0 {
            // An export with neither a name nor a number could not be imported.
            bail!(
                "LINK",
                Lnk::OptionSyntax,
                "'{v}': NONAME requires an ordinal (@n)"
            );
        }
        Ok(e)
    }

    /// x86: turns the plain C names of a `/EXPORT` option or `.def` line into
    /// symbol names, e.g. `add` => `_add` (see [`crate::mangle`]). Names the
    /// user wrote decorated (`_add@8`) and forwarder targets stay.
    pub(crate) fn decorate_x86(&mut self) {
        self.name = mangle::decorate(&self.name);
        if self.forward_to.is_none() {
            self.internal = mangle::decorate(&self.internal);
        }
    }

    /// `name=target`: a target containing `.` is a forwarder (`DLL.func`).
    fn with_target(name: &str, target: &str) -> Self {
        let forward = name != target && target.contains('.');
        Self {
            name: name.to_string(),
            internal: target.to_string(),
            forward_to: forward.then(|| target.to_string()),
            ..Self::default()
        }
    }
}

/// Parses an ordinal: 1..=65535 (0 is reserved for "none").
fn parse_ordinal(s: &str) -> Option<u16> {
    parse_int(s)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&n| n != 0)
}

// ---------------------------------------------------------------------------
// Module-definition (.def) files
// ---------------------------------------------------------------------------

/// The parts of a `.def` file oxld uses.
///
/// e.g.
///
/// ```text
/// LIBRARY math          ; output is math.dll, implies /DLL
/// EXPORTS
///     add               ; export `add`
///     plus = add @5     ; export `add` again as `plus` with ordinal 5
///     counter DATA      ; a variable
/// ```
#[derive(Debug, Default, PartialEq)]
pub struct DefFile {
    /// `LIBRARY [name]` (true) or `NAME [name]` (false), if present.
    pub is_dll: Option<bool>,
    /// The name after `LIBRARY`/`NAME`, with `.dll`/`.exe` appended if it has no extension.
    pub output_name: Option<String>,
    /// `BASE=address` after `LIBRARY`/`NAME`.
    pub base: Option<u64>,
    /// `STACKSIZE reserve[,commit]`.
    pub stack: Option<(u64, u64)>,
    /// `HEAPSIZE reserve[,commit]`.
    pub heap: Option<(u64, u64)>,
    pub exports: Vec<ExportSpec>,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    /// `=`
    Eq,
    /// `==`: "export as" (import-library-only rename); not supported.
    EqEq,
    /// `,`
    Comma,
    /// `@` (introduces an ordinal).
    At,
}

/// Splits a `.def` file into tokens. `;` starts a comment; `"..."` quotes a name.
///
/// `@` is special only at the start of a token, because C++ decorated names
/// contain it in the middle (e.g. `?add@@YAHHH@Z`).
fn def_tokens(text: &str) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut it = text.chars().peekable();
    while let Some(&c) = it.peek() {
        match c {
            ';' => while it.next_if(|&c| c != '\n').is_some() {},
            c if c.is_whitespace() => {
                it.next();
            }
            '=' => {
                it.next();
                toks.push(if it.next_if_eq(&'=').is_some() {
                    Tok::EqEq
                } else {
                    Tok::Eq
                });
            }
            ',' => {
                it.next();
                toks.push(Tok::Comma);
            }
            '@' => {
                it.next();
                toks.push(Tok::At);
            }
            '"' => {
                it.next();
                let mut s = String::new();
                while let Some(c) = it.next_if(|&c| c != '"') {
                    s.push(c);
                }
                it.next(); // closing quote (if any)
                toks.push(Tok::Ident(s));
            }
            _ => {
                let mut s = String::new();
                while let Some(c) = it.next_if(|&c| !c.is_whitespace() && !"=,;\"".contains(c)) {
                    s.push(c);
                }
                toks.push(Tok::Ident(s));
            }
        }
    }
    toks
}

/// Statement keywords; an identifier equal to one of these ends the `EXPORTS` list.
const DEF_KEYWORDS: &[&str] = &[
    "LIBRARY",
    "NAME",
    "EXPORTS",
    "HEAPSIZE",
    "STACKSIZE",
    "VERSION",
    "SECTIONS",
    "SEGMENTS",
    "DESCRIPTION",
    "STUB",
];

/// Parses a `.def` file. `origin` (the file name) is used in diagnostics.
pub(crate) fn parse_def(origin: &str, text: &str, diag: &Diag) -> Result<DefFile> {
    let toks = def_tokens(text);
    let mut def = DefFile::default();
    let mut i = 0usize;
    // `i` only grows and is bounds-checked by `get`; `+ 1` cannot overflow
    // because `i < toks.len() <= isize::MAX` whenever it is incremented.
    let ident = |i: usize| match toks.get(i) {
        Some(Tok::Ident(s)) => Some(s.as_str()),
        _ => None,
    };
    let is_keyword = |i: usize| ident(i).is_some_and(|s| DEF_KEYWORDS.contains(&s));
    let syntax = |what: &str| err!(origin, Lnk::DefSyntax, "syntax error in '{what}' statement");

    while i < toks.len() {
        let Some(kw) = ident(i) else {
            return Err(syntax("?"));
        };
        i += 1;
        match kw {
            "LIBRARY" | "NAME" => {
                let dll = kw == "LIBRARY";
                def.is_dll = Some(dll);
                if let Some(name) = ident(i).filter(|_| !is_keyword(i)).filter(|s| *s != "BASE") {
                    let ext = if dll { ".dll" } else { ".exe" };
                    def.output_name = Some(if Path::new(name).extension().is_some() {
                        name.to_string()
                    } else {
                        format!("{name}{ext}")
                    });
                    i += 1;
                }
                if ident(i) == Some("BASE") {
                    if toks.get(i + 1) != Some(&Tok::Eq) {
                        return Err(syntax(kw));
                    }
                    def.base = Some(ident(i + 2).and_then(parse_int).ok_or_else(|| syntax(kw))?);
                    i += 3;
                }
            }
            "HEAPSIZE" | "STACKSIZE" => {
                let mut v = ident(i).ok_or_else(|| syntax(kw))?.to_string();
                i += 1;
                if toks.get(i) == Some(&Tok::Comma) {
                    v.push(',');
                    v.push_str(ident(i + 1).ok_or_else(|| syntax(kw))?);
                    i += 2;
                }
                let pair = parse_size_pair(kw, &v, 0x1000)?;
                if kw == "HEAPSIZE" {
                    def.heap = Some(pair);
                } else {
                    def.stack = Some(pair);
                }
            }
            "VERSION" | "DESCRIPTION" | "STUB" => {
                // Informational only; skip the value.
                if ident(i).is_some() && !is_keyword(i) {
                    i += 1;
                }
            }
            "SECTIONS" | "SEGMENTS" => {
                diag.warn(
                    origin,
                    Lnk::StatementNotSupported,
                    format!("{kw} statement not supported; ignored"),
                );
                while i < toks.len() && !is_keyword(i) {
                    i += 1;
                }
            }
            "EXPORTS" => {
                while let Some(name) = ident(i).filter(|_| !is_keyword(i)) {
                    i += 1;
                    let mut e = ExportSpec::with_target(name, name);
                    match toks.get(i) {
                        Some(Tok::Eq) => {
                            let target = ident(i + 1).ok_or_else(|| syntax("EXPORTS"))?;
                            e = ExportSpec::with_target(name, target);
                            i += 2;
                        }
                        Some(Tok::EqEq) => {
                            diag.warn(
                                origin,
                                Lnk::StatementNotSupported,
                                format!("'==' (EXPORTAS) for '{name}' not supported; ignored"),
                            );
                            i += 2;
                        }
                        _ => {}
                    }
                    if toks.get(i) == Some(&Tok::At) {
                        e.ordinal = ident(i + 1)
                            .and_then(parse_ordinal)
                            .ok_or_else(|| syntax("EXPORTS"))?;
                        i += 2;
                    }
                    loop {
                        match ident(i) {
                            Some("NONAME") => e.noname = true,
                            Some("DATA" | "CONSTANT") => e.data = true,
                            Some("PRIVATE") => e.private = true,
                            _ => break,
                        }
                        i += 1;
                    }
                    if e.noname && e.ordinal == 0 {
                        return Err(syntax("EXPORTS"));
                    }
                    def.exports.push(e);
                }
            }
            _ => bail!(origin, Lnk::DefSyntax, "syntax error in '{kw}' statement"),
        }
    }
    Ok(def)
}

/// Reads `/DEF:` (if any) and applies it to `config`: exports, `/DLL`, output
/// name, base address, stack and heap sizes. Command-line values win.
pub fn load_def_file(config: &mut Config) -> Result<()> {
    let Some(path) = config.def_file.clone() else {
        return Ok(());
    };
    let origin = path.display().to_string();
    let bytes = std::fs::read(&path).map_err(|e| {
        err!(
            "LINK",
            Lnk::CannotOpenFile,
            "cannot open file '{origin}': {e}"
        )
    })?;
    let def = parse_def(&origin, &crate::cmdline::decode_text(&bytes), &config.diag)?;
    if def.is_dll == Some(true) {
        config.dll = true;
    }
    if config.out.is_none() {
        config.out = def.output_name.map(Into::into);
    }
    config.image_base = config.image_base.or(def.base);
    if let Some(s) = def.stack {
        config.stack = s;
    }
    if let Some(h) = def.heap {
        config.heap = h;
    }
    // `.def` exports come before `/EXPORT` options; both have the same priority.
    let mut exports = def.exports;
    exports.append(&mut config.exports);
    config.exports = exports;
    Ok(())
}

// ---------------------------------------------------------------------------
// Final export list
// ---------------------------------------------------------------------------

/// Where an export request came from. Higher wins when the same name is
/// exported twice with different attributes (link.exe lets `/DEF` and
/// `/EXPORT` silently override object directives).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExportSource {
    Directive,
    CommandLine,
}

/// An export request plus the symbol it refers to.
#[derive(Debug, Clone)]
pub struct Export {
    pub spec: ExportSpec,
    /// The internal symbol, or `SymId::NONE` for a forwarder.
    pub sym: SymId,
    /// The symbol importers use, in the import library: `spec.name` except
    /// on x86, e.g. `_add` or `_add@8` for the export `add` (see [`import_symbol`]).
    pub import_symbol: String,
}

/// Deduplicates, sorts by name and assigns ordinals.
///
/// Ordinals: explicit ones are kept; the others get `max + 1`, `max + 2`, ...
/// in the order of the import library symbols (lld's rule; link.exe also
/// fills from 1 upward). That is the name order, except on x86 where e.g.
/// `@f@4` (fastcall) sorts before `_g` (cdecl).
///
/// `symbol_of`: the symbol an export resolved to (e.g. `_add@8` for a `.def`
/// line `add`), or the forwarder target's (`_Sleep@4` for `KERNEL32.Sleep`),
/// if known; used on x86 for the import library symbol.
pub(crate) fn finalize(
    requests: Vec<(ExportSpec, ExportSource, SymId)>,
    machine: Machine,
    symbol_of: impl Fn(&ExportSpec, SymId) -> Option<String>,
    diag: &Diag,
) -> Result<Vec<Export>> {
    let mut out: Vec<(Export, ExportSource)> = Vec::with_capacity(requests.len());
    let mut index: rustc_hash::FxHashMap<String, usize> = Default::default();
    for (spec, src, sym) in requests {
        match index.get(&spec.name) {
            None => {
                index.insert(spec.name.clone(), out.len());
                out.push((
                    Export {
                        spec,
                        sym,
                        import_symbol: String::new(),
                    },
                    src,
                ));
            }
            Some(&i) => {
                let (existing, existing_src) = &mut out[i];
                if existing.spec == spec || existing.spec.internal != spec.internal {
                    continue;
                }
                if src > *existing_src {
                    *existing = Export {
                        spec,
                        sym,
                        import_symbol: String::new(),
                    };
                    *existing_src = src;
                } else if src == *existing_src {
                    diag.warn(
                        "LINK",
                        Lnk::ExportSpecifiedMultipleTimes,
                        format!(
                            "export '{}' specified multiple times; using first specification",
                            spec.name
                        ),
                    );
                }
            }
        }
    }
    let mut exports: Vec<Export> = out.into_iter().map(|(e, _)| e).collect();
    for e in &mut exports {
        e.import_symbol = import_symbol(machine, &e.spec, symbol_of(&e.spec, e.sym));
        if machine == Machine::I386 {
            // e.g. `_add` => `add`: the name `GetProcAddress` looks up.
            e.spec.name = mangle::undecorate(&e.spec.name).to_string();
        }
    }

    let mut used = rustc_hash::FxHashSet::default();
    for e in exports.iter().filter(|e| e.spec.ordinal != 0) {
        if !used.insert(e.spec.ordinal) {
            bail!(
                "LINK",
                Lnk::InvalidOrdinal,
                "invalid ordinal number '{}' (used more than once, e.g. by '{}')",
                e.spec.ordinal,
                e.spec.name
            );
        }
    }
    // u32 so that `max + 1` past 65535 is detected instead of wrapping.
    let mut max: u32 = exports
        .iter()
        .map(|e| e.spec.ordinal as u32)
        .max()
        .unwrap_or(0);
    exports.sort_by(|a, b| a.import_symbol.cmp(&b.import_symbol));
    for e in exports.iter_mut().filter(|e| e.spec.ordinal == 0) {
        max = max.saturating_add(1); // `max` <= 65536 here, cannot saturate
        e.spec.ordinal = u16::try_from(max).map_err(|_| {
            err!(
                "LINK",
                Lnk::InvalidOrdinal,
                "too many exported symbols (max 65535)"
            )
        })?;
    }
    // Byte-wise order = the `strcmp` order the loader's binary search expects.
    exports.sort_by(|a, b| a.spec.name.as_bytes().cmp(b.spec.name.as_bytes()));
    Ok(exports)
}

/// The import library symbol of an export (x86: decorated like the symbol
/// it resolved to; see [`mangle::replace`]).
///
/// e.g. `.def` line `plus = add` with `add` defined as `_add@8` => `_plus@8`;
/// a forwarder `fwd = KERNEL32.Sleep` with `_Sleep@4` in kernel32.lib =>
/// `_fwd@4` (link.exe looks the target up the same way).
fn import_symbol(machine: Machine, spec: &ExportSpec, resolved: Option<String>) -> String {
    if machine != Machine::I386 {
        return spec.name.clone();
    }
    let from = match &spec.forward_to {
        Some(f) => mangle::decorate(f.rsplit_once('.').map_or(f.as_str(), |(_, func)| func)),
        None => spec.internal.clone(),
    };
    resolved
        .and_then(|sym| mangle::replace(&sym, &from, &spec.name))
        .unwrap_or_else(|| spec.name.clone())
}

// ---------------------------------------------------------------------------
// The export table (.edata)
// ---------------------------------------------------------------------------

/// Pre-computed layout of the export table chunk: all offsets are relative to
/// the start of the chunk. Built before addresses are known (only sizes are
/// needed), written once they are.
///
/// Order inside the chunk (same as link.exe):
/// directory (40) | EAT (4 x n) | name pointers (4 x k) | ordinals (2 x k) |
/// DLL name | export names | forwarder strings.
#[derive(Debug)]
pub struct ExportTable {
    pub size: u32,
    base_ordinal: u16,
    /// Entries in the EAT: `max ordinal - base + 1`.
    eat_len: u32,
    eat_off: u32,
    names_off: u32,
    ords_off: u32,
    dll_name_off: u32,
    dll_name: String,
    /// Per export: offset of its name string (unused for NONAME).
    name_str_off: Vec<u32>,
    /// Per export: offset of its forwarder string (unused if not a forwarder).
    fwd_str_off: Vec<u32>,
    /// Number of exports with a name.
    named: u32,
}

impl ExportTable {
    /// Lays out the table for `exports` (already finalized). `None` if empty.
    pub fn build(exports: &[Export], dll_name: &str) -> Result<Option<Self>> {
        if exports.is_empty() {
            return Ok(None);
        }
        let too_big = || err!("LINK", Lnk::ImageTooLarge, "export table too large");
        // All counts are <= 65535 (ordinals are u16), so `* 4` fits; names
        // are arbitrary strings, so the running offset uses `checked_add`.
        let base = exports.iter().map(|e| e.spec.ordinal).min().unwrap_or(1);
        let max = exports.iter().map(|e| e.spec.ordinal).max().unwrap_or(1);
        let eat_len = u32::from(max) - u32::from(base) + 1; // max >= base
        let named = exports.iter().filter(|e| !e.spec.noname).count() as u32; // <= 65535
        let eat_off = 40u32;
        let names_off = eat_off + eat_len * 4;
        let ords_off = names_off + named * 4;
        let dll_name_off = ords_off + named * 2;
        let mut off = dll_name_off;
        let mut push_str = |s: &str| -> Result<u32> {
            let at = off;
            let len = u32::try_from(s.len()).map_err(|_| too_big())?;
            off = off
                .checked_add(len)
                .and_then(|o| o.checked_add(1))
                .ok_or_else(too_big)?;
            Ok(at)
        };
        push_str(dll_name)?;
        let mut name_str_off = Vec::with_capacity(exports.len());
        for e in exports {
            name_str_off.push(if e.spec.noname {
                0
            } else {
                push_str(&e.spec.name)?
            });
        }
        let mut fwd_str_off = Vec::with_capacity(exports.len());
        for e in exports {
            fwd_str_off.push(match &e.spec.forward_to {
                Some(f) => push_str(f)?,
                None => 0,
            });
        }
        Ok(Some(Self {
            size: off,
            base_ordinal: base,
            eat_len,
            eat_off,
            names_off,
            ords_off,
            dll_name_off,
            dll_name: dll_name.to_string(),
            name_str_off,
            fwd_str_off,
            named,
        }))
    }

    /// Writes the table into `out` (exactly `self.size` bytes) placed at `rva`.
    pub fn write(&self, lk: &Linker, layout: &Layout, out: &mut [u8], rva: u32) {
        out.fill(0);
        // All offsets are < `self.size`, which fits in the image (< 2 GiB) together
        // with `rva`, so `rva + off` cannot overflow; wrapping_add documents that.
        let at = |off: u32| rva.wrapping_add(off);
        let mut put_str = |off: u32, s: &str| {
            let o = off as usize;
            out[o..o + s.len()].copy_from_slice(s.as_bytes());
            out[o + s.len()] = 0;
        };
        put_str(self.dll_name_off, &self.dll_name);
        for (i, e) in lk.exports.iter().enumerate() {
            if !e.spec.noname {
                put_str(self.name_str_off[i], &e.spec.name);
            }
            if let Some(f) = &e.spec.forward_to {
                put_str(self.fwd_str_off[i], f);
            }
        }

        let dir = &mut out[..40];
        put_u32(dir, 12, at(self.dll_name_off)); // Name
        put_u32(dir, 16, u32::from(self.base_ordinal)); // Base
        put_u32(dir, 20, self.eat_len); // NumberOfFunctions
        put_u32(dir, 24, self.named); // NumberOfNames
        put_u32(dir, 28, at(self.eat_off)); // AddressOfFunctions
        put_u32(dir, 32, at(self.names_off)); // AddressOfNames
        put_u32(dir, 36, at(self.ords_off)); // AddressOfNameOrdinals

        let mut k = 0u32; // index among named exports (they are in name order)
        for (i, e) in lk.exports.iter().enumerate() {
            // `ordinal >= base` (base is the minimum), so no underflow.
            let slot = u32::from(e.spec.ordinal - self.base_ordinal);
            let target = match e.spec.forward_to {
                Some(_) => at(self.fwd_str_off[i]),
                None => match layout.global_addr(lk, e.sym) {
                    Addr::Rva(r) => r,
                    // An absolute symbol has no RVA; link.exe stores its value.
                    Addr::Abs(v) => v as u32,
                    Addr::Undefined => 0, // already reported as unresolved
                },
            };
            put_u32(out, (self.eat_off + slot * 4) as usize, target);
            if !e.spec.noname {
                put_u32(
                    out,
                    (self.names_off + k * 4) as usize,
                    at(self.name_str_off[i]),
                );
                put_u16(
                    out,
                    (self.ords_off + k * 2) as usize,
                    e.spec.ordinal - self.base_ordinal,
                );
                k += 1; // <= named <= 65535
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Import library
// ---------------------------------------------------------------------------

/// Builds the import library for `dll` (e.g. `math.dll`): what other programs
/// link against to call these exports.
///
/// Members: the three descriptor objects, then one short import object per
/// non-PRIVATE export defining `__imp_name` (the IAT slot) and, for
/// functions, `name` (the call thunk).
pub fn import_library(machine: Machine, dll: &str, exports: &[Export]) -> Vec<u8> {
    let (desc, null_desc, null_thunk_name) = import_descriptor_names(dll);
    let mut objs: Vec<(Vec<u8>, Vec<String>)> = vec![
        (import_descriptor(machine, dll), vec![desc]),
        (null_import_descriptor(machine), vec![null_desc.to_string()]),
        (null_thunk(machine, dll), vec![null_thunk_name]),
    ];
    // Hint = index into the name pointer table (the loader tries it first):
    // counted in name order, while the members follow the symbol order
    // (like link.exe; the two differ on x86, e.g. `@f@4` before `_g`).
    let mut hint = 0u16;
    let mut hinted: Vec<(&Export, u16)> = Vec::with_capacity(exports.len());
    for e in exports {
        hinted.push((e, hint));
        if !e.spec.noname {
            hint = hint.wrapping_add(1); // <= 65535 named exports: no wrap
        }
    }
    hinted.sort_by(|(a, _), (b, _)| a.import_symbol.cmp(&b.import_symbol));
    for (e, hint) in hinted {
        let s = &e.spec;
        if !s.private {
            // Short import "Type" field: bits 0-1 = kind (0 code, 1 data),
            // bits 2-4 = name type: how the importer gets the export name
            // from the symbol (e.g. x86 `_add` => `add`; see `mangle`).
            let kind = u16::from(s.data);
            let (name_type, hint_or_ord) = if s.noname {
                (ImportNameType::Ordinal, s.ordinal)
            } else {
                (mangle::import_name_type(&e.import_symbol, &s.name), hint)
            };
            let typ = kind | name_type.as_u16() << 2;
            let obj = import_object(machine, &e.import_symbol, dll, hint_or_ord, typ);
            let mut syms = vec![format!("__imp_{}", e.import_symbol)];
            if !s.data {
                syms.push(e.import_symbol.clone());
            }
            objs.push((obj, syms));
        }
    }
    let syms: Vec<Vec<&str>> = objs
        .iter()
        .map(|(_, s)| s.iter().map(String::as_str).collect())
        .collect();
    let members: Vec<(&str, &[u8], &[&str])> = objs
        .iter()
        .zip(&syms)
        .map(|((data, _), s)| (dll, data.as_slice(), s.as_slice()))
        .collect();
    archive(&members)
}

/// Writes the import library if there are exports and `/NOIMPLIB` is not set.
///
/// e.g. `/OUT:math.dll` => `math.lib` (or the `/IMPLIB:` path).
pub fn write_import_library(lk: &Linker, out: &Path) -> Result<()> {
    if lk.exports.is_empty() || lk.config.no_implib {
        return Ok(());
    }
    let path = lk
        .config
        .implib
        .clone()
        .unwrap_or_else(|| out.with_extension("lib"));
    let dll = dll_name(out);
    let bytes = import_library(lk.machine, &dll, &lk.exports);
    std::fs::write(&path, bytes).map_err(|e| {
        err!(
            "LINK",
            Lnk::CannotOpenFile,
            "cannot open file '{}': {e}",
            path.display()
        )
    })
}

/// The DLL name recorded in the export table and import library: the output file name.
/// e.g. `C:\out\math.dll` => `math.dll`.
pub fn dll_name(out: &Path) -> String {
    out.file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_option_syntax() {
        let e = ExportSpec::parse("plus=add,@3,DATA,PRIVATE").unwrap();
        assert_eq!((e.name.as_str(), e.internal.as_str()), ("plus", "add"));
        assert_eq!(
            (e.ordinal, e.data, e.private, e.noname),
            (3, true, true, false)
        );
        assert_eq!(e.forward_to, None);

        let f = ExportSpec::parse("HeapAlloc=NTDLL.RtlAllocateHeap").unwrap();
        assert_eq!(f.forward_to.as_deref(), Some("NTDLL.RtlAllocateHeap"));

        assert!(
            ExportSpec::parse("x,NONAME").is_err(),
            "NONAME needs an ordinal"
        );
        assert!(ExportSpec::parse("x,@0").is_err(), "ordinal 0 is invalid");
        assert!(ExportSpec::parse("x,@65536").is_err());
        assert!(ExportSpec::parse("x,BOGUS").is_err());
        let cpp = ExportSpec::parse("?add@@YAHHH@Z").unwrap();
        assert_eq!(cpp.internal, "?add@@YAHHH@Z");
    }

    #[test]
    fn def_file_syntax() {
        let def = parse_def(
            "t.def",
            "; comment\nLIBRARY math BASE=0x10000000\nSTACKSIZE 0x200000,0x2000\nEXPORTS\n  add\n  plus = add @5 NONAME\n  \"counter\" DATA PRIVATE\n  ?f@@YAXXZ\n",
            &Diag::default(),
        )
        .unwrap();
        assert_eq!(def.is_dll, Some(true));
        assert_eq!(def.output_name.as_deref(), Some("math.dll"));
        assert_eq!(def.base, Some(0x1000_0000));
        assert_eq!(def.stack, Some((0x20_0000, 0x2000)));
        let names: Vec<_> = def.exports.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["add", "plus", "counter", "?f@@YAXXZ"]);
        assert_eq!((def.exports[1].ordinal, def.exports[1].noname), (5, true));
        assert_eq!(def.exports[1].internal, "add");
        assert!(def.exports[2].data && def.exports[2].private);

        // rustc's style: bare LIBRARY, one export per line.
        let def = parse_def("r.def", "LIBRARY\nEXPORTS\n    rust_fn\n", &Diag::default()).unwrap();
        assert_eq!((def.is_dll, def.output_name), (Some(true), None));
        assert_eq!(def.exports.len(), 1);

        assert!(parse_def("bad.def", "EXPORTS\n x @\n", &Diag::default()).is_err());
        assert!(parse_def("bad.def", "BOGUS\n", &Diag::default()).is_err());
    }

    #[test]
    fn ordinals_and_dedup() {
        let spec = |n: &str, ord: u16| ExportSpec {
            ordinal: ord,
            ..ExportSpec::with_target(n, n)
        };
        let s = SymId::NONE;
        let ex = finalize(
            vec![
                (spec("b", 0), ExportSource::Directive, s),
                (spec("a", 7), ExportSource::CommandLine, s),
                (spec("c", 0), ExportSource::CommandLine, s),
                // Same export from /DEF overrides the directive's attributes.
                (
                    ExportSpec {
                        data: true,
                        ..spec("b", 0)
                    },
                    ExportSource::CommandLine,
                    s,
                ),
            ],
            Machine::Amd64,
            |_, _| None,
            &Diag::default(),
        )
        .unwrap();
        let got: Vec<_> = ex
            .iter()
            .map(|e| (e.spec.name.as_str(), e.spec.ordinal))
            .collect();
        assert_eq!(
            got,
            [("a", 7), ("b", 8), ("c", 9)],
            "sorted; auto = max + 1..."
        );
        assert!(ex[1].spec.data, "higher-priority source wins");

        assert!(
            finalize(
                vec![
                    (spec("a", 3), ExportSource::CommandLine, s),
                    (spec("b", 3), ExportSource::CommandLine, s),
                ],
                Machine::Amd64,
                |_, _| None,
                &Diag::default()
            )
            .is_err(),
            "duplicate explicit ordinal"
        );
        assert!(
            finalize(
                vec![
                    (spec("a", 65535), ExportSource::CommandLine, s),
                    (spec("b", 0), ExportSource::CommandLine, s),
                ],
                Machine::Amd64,
                |_, _| None,
                &Diag::default()
            )
            .is_err()
        );
    }

    #[test]
    fn import_library_members() {
        let mk = |n: &str, data: bool, private: bool| Export {
            spec: ExportSpec {
                data,
                private,
                ordinal: 1,
                ..ExportSpec::with_target(n, n)
            },
            sym: SymId::NONE,
            import_symbol: n.into(),
        };
        let lib = import_library(
            Machine::Amd64,
            "math.dll",
            &[
                mk("add", false, false),
                mk("counter", true, false),
                mk("hidden", false, true),
            ],
        );
        let ar = oxld_coff::archive::Archive::parse(&lib).unwrap();
        let mut syms: Vec<&str> = ar.symbols.iter().map(|(s, _)| *s).collect();
        syms.sort_unstable();
        assert_eq!(
            syms,
            [
                "__IMPORT_DESCRIPTOR_math",
                "__NULL_IMPORT_DESCRIPTOR",
                "__imp_add",
                "__imp_counter",
                "add",
                "\x7fmath_NULL_THUNK_DATA",
            ]
        );
    }
}

// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! oxld: a link.exe-compatible PE/COFF linker, usable as a library.
//!
//! Linker terms used in the code (RVA, COMDAT, IAT, thunk, CFG, ...) are
//! explained in `docs/glossary.md` at the repository root.
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! // Same arguments as link.exe; diagnostics go to the handler, not stderr.
//! let result = oxld::link(
//!     &["/nologo", "/OUT:hello.exe", "hello.obj", "kernel32.lib"],
//!     Arc::new(|d: &oxld::Diagnostic| eprintln!("{d}")),
//! );
//! if let Err(e) = result {
//!     eprintln!("link failed: {e}");
//! }
//! ```
//!
//! <div class="warning">
//!
//! Every link leaks its memory and keeps its input files mapped (and, on
//! Windows, locked) until the process exits; see [`link`].
//!
//! </div>
//!
//! # Pipeline
//!
//! ```text
//! args ──► cmdline (rsp, LINK env) ──► Config
//!      ──► resolve: load .obj / .lib, resolve symbols, pull archive members
//!      ──► scan:    find referenced symbols, report undefined ones
//!      ──► layout:  group sections, assign RVAs and file offsets
//!      ──► write:   headers + section data + relocations + .reloc
//! ```
//!
//! Usage is the same as link.exe, e.g.:
//!
//! ```text
//! oxld /nologo /SUBSYSTEM:CONSOLE /OUT:hello.exe hello.obj kernel32.lib
//! ```
//!
//! The library/executable split follows mold (`elf/lib.rs`, `cli/main.rs`).
//! SPDX-License-Identifier: MIT (mold: elf/lib.rs, cli/main.rs)

mod arch;
mod cmdline;
mod config;
mod delayimp;
mod diag;
mod error;
mod exports;
mod gc;
mod guard;
mod icf;
mod ids;
mod imports;
mod layout;
mod lto;
mod mangle;
mod map;
mod pdb;
mod resolve;
mod resources;
mod rva_table;
mod safeseh;
mod symtab;
mod typemerge;
mod writer;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

pub use crate::diag::{Diagnostic, DiagnosticHandler, Severity, StderrHandler};
pub use crate::error::{Error, Lnk};

use oxld_coff::consts::Machine;

use crate::arch::{Arch, X64, X86};
use crate::config::Config;
use crate::diag::Diag;
use crate::error::Result;
use crate::ids::{IndexVec, SymId};
use crate::resolve::Linker;

/// Links like `link.exe <args>`: same options, inputs and outputs.
///
/// - `args`: the command line without the program name. `@file` response
///   files and the `LINK` / `_LINK_` environment variables are expanded, and
///   `LIB` is searched for libraries, exactly like the `oxld` executable does.
/// - `handler`: receives every warning, error and `/VERBOSE` / `/TIME` line
///   (see [`DiagnosticHandler`]); nothing is printed.
///
/// Returns the error that stopped the link. Errors reported before it (e.g.
/// each of several duplicate symbols) went to `handler` first.
///
/// # Notes
///
/// Each link leaks its memory on purpose, like the `oxld` executable: input
/// files stay memory-mapped, and parsed data stays allocated, until the process
/// exits. Freeing hundreds of thousands of small allocations would only slow the
/// link down. When using oxld as a library this means:
///
/// - memory use grows with every link in the same process;
/// - on Windows, a mapped file cannot be overwritten or deleted, so an input
///   (e.g. an `.obj` you rebuild) stays locked until the process exits.
///
/// Run links that must not have these effects in a child process. Also, the LLVM
/// options of LTO (`/OPT:LLDLTO`, `/MLLVM`) are taken from the first link in the
/// process that runs LTO.
pub fn link<S: AsRef<str>>(args: &[S], handler: Arc<dyn DiagnosticHandler>) -> Result<(), Error> {
    let args = args.iter().map(|a| a.as_ref().to_string()).collect();
    run(args, Diag::new(handler))
}

/// Reports phase timings for `/TIME`.
struct Timer {
    diag: Option<Diag>,
    start: Instant,
    last: Instant,
}

impl Timer {
    fn new(diag: Option<Diag>) -> Self {
        let now = Instant::now();
        Self {
            diag,
            start: now,
            last: now,
        }
    }

    fn phase(&mut self, name: &str) {
        if let Some(d) = &self.diag {
            let now = Instant::now();
            d.message(format_args!(
                "oxld: {name:<12} {:>8.3} ms",
                (now - self.last).as_secs_f64() * 1e3
            ));
            self.last = now;
        }
    }

    fn total(&self) {
        if let Some(d) = &self.diag {
            d.message(format_args!(
                "oxld: {:<12} {:>8.3} ms",
                "total",
                self.start.elapsed().as_secs_f64() * 1e3
            ));
        }
    }
}

fn run(args: Vec<String>, diag: Diag) -> Result<()> {
    let args = cmdline::expand_args(args)?;
    let mut config = Config::parse(&args, diag)?;
    exports::load_def_file(&mut config)?;
    let mut t = Timer::new(config.time.then(|| config.diag.clone()));

    let mut lk = Linker::new(config);
    lk.add_inputs()?;
    // After the inputs: the names depend on the machine they target
    // (`__ImageBase` is `___ImageBase` on x86).
    lk.define_linker_symbols();
    t.phase("read inputs");
    lk.infer_entry_and_subsystem()?;
    lk.resolve()?;
    lk.report_errors()?;
    t.phase("resolve");
    if lk.has_bitcode() {
        lk.run_lto()?;
        lk.report_errors()?;
        t.phase("lto");
    }
    lk.finalize_exports()?;

    // Reports undefined symbols over everything that was loaded (like link.exe,
    // also from code that /OPT:REF removes below).
    let mut referenced = layout::scan_references(&mut lk)?;
    t.phase("scan");
    if lk.config.gc_sections() {
        referenced = gc::mark_live(&mut lk)?;
        t.phase("gc");
    }
    if lk.config.icf() {
        icf::fold(&mut lk)?;
        t.phase("icf");
    }

    // From here on the work depends on the target machine: run the copy of
    // the remaining phases compiled for it (see `arch`).
    match lk.machine {
        Machine::Amd64 => finish::<X64>(lk, &referenced, t),
        Machine::I386 => {
            // Not ported to x86 yet: their stubs and symbol names differ.
            if !lk.config.delay_loads.is_empty() || lk.config.guard.enabled() {
                crate::bail!(
                    "LINK",
                    Lnk::MachineConflict,
                    "/DELAYLOAD and /GUARD are not supported for X86 yet"
                );
            }
            finish::<X86>(lk, &referenced, t)
        }
        m => crate::bail!(
            "LINK",
            Lnk::MachineConflict,
            "machine type {} is not supported yet",
            m.name()
        ),
    }
}

/// Layout, output and the PDB, for machine `A`.
fn finish<A: Arch>(mut lk: Linker, referenced: &IndexVec<SymId, bool>, mut t: Timer) -> Result<()> {
    // The output name is needed before layout: the export table records it.
    let out = lk.config.out.clone().unwrap_or_else(|| default_output(&lk));
    lk.config.out = Some(out.clone());
    lk.build_resources(&out)?;
    lk.guard = guard::collect(&mut lk);
    lk.safeseh = safeseh::collect(&lk)?;
    let mut layout = layout::layout::<A>(&mut lk, referenced)?;
    if let Some(mut g) = layout.guard.take() {
        let thunks = layout.delay_load_thunk_rvas();
        guard::finalize(&mut lk, &layout, &mut g, &thunks);
        layout.guard = Some(g);
    }
    if let Some(mut s) = layout.safeseh.take() {
        safeseh::finalize(&mut lk, &layout, &mut s);
        layout.safeseh = Some(s);
    }
    t.phase("layout");
    let relocs = writer::build_base_relocs::<A>(&lk, &layout)?;
    layout.add_reloc_section(relocs)?;
    t.phase("base relocs");

    let entry = match lk.entry {
        Some(id) => layout.global_addr(&lk, id),
        None => layout::Addr::Undefined,
    };
    // `/WX`: a warning that counts as an error stops the link before any
    // output is written (link.exe: LNK1218).
    if lk.config.diag.failed_by_wx() {
        crate::bail!(
            "LINK",
            Lnk::WarningAsError,
            "warning treated as error; no output file generated"
        );
    }
    let guid = writer::write::<A>(&lk, &layout, &out, entry)?;
    if lk.forced {
        lk.config.diag.warn(
            &out.display().to_string(),
            Lnk::ForcedImage,
            "image being generated due to /FORCE option; image may not run",
        );
    }
    exports::write_import_library(&lk, &out)?;
    if let Some(map) = &lk.config.map {
        let path = if map.as_os_str().is_empty() {
            out.with_extension("map")
        } else {
            map.clone()
        };
        map::write(&lk, &layout, &out, &path, entry)?;
    }
    t.phase("write");
    if let Some(guid) = guid {
        pdb::write::<A>(&lk, &layout, guid)?;
        t.phase("pdb");
    }
    t.total();
    // Skip running destructors for the (large) link state: the process is about
    // to exit and the OS reclaims everything at once. Freeing hundreds of
    // thousands of allocations one by one would only add time (mold does the same).
    std::mem::forget(layout);
    std::mem::forget(lk);
    Ok(())
}

/// Default `/OUT`: first input's stem + `.exe` / `.dll`.
/// e.g. `link foo.obj bar.obj` => `foo.exe`.
fn default_output(lk: &Linker) -> PathBuf {
    let first = lk
        .config
        .inputs
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("a"));
    first.with_extension(if lk.config.dll { "dll" } else { "exe" })
}

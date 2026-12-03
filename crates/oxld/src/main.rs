//! oxld: a link.exe-compatible PE/COFF linker.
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

mod cmdline;
mod config;
mod error;
mod exports;
mod gc;
mod icf;
mod ids;
mod imports;
mod layout;
mod pdb;
mod resolve;
mod resources;
mod symtab;
mod typemerge;
mod writer;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use crate::config::Config;
use crate::error::Result;
use crate::resolve::Linker;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Prints phase timings for `/TIME`.
struct Timer {
    enabled: bool,
    start: Instant,
    last: Instant,
}

impl Timer {
    fn new(enabled: bool) -> Self {
        let now = Instant::now();
        Self {
            enabled,
            start: now,
            last: now,
        }
    }

    fn phase(&mut self, name: &str) {
        if self.enabled {
            let now = Instant::now();
            eprintln!(
                "oxld: {name:<12} {:>8.3} ms",
                (now - self.last).as_secs_f64() * 1e3
            );
            self.last = now;
        }
    }

    fn total(&self) {
        if self.enabled {
            eprintln!(
                "oxld: {:<12} {:>8.3} ms",
                "total",
                self.start.elapsed().as_secs_f64() * 1e3
            );
        }
    }
}

fn run(args: Vec<String>) -> Result<()> {
    let args = cmdline::expand_args(args)?;
    if args.is_empty() {
        eprintln!("usage: oxld [options] [files] [@commandfile]");
        return Ok(());
    }
    let mut config = Config::parse(&args)?;
    exports::load_def_file(&mut config)?;
    let mut t = Timer::new(config.time);

    let mut lk = Linker::new(config);
    lk.define_linker_symbols();
    lk.add_inputs()?;
    t.phase("read inputs");
    lk.infer_entry_and_subsystem()?;
    lk.resolve()?;
    if !lk.errors.is_empty() {
        for e in &lk.errors {
            eprintln!("{e}");
        }
        crate::bail!("LINK", 1169, "one or more multiply defined symbols found");
    }
    lk.finalize_exports()?;
    t.phase("resolve");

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

    // The output name is needed before layout: the export table records it.
    let out = lk.config.out.clone().unwrap_or_else(|| default_output(&lk));
    lk.config.out = Some(out.clone());
    lk.build_resources(&out)?;
    let mut layout = layout::layout(&mut lk, &referenced)?;
    t.phase("layout");
    let relocs = writer::build_base_relocs(&lk, &layout)?;
    layout.add_reloc_section(relocs)?;
    t.phase("base relocs");

    let entry = match lk.entry {
        Some(id) => layout.global_addr(&lk, id),
        None => layout::Addr::Undefined,
    };
    let guid = writer::write(&lk, &layout, &out, entry)?;
    exports::write_import_library(&lk, &out)?;
    t.phase("write");
    if let Some(guid) = guid {
        pdb::write(&lk, &layout, guid)?;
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

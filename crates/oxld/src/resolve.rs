//! Loading input files and resolving symbols.
//!
//! Structure inspired by LLVM lld's COFF port (`lld/COFF/SymbolTable.cpp`,
//! `lld/COFF/InputFiles.cpp`, `lld/COFF/Driver.cpp`): archives contribute *lazy*
//! symbols and members are loaded on demand from a work queue.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! (No code was copied verbatim; this note records the design reference.)

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use oxld_coff::archive::{self, Archive};
use oxld_coff::consts::{
    IMAGE_SCN_LNK_COMDAT, IMAGE_SCN_LNK_INFO, IMAGE_SCN_LNK_REMOVE, IMAGE_SYM_ABSOLUTE, Machine,
    Subsystem, comdat_select, section_alignment, sym_class,
};
use oxld_coff::import::{self, ImportKind, ImportObject};
use oxld_coff::object::ObjectFile;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::config::{Config, Directives, normalize_lib_name};
use crate::diag::Diag;
use crate::error::Lnk;
use crate::error::{Error, Result};
use crate::exports::{Export, ExportSource, ExportSpec};
use crate::ids::{
    ArchiveId, BitcodeId, ChunkId, FileId, Idx, ImportId, IndexVec, SectionNumber, SymId,
};
use crate::symtab::{SymKind, SymbolTable, leak};
use crate::{bail, err};

/// One section of an input object, as the linker sees it.
#[derive(Debug)]
pub struct InputSection {
    /// e.g. `.text$mn`.
    pub name: &'static str,
    /// Raw bytes (empty for uninitialized data such as `.bss`).
    pub data: &'static [u8],
    /// Size in memory (for `.bss`, larger than `data.len()` which is 0).
    pub size: u32,
    pub characteristics: u32,
    pub align: u32,
    /// `false` if discarded (e.g. a duplicate COMDAT, `.drectve`, or unreferenced with `/OPT:REF`).
    pub live: bool,
    /// For an ASSOCIATIVE COMDAT: 0-based index of the section it belongs to
    /// (it lives and dies with that section), otherwise `u32::MAX`.
    /// e.g. the `.pdata` of an inline function points at the function's `.text$mn`.
    pub assoc_parent: u32,
    /// Chunk assigned by layout, or `ChunkId::NONE`.
    pub chunk: ChunkId,
}

impl InputSection {
    /// Whether this is a COMDAT section (subject to `/OPT:REF` garbage collection).
    pub fn is_comdat(&self) -> bool {
        self.characteristics & IMAGE_SCN_LNK_COMDAT != 0
    }
}

/// How a symbol-table index of an object file resolves.
#[derive(Debug, Clone, Copy)]
pub enum ObjSym {
    /// Not a symbol a relocation can point to (aux record, `.file`, ...).
    None,
    /// File-local symbol: section + byte offset. e.g. a C `static` variable or `$LN5` label.
    Local { section: SectionNumber, value: u32 },
    /// File-local absolute value.
    Abs(u32),
    /// External: look it up in the global symbol table.
    Global(SymId),
}

/// A loaded object file.
#[derive(Debug)]
pub struct ObjFile {
    /// Display name: `hello.obj` or `libcmt.lib(printf.obj)`.
    pub name: String,
    pub obj: ObjectFile<'static>,
    /// Indexed by `section_number - 1`.
    pub sections: Vec<InputSection>,
    /// Indexed by symbol table index.
    pub syms: Vec<ObjSym>,
    /// Value of the `@feat.00` symbol (0 if absent): compiler feature bits.
    /// e.g. `0x800` = compiled with `/guard:cf` (see [`crate::guard`]).
    pub feat00: u32,
}

/// A function or variable imported from a DLL.
#[derive(Debug)]
pub struct Import {
    /// e.g. `KERNEL32.dll`.
    pub dll: &'static str,
    /// Name in the DLL's export table, or `None` when importing by ordinal.
    pub name: Option<&'static str>,
    /// Ordinal (if `name` is `None`) or a hint (index guess into the DLL's name table).
    pub ordinal_or_hint: u16,
    /// Code/data/const. Data cannot be delay-loaded (LNK1194).
    pub kind: ImportKind,
    /// The `__imp_X` symbol.
    pub imp_sym: SymId,
    /// The thunk symbol `X`, for code imports.
    pub thunk_sym: Option<SymId>,
    /// The import library member it came from, e.g. `kernel32.lib(KERNEL32.dll)`.
    pub source: String,
}

struct ArchiveFile {
    path: PathBuf,
    ar: Archive<'static>,
    loaded: FxHashSet<u32>,
}

/// All link state shared by the phases. (mold calls this `Context`.)
pub struct Linker {
    pub config: Config,
    pub machine: Machine,
    pub files: IndexVec<FileId, ObjFile>,
    pub imports: IndexVec<ImportId, Import>,
    pub symtab: SymbolTable,
    /// Symbols that must be resolved regardless of references: entry point, `/INCLUDE`.
    pub roots: Vec<SymId>,
    /// `/MERGE` rules from the command line and directives.
    pub merges: Vec<(String, String)>,
    /// `__ImageBase` etc.; set by [`Linker::define_linker_symbols`].
    pub entry: Option<SymId>,

    archives: IndexVec<ArchiveId, ArchiveFile>,
    /// Library search path: `/LIBPATH` directories, then the `LIB` environment variable.
    lib_dirs: Vec<PathBuf>,
    /// Archive members waiting to be loaded: (archive, member header offset).
    queue: VecDeque<(ArchiveId, u32)>,
    /// Normalized names of libraries already added (to avoid adding twice).
    added_libs: FxHashSet<String>,
    /// Default libraries requested by `.drectve`, not yet added.
    pending_default_libs: Vec<String>,
    fail_if_mismatch: FxHashMap<String, (String, String)>,
    /// Non-fatal errors (e.g. duplicate symbols) collected so we can report them all.
    pub errors: Vec<Error>,
    /// Export requests in arrival order, with the symbol each refers to
    /// (`SymId::NONE` for forwarders). Turned into `exports` by [`Linker::finalize_exports`].
    export_requests: Vec<(ExportSpec, ExportSource, SymId)>,
    /// Final export list, sorted by name with ordinals assigned.
    pub exports: Vec<Export>,
    /// Resources from `.res` inputs, with the file each came from.
    pub resources: Vec<(String, oxld_coff::res::ResEntry<'static>)>,
    /// `/MANIFESTDEPENDENCY` values from the command line and directives, deduplicated.
    pub manifest_dependencies: Vec<String>,
    /// The `.rsrc` contents, built after resolution (see `main`), taken by layout.
    pub resource_table: Option<crate::resources::ResourceTable>,
    /// `/OPT:ICF` result: (folded section, section that replaces it), as
    /// (file, 0-based section index). Layout gives the folded section the
    /// replacement's address.
    pub icf_folds: Vec<((FileId, u32), (FileId, u32))>,
    /// Set when `/FORCE` let the link go on past an error (duplicate or
    /// undefined symbol): the output then gets warning LNK4088.
    pub forced: bool,
    /// `/GUARD:CF` tables, collected after `/OPT:REF`, taken by layout.
    pub guard: Option<crate::guard::GuardTables>,
    /// LLVM bitcode inputs, compiled together by [`Linker::run_lto`].
    bitcode: IndexVec<BitcodeId, crate::lto::BitcodeModule>,
    /// `LTO.dll`, loaded when the first bitcode input shows up.
    lto: Option<&'static crate::lto::LibLto>,
}

/// Memory-maps a file and leaks the mapping (see [`leak`] for why).
pub fn read_file(path: &Path) -> Result<&'static [u8]> {
    let open_err = |e: std::io::Error| {
        err!(
            "LINK",
            Lnk::CannotOpenInputFile,
            "cannot open input file '{}': {e}",
            path.display()
        )
    };
    let file = std::fs::File::open(path).map_err(open_err)?;
    let len = file.metadata().map_err(open_err)?.len();
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: the file must not be modified while we link; same assumption as every linker.
    let map = unsafe { memmap2::Mmap::map(&file) }.map_err(open_err)?;
    Ok(Box::leak(Box::new(map)))
}

impl Linker {
    pub fn new(config: Config) -> Self {
        let merges = config.merges.clone();
        let mut lib_dirs = config.libpaths.clone();
        if let Some(v) = std::env::var_os("LIB") {
            lib_dirs.extend(std::env::split_paths(&v).filter(|p| !p.as_os_str().is_empty()));
        }
        Self {
            machine: config.machine.unwrap_or(Machine::Unknown),
            config,
            files: IndexVec::new(),
            imports: IndexVec::new(),
            symtab: SymbolTable::default(),
            roots: Vec::new(),
            merges,
            entry: None,
            archives: IndexVec::new(),
            lib_dirs,
            queue: VecDeque::new(),
            added_libs: FxHashSet::default(),
            pending_default_libs: Vec::new(),
            fail_if_mismatch: FxHashMap::default(),
            errors: Vec::new(),
            export_requests: Vec::new(),
            exports: Vec::new(),
            resources: Vec::new(),
            manifest_dependencies: Vec::new(),
            resource_table: None,
            icf_folds: Vec::new(),
            forced: false,
            guard: None,
            bitcode: IndexVec::new(),
            lto: None,
        }
    }

    // -----------------------------------------------------------------------
    // Library search
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Adding inputs
    // -----------------------------------------------------------------------

    /// Merges an input that was read/parsed (possibly in parallel) by [`load_input`]
    /// or [`load_member`].
    fn merge_loaded(&mut self, loaded: Loaded) -> Result<()> {
        match loaded {
            Loaded::Archive { path, ar } => {
                self.added_libs
                    .insert(normalize_lib_name(&path.to_string_lossy()));
                self.register_archive(path, ar);
                Ok(())
            }
            Loaded::Object(p) => {
                if self.config.verbose {
                    self.config
                        .diag
                        .message(format_args!("    Loaded {}", p.name));
                }
                self.merge_object(*p)
            }
            Loaded::Import { display, imp } => self.merge_import(&display, imp),
            Loaded::Bitcode { display, data } => {
                if self.config.verbose {
                    self.config
                        .diag
                        .message(format_args!("    Loaded {display} (LLVM bitcode)"));
                }
                self.merge_bitcode(display, data)
            }
            Loaded::Resources { display, entries } => {
                self.resources
                    .extend(entries.into_iter().map(|e| (display.clone(), e)));
                Ok(())
            }
        }
    }

    /// Registers the archive's symbol index as lazy symbols.
    fn register_archive(&mut self, path: PathBuf, ar: Archive<'static>) {
        let archive_id = self.archives.next_id();
        for &(name, member) in &ar.symbols {
            let (id, new) = self.symtab.intern(name);
            let sym = self.symtab.get_mut(id);
            if new {
                sym.kind = SymKind::Lazy {
                    archive: archive_id,
                    member,
                };
            } else if sym.kind == SymKind::Undefined {
                // Someone already needs this symbol: load the member now.
                self.queue.push_back((archive_id, member));
            }
        }
        self.archives.push(ArchiveFile {
            path,
            ar,
            loaded: FxHashSet::default(),
        });
    }

    /// Loads every queued archive member.
    ///
    /// The queue is processed in *waves*: all members currently queued are
    /// parsed in parallel, then merged one by one in queue order. Merging may
    /// queue more members, which form the next wave. This is the same order a
    /// one-at-a-time FIFO would produce, so results are deterministic.
    fn load_queued_members(&mut self) -> Result<()> {
        while !self.queue.is_empty() {
            let mut wave = Vec::with_capacity(self.queue.len());
            for (a, m) in self.queue.drain(..) {
                if self.archives[a].loaded.insert(m) {
                    wave.push((a, m));
                }
            }
            let archives = &self.archives;
            let diag = &self.config.diag;
            let loaded: Vec<Result<Loaded>> = wave
                .par_iter()
                .map(|&(a, m)| load_member(&archives[a], m, diag))
                .collect();
            for l in loaded {
                self.merge_loaded(l?)?;
            }
        }
        Ok(())
    }

    /// Marks a symbol as referenced; if it is lazy, schedules its member for loading.
    fn reference(&mut self, id: SymId) {
        if let SymKind::Lazy { archive, member } = self.symtab.get(id).kind {
            self.symtab.get_mut(id).kind = SymKind::Undefined;
            self.queue.push_back((archive, member));
        }
    }

    /// Defines a regular symbol, reporting duplicates (LNK2005).
    fn define(&mut self, id: SymId, kind: SymKind, file_name: &str) {
        let sym = self.symtab.get_mut(id);
        match sym.kind {
            SymKind::Undefined
            | SymKind::Lazy { .. }
            | SymKind::Common { .. }
            | SymKind::Absolute {
                linker_defined: true,
                ..
            } => sym.kind = kind,
            SymKind::Defined { comdat: true, .. }
                if matches!(kind, SymKind::Defined { comdat: true, .. }) => {}
            // A weak bitcode definition (C++ inline function) yields to any
            // definition, and is ignored when one already exists: all copies
            // are equivalent (C++'s one-definition rule).
            SymKind::Defined { .. } | SymKind::Absolute { .. } | SymKind::Bitcode { .. }
                if matches!(kind, SymKind::Bitcode { weak: true, .. }) => {}
            SymKind::Bitcode { weak: true, .. } => sym.kind = kind,
            existing => {
                let name = sym.name;
                // link.exe names the object of the first definition.
                let first = match existing {
                    SymKind::Defined { file, .. } | SymKind::Common { file, .. } => {
                        self.files.get(file).map(|f| f.name.as_str())
                    }
                    SymKind::Bitcode { module, .. } => {
                        self.bitcode.get(module).map(|m| m.name.as_str())
                    }
                    _ => None,
                }
                .unwrap_or("another object");
                if self.config.force {
                    self.forced = true;
                    self.config.diag.warn(
                        file_name,
                        Lnk::AlreadyDefinedIgnored,
                        format_args!(
                            "{name} already defined in {first}; second definition ignored"
                        ),
                    );
                } else {
                    self.errors.push(err!(
                        file_name,
                        Lnk::AlreadyDefined,
                        "{name} already defined in {first}"
                    ));
                }
            }
        }
    }

    /// Adds a parsed short import object (member of an import library).
    fn merge_import(&mut self, display: &str, imp: ImportObject<'static>) -> Result<()> {
        self.check_machine(display, imp.machine)?;

        let import_id = self.imports.next_id();
        // `__imp_ExitProcess` -> IAT slot.
        let (imp_sym, _) = self
            .symtab
            .intern(leak(format!("__imp_{}", imp.symbol_name)));
        if matches!(
            self.symtab.get(imp_sym).kind,
            SymKind::Undefined | SymKind::Lazy { .. }
        ) {
            self.symtab.get_mut(imp_sym).kind = SymKind::Import(import_id);
        }
        // `ExitProcess` -> `jmp [__imp_ExitProcess]` thunk (functions only).
        let mut thunk_sym = None;
        if imp.kind == ImportKind::Code {
            let (id, _) = self.symtab.intern(imp.symbol_name);
            if matches!(
                self.symtab.get(id).kind,
                SymKind::Undefined | SymKind::Lazy { .. }
            ) {
                self.symtab.get_mut(id).kind = SymKind::Thunk(import_id);
                thunk_sym = Some(id);
            }
        }
        self.imports.push(Import {
            dll: imp.dll_name,
            name: imp.export_name(),
            ordinal_or_hint: imp.ordinal_or_hint,
            kind: imp.kind,
            imp_sym,
            thunk_sym,
            source: display.to_string(),
        });
        Ok(())
    }

    fn check_machine(&mut self, display: &str, m: Machine) -> Result<()> {
        if m == Machine::Unknown {
            return Ok(());
        }
        if self.machine == Machine::Unknown {
            if m != Machine::Amd64 {
                bail!(
                    display,
                    Lnk::MachineConflict,
                    "machine type {} is not supported yet (only X64)",
                    m.name()
                );
            }
            self.machine = m;
        } else if self.machine != m {
            bail!(
                display,
                Lnk::MachineConflict,
                "module machine type '{}' conflicts with target machine type '{}'",
                m.name(),
                self.machine.name()
            );
        }
        Ok(())
    }

    /// Merges a parsed object into the link: COMDAT decisions, symbols, directives.
    ///
    /// This is the sequential half of loading an object (it mutates the global
    /// symbol table); the expensive parsing half is [`parse_object`], which runs
    /// in parallel. Objects are merged in a deterministic order (command-line
    /// order, then archive-load order), so the output does not depend on thread timing.
    fn merge_object(&mut self, p: ParsedObject) -> Result<()> {
        let ParsedObject {
            name,
            obj,
            mut sections,
            mut obj_syms,
            externals,
            selection,
            assoc,
            leader,
            directives,
            feat00,
        } = p;
        self.check_machine(&name, obj.machine)?;
        let file_id = self.files.next_id();
        let corrupt = |e: oxld_coff::ParseError| {
            err!(
                name,
                Lnk::InvalidOrCorruptFile,
                "invalid or corrupt file: {e}"
            )
        };
        let nsec = sections.len();

        // --- Pass B: decide which COMDAT sections survive --------------------
        let mut comdat_leader_of = FxHashMap::default(); // symbol index -> section
        for sec in 0..nsec {
            let sel = selection[sec];
            if sel == 0 || sel == comdat_select::ASSOCIATIVE || leader[sec] == u32::MAX {
                continue;
            }
            let s = obj.symbol(leader[sec]).map_err(corrupt)?;
            if s.storage_class != sym_class::EXTERNAL {
                continue; // file-local COMDAT: always kept
            }
            comdat_leader_of.insert(s.index, sec);
            let (id, _) = self.symtab.intern(s.name);
            match self.symtab.get(id).kind {
                SymKind::Defined { .. }
                | SymKind::Bitcode { .. }
                | SymKind::Absolute {
                    linker_defined: false,
                    ..
                } => {
                    if sel == comdat_select::NODUPLICATES {
                        self.errors.push(err!(
                            name,
                            Lnk::AlreadyDefined,
                            "{} already defined in another object",
                            s.name
                        ));
                    }
                    // Another object already provided this COMDAT: drop our copy.
                    sections[sec].live = false;
                }
                _ => {
                    self.symtab.get_mut(id).kind = SymKind::Defined {
                        file: file_id,
                        section: SectionNumber::from_index(sec),
                        value: s.value,
                        comdat: true,
                    };
                }
            }
        }

        // --- Pass C: associative COMDATs follow their parent -----------------
        //
        // e.g. `.pdata` (unwind info) of an inline function is ASSOCIATIVE to the
        // function's `.text$mn`; if the function copy is dropped, so is its `.pdata`.
        for sec in 0..nsec {
            if selection[sec] != comdat_select::ASSOCIATIVE {
                continue;
            }
            let mut parent = assoc[sec] as usize;
            // `parent` is a 1-based, file-derived section index; `checked_sub` maps the
            // invalid value 0 to `None` and the bound check rejects too-large values.
            let idx = |p: usize| p.checked_sub(1).filter(|&i| i < nsec);
            for _ in 0..16 {
                match idx(parent) {
                    Some(i) if selection[i] == comdat_select::ASSOCIATIVE => {
                        parent = assoc[i] as usize
                    }
                    _ => break,
                }
            }
            if idx(parent).is_some_and(|i| !sections[i].live) {
                sections[sec].live = false;
            }
        }

        // --- Pass D: external symbols -----------------------------------------
        //
        // Local symbols were already resolved into `obj_syms` by `parse_object`
        // (in parallel); only names visible to other files are handled here.
        for e in &externals {
            let (id, _) = self.symtab.intern_hashed(e.name, e.hash);
            obj_syms[e.index as usize] = ObjSym::Global(id);
            match (e.storage_class, e.section_number) {
                (sym_class::EXTERNAL, n) if n > 0 => {
                    // `n > 0` by the match guard: no wrap.
                    let sec = (n as usize).wrapping_sub(1);
                    if comdat_leader_of.contains_key(&e.index) || sec >= nsec || !sections[sec].live
                    {
                        continue;
                    }
                    let comdat = sections[sec].characteristics & IMAGE_SCN_LNK_COMDAT != 0;
                    // `n > 0` (match guard), so the `as u32` cast is exact.
                    let kind = SymKind::Defined {
                        file: file_id,
                        section: SectionNumber(n as u32),
                        value: e.value,
                        comdat,
                    };
                    self.define(id, kind, &name);
                }
                (sym_class::EXTERNAL, 0) if e.value > 0 => {
                    // Common symbol: value = size. The largest size wins.
                    let sym = self.symtab.get_mut(id);
                    match sym.kind {
                        SymKind::Undefined | SymKind::Lazy { .. } => {
                            sym.kind = SymKind::Common {
                                file: file_id,
                                size: e.value,
                            }
                        }
                        SymKind::Common { size, .. } if size < e.value => {
                            sym.kind = SymKind::Common {
                                file: file_id,
                                size: e.value,
                            }
                        }
                        _ => {}
                    }
                }
                (sym_class::EXTERNAL, 0) => self.reference(id),
                (sym_class::EXTERNAL, IMAGE_SYM_ABSOLUTE) => {
                    let kind = SymKind::Absolute {
                        value: e.value as u64,
                        linker_defined: false,
                    };
                    self.define(id, kind, &name);
                }
                (sym_class::WEAK_EXTERNAL, _) => {
                    // "Use `e.name` if someone defines it, else the tag symbol."
                    let sym = self.symtab.get_mut(id);
                    if sym.alias.is_none() {
                        sym.alias = e.weak_tag;
                    }
                }
                _ => {}
            }
        }

        self.files.push(ObjFile {
            name: name.clone(),
            obj,
            sections,
            syms: obj_syms,
            feat00,
        });

        if let Some(d) = directives {
            self.apply_directives(&name, d)?;
        }
        Ok(())
    }

    fn apply_directives(&mut self, origin: &str, d: Directives) -> Result<()> {
        for lib in d.no_default_libs {
            if lib.is_empty() {
                self.config.no_default_libs_all = true;
            } else {
                self.config.no_default_libs.push(normalize_lib_name(&lib));
            }
        }
        for lib in d.default_libs {
            self.request_default_lib(lib);
        }
        for sym in d.includes {
            let (id, _) = self.symtab.intern(leak(sym));
            self.roots.push(id);
            self.reference(id);
        }
        for (from, to) in d.alternate_names {
            self.add_alternate_name(from, to);
        }
        self.merges.extend(d.merges);
        for spec in d.exports {
            self.add_export(spec, ExportSource::Directive);
        }
        for dep in d.manifest_dependencies {
            self.add_manifest_dependency(dep);
        }
        for (key, value) in d.fail_if_mismatch {
            match self.fail_if_mismatch.get(&key) {
                Some((v, first)) if *v != value => bail!(
                    origin,
                    Lnk::MismatchDetected,
                    "mismatch detected for '{key}': value '{v}' (in {first}) doesn't match value '{value}' (in {origin})"
                ),
                Some(_) => {}
                None => {
                    self.fail_if_mismatch
                        .insert(key, (value, origin.to_string()));
                }
            }
        }
        Ok(())
    }

    /// Records an export request. The exported symbol becomes a root: it must be
    /// defined (else LNK2001), and its object is loaded from a library if needed.
    fn add_export(&mut self, spec: ExportSpec, source: ExportSource) {
        let sym = if spec.forward_to.is_some() {
            SymId::NONE // lives in another DLL: nothing to resolve here
        } else {
            let (id, _) = self.symtab.intern(leak(spec.internal.clone()));
            self.roots.push(id);
            self.reference(id);
            id
        };
        self.export_requests.push((spec, source, sym));
    }

    fn add_manifest_dependency(&mut self, dep: String) {
        if !self.manifest_dependencies.contains(&dep) {
            self.manifest_dependencies.push(dep);
        }
    }

    /// Generates the manifest (if requested) and builds the `.rsrc` contents
    /// from all resources. `out` is the output path (for the side-by-side manifest).
    pub fn build_resources(&mut self, out: &Path) -> Result<()> {
        for dep in std::mem::take(&mut self.config.manifest_dependencies) {
            self.add_manifest_dependency(dep);
        }
        let mut entries = std::mem::take(&mut self.resources);
        if let Some(xml) =
            crate::resources::manifest(&self.config, &self.manifest_dependencies, out)?
        {
            let xml = leak(xml);
            entries.push((
                "<manifest>".into(),
                crate::resources::manifest_entry(&self.config, xml),
            ));
        }
        self.resource_table = crate::resources::ResourceTable::build(&entries)?;
        Ok(())
    }

    /// Deduplicates and sorts the exports and assigns ordinals; call after [`Linker::resolve`].
    pub fn finalize_exports(&mut self) -> Result<()> {
        self.exports =
            crate::exports::finalize(std::mem::take(&mut self.export_requests), &self.config.diag)?;
        Ok(())
    }

    fn request_default_lib(&mut self, lib: String) {
        let norm = normalize_lib_name(&lib);
        if !self.added_libs.contains(&norm)
            && !self
                .pending_default_libs
                .iter()
                .any(|l| normalize_lib_name(l) == norm)
        {
            self.pending_default_libs.push(lib);
        }
    }

    fn add_alternate_name(&mut self, from: String, to: String) {
        let (id, _) = self.symtab.intern(leak(from));
        let sym = self.symtab.get_mut(id);
        if sym.alias.is_none() {
            sym.alias = Some(leak(to));
        }
    }

    // -----------------------------------------------------------------------
    // LLVM bitcode (LTO)
    // -----------------------------------------------------------------------

    /// Adds an LLVM bitcode file: its definitions become [`SymKind::Bitcode`]
    /// and its references pull in archive members, exactly like an object's.
    fn merge_bitcode(&mut self, display: String, data: &'static [u8]) -> Result<()> {
        let lto = match self.lto {
            Some(l) => l,
            None => {
                let l = crate::lto::LibLto::load(self.config.lto_library.as_deref())?;
                if self.config.verbose {
                    self.config.diag.message(format_args!(
                        "    Using {} ({})",
                        l.path.display(),
                        l.version()
                    ));
                }
                *self.lto.insert(l)
            }
        };
        let m = lto.parse(display, data)?;
        let triple = lto.triple(&m);
        let machine = match triple.split('-').next().unwrap_or("") {
            "x86_64" => Machine::Amd64,
            "i386" | "i486" | "i586" | "i686" => Machine::I386,
            "aarch64" => Machine::Arm64,
            "thumbv7" | "armv7" => Machine::ArmNt,
            _ => Machine::Unknown,
        };
        self.check_machine(&m.name, machine)?;

        let module = self.bitcode.next_id();
        for s in &m.syms {
            let (id, _) = self.symtab.intern(s.name);
            if s.is_undefined() {
                self.reference(id);
            } else if s.is_external_def() {
                let kind = SymKind::Bitcode {
                    module,
                    weak: s.is_weak_def(),
                };
                self.define(id, kind, &m.name);
            }
        }
        let directives = if m.linker_opts.trim().is_empty() {
            None
        } else {
            Some(Directives::parse(
                &m.name,
                &m.linker_opts,
                &self.config.diag,
            )?)
        };
        let name = m.name.clone();
        self.bitcode.push(m);
        if let Some(d) = directives {
            self.apply_directives(&name, d)?;
        }
        Ok(())
    }

    /// Whether any LLVM bitcode was loaded (so [`Linker::run_lto`] must run).
    pub fn has_bitcode(&self) -> bool {
        !self.bitcode.is_empty()
    }

    /// Compiles all bitcode into one COFF object and links it in place of the
    /// bitcode definitions; call after [`Linker::resolve`].
    pub fn run_lto(&mut self) -> Result<()> {
        let Some(lto) = self.lto else { return Ok(()) };

        // Which symbols code outside the bitcode can see. Everything else is
        // internal to the bitcode, so LLVM may inline and delete it.
        let mut keep = vec![false; self.symtab.syms.len()];
        // Named by a regular object (defined or referenced there).
        for f in self.files.iter() {
            for s in &f.syms {
                if let ObjSym::Global(id) = *s {
                    keep[id.index()] = true;
                }
            }
        }
        // Entry point, /INCLUDE, exports, `_load_config_used`.
        for &id in &self.roots {
            keep[id.index()] = true;
        }
        // Read by the linker or the loader, not by code.
        for name in ["_tls_used", "_load_config_used"] {
            if let Some(id) = self.symtab.find(name) {
                keep[id.index()] = true;
            }
        }
        // Weak externals and /ALTERNATENAME targets are looked up by name.
        for id in self.symtab.syms.indices() {
            if let Some(alias) = self.symtab.get(id).alias
                && let Some(t) = self.symtab.find(alias)
            {
                keep[id.index()] = true;
                keep[t.index()] = true;
            }
        }
        let mut preserve = Vec::new();
        for id in self.symtab.syms.indices() {
            let sym = self.symtab.get(id);
            // A DLL exports whatever is marked `__declspec(dllexport)` in the
            // source, which libLTO does not report: keep every definition.
            if matches!(sym.kind, SymKind::Bitcode { .. }) && (keep[id.index()] || self.config.dll)
            {
                preserve.push(sym.name);
            }
        }

        let modules = std::mem::take(&mut self.bitcode).into_vec();
        if self.config.verbose {
            self.config.diag.message(format_args!(
                "Starting LTO: {} bitcode module(s), {} preserved symbol(s)",
                modules.len(),
                preserve.len()
            ));
        }
        let obj = lto.compile(
            modules,
            &preserve,
            self.config.lto_opt_level,
            &self.config.mllvm,
            &self.config.diag,
        )?;
        if let Ok(dir) = std::env::var("OXLD_SAVE_LTO") {
            // Debugging aid: keep the generated object.
            let _ = std::fs::write(Path::new(&dir).join("lto.tmp.obj"), obj);
        }

        // The bitcode definitions are gone; the generated object defines
        // what survived optimization.
        for id in self.symtab.syms.indices() {
            let sym = self.symtab.get_mut(id);
            if matches!(sym.kind, SymKind::Bitcode { .. }) {
                sym.kind = SymKind::Undefined;
            }
        }
        let parsed = parse_object("lto.tmp".to_string(), obj, &self.config.diag)?;
        self.merge_object(parsed)?;
        // The generated code may call functions no bitcode mentioned, e.g.
        // `memcpy` for a struct copy, or `__chkstk` for a large stack frame.
        self.resolve()
    }

    /// Prints the collected non-fatal errors (duplicate symbols), if any,
    /// and fails with LNK1169.
    pub fn report_errors(&mut self) -> Result<()> {
        if self.errors.is_empty() {
            return Ok(());
        }
        for e in self.errors.drain(..) {
            self.config.diag.error(&e);
        }
        bail!(
            "LINK",
            Lnk::MultiplyDefined,
            "one or more multiply defined symbols found"
        )
    }

    // -----------------------------------------------------------------------
    // Driver-level steps
    // -----------------------------------------------------------------------

    /// Loads all command-line inputs.
    pub fn add_inputs(&mut self) -> Result<()> {
        for lib in std::mem::take(&mut self.config.default_libs) {
            self.request_default_lib(lib);
        }
        for (from, to) in std::mem::take(&mut self.config.alternate_names) {
            self.add_alternate_name(from, to);
        }
        let inputs = std::mem::take(&mut self.config.inputs);
        if inputs.is_empty() {
            bail!(
                "LINK",
                Lnk::EntryPointMustBeDefined,
                "no input files specified"
            );
        }
        // Open, map and parse every input in parallel, then merge in command-line order.
        let lib_dirs = &self.lib_dirs;
        let diag = &self.config.diag;
        let loaded: Vec<Result<Loaded>> = inputs
            .par_iter()
            .map(|p| load_input(lib_dirs, p, diag))
            .collect();
        for l in loaded {
            self.merge_loaded(l?)?;
        }
        self.config.inputs = inputs;
        if self.machine == Machine::Unknown {
            self.machine = Machine::Amd64;
        }
        Ok(())
    }

    fn is_defined(&self, name: &str) -> bool {
        self.symtab.find(name).is_some_and(|id| {
            !matches!(
                self.symtab.get(id).kind,
                SymKind::Undefined | SymKind::Lazy { .. }
            )
        })
    }

    /// Infers `/SUBSYSTEM` and `/ENTRY` when not given, like link.exe:
    ///
    /// - `main`/`wmain` defined => CONSOLE, entry `mainCRTStartup`/`wmainCRTStartup`
    /// - `WinMain`/`wWinMain` defined => WINDOWS, entry `WinMainCRTStartup`/`wWinMainCRTStartup`
    /// - `/DLL` => entry `_DllMainCRTStartup`
    ///
    /// The CRT's `mainCRTStartup` initializes the C runtime and then calls your `main`.
    pub fn infer_entry_and_subsystem(&mut self) -> Result<()> {
        if self.config.subsystem.is_none() {
            self.config.subsystem = Some(if self.is_defined("main") || self.is_defined("wmain") {
                Subsystem::WindowsCui
            } else if self.is_defined("WinMain") || self.is_defined("wWinMain") || self.config.dll {
                Subsystem::WindowsGui
            } else if self.config.entry.is_some() {
                self.config.diag.warn(
                    "LINK",
                    Lnk::NoSubsystem,
                    "no subsystem specified; CONSOLE assumed",
                );
                Subsystem::WindowsCui
            } else {
                bail!(
                    "LINK",
                    Lnk::EntryPointMustBeDefined,
                    "entry point must be defined"
                );
            });
        }
        let entry = match &self.config.entry {
            Some(e) => e.clone(),
            None if self.config.dll => "_DllMainCRTStartup".into(),
            None => match self.config.subsystem {
                Some(Subsystem::WindowsGui) if self.is_defined("wWinMain") => {
                    "wWinMainCRTStartup".into()
                }
                Some(Subsystem::WindowsGui) => "WinMainCRTStartup".into(),
                _ if self.is_defined("wmain") => "wmainCRTStartup".into(),
                _ => "mainCRTStartup".into(),
            },
        };
        // `/NOENTRY` (DLLs only): AddressOfEntryPoint stays 0.
        if !(self.config.no_entry && self.config.dll) {
            let (id, _) = self.symtab.intern(leak(entry));
            self.entry = Some(id);
            self.roots.push(id);
            self.reference(id);
        }
        for spec in std::mem::take(&mut self.config.exports) {
            self.add_export(spec, ExportSource::CommandLine);
        }
        for inc in std::mem::take(&mut self.config.includes) {
            let (id, _) = self.symtab.intern(leak(inc));
            self.roots.push(id);
            self.reference(id);
        }
        // link.exe loads the load-configuration structure from a library on its
        // own if one provides it (e.g. `loadcfg.obj` in the CRT), even when no
        // object references it: the loader reads it from the data directory,
        // and security features such as /GS and CFG depend on it.
        // Unlike `/INCLUDE`, a missing `_load_config_used` is not an error.
        let (id, _) = self.symtab.intern("_load_config_used");
        if matches!(self.symtab.get(id).kind, SymKind::Lazy { .. }) {
            self.roots.push(id);
            self.reference(id);
        }
        Ok(())
    }

    /// Defines symbols the linker itself provides.
    ///
    /// e.g. the CRT's load-config structure refers to `__guard_flags`; without
    /// Control Flow Guard the linker defines it as 0.
    pub fn define_linker_symbols(&mut self) {
        let (id, _) = self.symtab.intern("__ImageBase");
        if matches!(
            self.symtab.get(id).kind,
            SymKind::Undefined | SymKind::Lazy { .. }
        ) {
            self.symtab.get_mut(id).kind = SymKind::ImageBase;
        }
        for name in [
            "__guard_fids_count",
            "__guard_fids_table",
            "__guard_flags",
            "__guard_iat_count",
            "__guard_iat_table",
            "__guard_longjmp_count",
            "__guard_longjmp_table",
            "__guard_eh_cont_count",
            "__guard_eh_cont_table",
            "__enclave_config",
            "__dynamic_value_reloc_table",
        ] {
            let (id, _) = self.symtab.intern(name);
            if matches!(
                self.symtab.get(id).kind,
                SymKind::Undefined | SymKind::Lazy { .. }
            ) {
                self.symtab.get_mut(id).kind = SymKind::Absolute {
                    value: 0,
                    linker_defined: true,
                };
            }
        }
    }

    /// Runs the resolution loop until nothing changes:
    /// load queued archive members, add default libraries, follow weak aliases.
    pub fn resolve(&mut self) -> Result<()> {
        loop {
            self.load_queued_members()?;
            if !self.pending_default_libs.is_empty() {
                // Find, map and index all newly requested default libraries in parallel.
                let mut libs = Vec::new();
                for lib in std::mem::take(&mut self.pending_default_libs) {
                    let norm = normalize_lib_name(&lib);
                    if !self.config.is_default_lib_excluded(&lib) && self.added_libs.insert(norm) {
                        libs.push(lib);
                    }
                }
                let lib_dirs = &self.lib_dirs;
                let diag = &self.config.diag;
                let loaded: Vec<Result<Loaded>> = libs
                    .par_iter()
                    .map(|lib| match find_lib(lib_dirs, lib) {
                        Some(path) => load_input(lib_dirs, &path, diag),
                        None => Err(err!(
                            "LINK",
                            Lnk::CannotOpenFile,
                            "cannot open file '{lib}'"
                        )),
                    })
                    .collect();
                for l in loaded {
                    let l = l?;
                    if let (true, Loaded::Archive { path, .. }) = (self.config.verbose, &l) {
                        self.config
                            .diag
                            .message(format_args!("Searching {}", path.display()));
                    }
                    self.merge_loaded(l)?;
                }
                continue;
            }
            // Weak externals / alternate names whose target is still lazy:
            // load the target's member now.
            let mut progress = false;
            for i in self.symtab.syms.indices() {
                let s = self.symtab.get(i);
                if s.kind != SymKind::Undefined {
                    continue;
                }
                let Some(alias) = s.alias else { continue };
                let (target, _) = self.symtab.intern(alias);
                if matches!(self.symtab.get(target).kind, SymKind::Lazy { .. }) {
                    self.reference(target);
                    progress = true;
                }
            }
            if !progress && self.queue.is_empty() {
                return Ok(());
            }
        }
    }
}

/// Finds a library file the way link.exe does: as given (relative to the
/// current directory), then in each of `lib_dirs` (`/LIBPATH` dirs, then `LIB`).
///
/// e.g. `kernel32` => `C:\Program Files (x86)\Windows Kits\10\lib\...\um\x64\kernel32.lib`.
pub fn find_lib(lib_dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    let mut names = vec![PathBuf::from(name)];
    if Path::new(name).extension().is_none() {
        names.push(PathBuf::from(format!("{name}.lib")));
    }
    if let Some(n) = names.iter().find(|n| n.is_file()) {
        return Some(n.clone());
    }
    // Absolute paths are not searched in library directories.
    if Path::new(name).is_absolute() {
        return None;
    }
    lib_dirs
        .iter()
        .flat_map(|dir| names.iter().map(move |n| dir.join(n)))
        .find(|p| p.is_file())
}

/// An input file after the parallel read/parse step, ready to be merged.
enum Loaded {
    Archive {
        path: PathBuf,
        ar: Archive<'static>,
    },
    /// Boxed: `ParsedObject` is much larger than the other variants.
    Object(Box<ParsedObject>),
    Import {
        display: String,
        imp: ImportObject<'static>,
    },
    /// An LLVM bitcode file (`clang-cl -flto`), parsed later by libLTO.
    Bitcode {
        display: String,
        data: &'static [u8],
    },
    /// A compiled resource file (`.res`), whatever its extension.
    Resources {
        display: String,
        entries: Vec<oxld_coff::res::ResEntry<'static>>,
    },
}

/// Reads and parses one command-line input (no shared state: runs in parallel).
fn load_input(lib_dirs: &[PathBuf], path: &Path, diag: &Diag) -> Result<Loaded> {
    let is_lib = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("lib"));
    let resolved = if is_lib {
        find_lib(lib_dirs, &path.to_string_lossy())
    } else {
        None
    };
    let path = match resolved {
        Some(p) => p,
        None if path.extension().is_none() => path.with_extension("obj"),
        None => path.to_path_buf(),
    };
    let data = read_file(&path)?;
    let display = path.display().to_string();
    if archive::is_archive(data) {
        let ar = Archive::parse(data).map_err(|e| {
            err!(
                display,
                Lnk::InvalidOrCorruptFile,
                "invalid or corrupt file: {e}"
            )
        })?;
        return Ok(Loaded::Archive { path, ar });
    }
    if import::is_import_object(data) {
        let imp = ImportObject::parse(data).map_err(|e| {
            err!(
                display,
                Lnk::InvalidOrCorruptFile,
                "invalid or corrupt file: {e}"
            )
        })?;
        return Ok(Loaded::Import { display, imp });
    }
    if oxld_coff::res::is_res(data) {
        let entries = oxld_coff::res::parse(data).map_err(|e| {
            err!(
                display,
                Lnk::InvalidOrCorruptFile,
                "invalid or corrupt file: {e}"
            )
        })?;
        return Ok(Loaded::Resources { display, entries });
    }
    load_object(display, data, diag)
}

/// Classifies object-like data: LLVM bitcode, an MSVC `/GL` object
/// (unsupported), or a regular COFF object (parsed here, in parallel).
fn load_object(display: String, data: &'static [u8], diag: &Diag) -> Result<Loaded> {
    if crate::lto::is_bitcode(data) {
        return Ok(Loaded::Bitcode { display, data });
    }
    if crate::lto::is_msvc_ltcg_object(data) {
        bail!(
            display,
            Lnk::CodeGenerationFailed,
            "MSVC link-time code generation object (compiled with /GL) is not supported; \
             recompile without /GL, or use clang-cl -flto for LTO"
        );
    }
    Ok(Loaded::Object(Box::new(parse_object(display, data, diag)?)))
}

/// Parses one archive member (no shared state: runs in parallel).
fn load_member(ar: &ArchiveFile, member_off: u32, diag: &Diag) -> Result<Loaded> {
    let member = ar.ar.member_at(member_off).map_err(|e| {
        err!(
            ar.path.display(),
            Lnk::InvalidOrCorruptFile,
            "invalid or corrupt file: {e}"
        )
    })?;
    let lib = ar.path.file_name().unwrap_or_default().to_string_lossy();
    let display = format!("{lib}({})", member.name);
    if import::is_import_object(member.data) {
        let imp = ImportObject::parse(member.data).map_err(|e| {
            err!(
                display,
                Lnk::InvalidOrCorruptFile,
                "invalid or corrupt file: {e}"
            )
        })?;
        Ok(Loaded::Import { display, imp })
    } else {
        load_object(display, member.data, diag)
    }
}

/// An external symbol record, pre-digested for [`Linker::merge_object`].
struct ExtSym {
    /// Symbol table index.
    index: u32,
    name: &'static str,
    /// `hash_name(name)`, computed on a worker thread.
    hash: u64,
    value: u32,
    section_number: i32,
    storage_class: u8,
    /// For weak externals: the fallback symbol's name.
    weak_tag: Option<&'static str>,
}

/// An object file parsed without touching any shared state, so many can be
/// parsed in parallel (see [`Linker::merge_object`] for the sequential half).
pub(crate) struct ParsedObject {
    name: String,
    obj: ObjectFile<'static>,
    sections: Vec<InputSection>,
    /// Per symbol-table index: locals already resolved; externals are filled in at merge time.
    obj_syms: Vec<ObjSym>,
    /// External (and weak external) symbols, with precomputed name hashes.
    externals: Vec<ExtSym>,
    /// Per section: COMDAT selection (0 = not a COMDAT).
    selection: Vec<u8>,
    /// Per section: associated section number for `ASSOCIATIVE` COMDATs.
    assoc: Vec<u32>,
    /// Per section: symbol index of the COMDAT leader, or `u32::MAX`.
    leader: Vec<u32>,
    /// Parsed `.drectve` contents.
    directives: Option<Directives>,
    feat00: u32,
}

/// Parses an object file: sections, symbols, COMDAT info and directives.
pub(crate) fn parse_object(name: String, data: &'static [u8], diag: &Diag) -> Result<ParsedObject> {
    let obj = ObjectFile::parse(data).map_err(|e| {
        err!(
            name,
            Lnk::InvalidOrCorruptFile,
            "invalid or corrupt file: {e}"
        )
    })?;
    let corrupt = |e: oxld_coff::ParseError| {
        err!(
            name,
            Lnk::InvalidOrCorruptFile,
            "invalid or corrupt file: {e}"
        )
    };

    // --- Sections -------------------------------------------------------
    let mut sections = Vec::with_capacity(obj.sections.len());
    let mut directives = None;
    for h in &obj.sections {
        let data = obj.section_data(h).map_err(corrupt)?;
        if h.name == ".drectve" {
            directives = Some(data);
        }
        let discard = h.characteristics & (IMAGE_SCN_LNK_REMOVE | IMAGE_SCN_LNK_INFO) != 0
            || is_discarded_section_name(h.name);
        sections.push(InputSection {
            name: h.name,
            data,
            size: h.size_of_raw_data,
            characteristics: h.characteristics,
            align: section_alignment(h.characteristics),
            live: !discard,
            assoc_parent: u32::MAX,
            chunk: ChunkId::NONE,
        });
    }

    // --- Symbols, pass A: find COMDAT info and leaders -------------------
    //
    // For each COMDAT section the symbol table contains:
    //   1. a *section definition* symbol (STATIC, same name as the section,
    //      with an aux record holding the selection kind), then
    //   2. the *COMDAT leader* symbol: the first other symbol in that section,
    //      e.g. `?foo@@YAXXZ`. Its name decides which copy wins.
    let syms: Vec<_> = obj.symbols().collect::<Result<_, _>>().map_err(corrupt)?;
    let nsec = sections.len();
    let mut selection = vec![0u8; nsec]; // 0 = not a COMDAT (or no info yet)
    let mut assoc = vec![0u32; nsec];
    let mut leader = vec![u32::MAX; nsec];
    for s in &syms {
        if s.section_number <= 0 || s.section_number as usize > nsec {
            continue;
        }
        // `section_number > 0` was checked just above, so `- 1` cannot wrap.
        let sec = (s.section_number as usize).wrapping_sub(1);
        if sections[sec].characteristics & IMAGE_SCN_LNK_COMDAT == 0 {
            continue;
        }
        if selection[sec] == 0 && s.storage_class == sym_class::STATIC && s.number_of_aux > 0 {
            if let Some(aux) = obj.section_definition_aux(s).map_err(corrupt)? {
                selection[sec] = aux.selection;
                assoc[sec] = aux.number;
            }
        } else if selection[sec] != 0 && leader[sec] == u32::MAX {
            leader[sec] = s.index;
        }
    }

    for (sec, s) in sections.iter_mut().enumerate() {
        if selection[sec] == comdat_select::ASSOCIATIVE {
            // `assoc` is a 1-based, file-derived section number: `checked_sub` rejects 0
            // and the filter rejects out-of-range values and self-references.
            if let Some(p) = (assoc[sec] as usize)
                .checked_sub(1)
                .filter(|&p| p < nsec && p != sec)
            {
                s.assoc_parent = p as u32; // p < nsec, and nsec fits in u32 (COFF limit)
            }
        }
    }

    let directives = match directives {
        Some(d) => Some(Directives::parse(
            &name,
            &crate::cmdline::decode_text(d),
            diag,
        )?),
        None => None,
    };
    // Locals are file-private, so they are resolved here, in parallel. Externals
    // need the global symbol table: collect them (with their name hash, the
    // costly part of a hash lookup) for the sequential merge.
    let mut obj_syms = vec![ObjSym::None; obj.num_symbols as usize];
    let mut externals = Vec::new();
    let mut feat00 = 0;
    for s in &syms {
        match (s.storage_class, s.section_number) {
            (sym_class::EXTERNAL, _) | (sym_class::WEAK_EXTERNAL, _) => {
                let weak_tag = if s.storage_class == sym_class::WEAK_EXTERNAL {
                    let aux = obj.weak_external_aux(s).map_err(corrupt)?;
                    Some(obj.symbol(aux.tag_index).map_err(corrupt)?.name)
                } else {
                    None
                };
                externals.push(ExtSym {
                    index: s.index,
                    name: s.name,
                    hash: crate::symtab::hash_name(s.name),
                    value: s.value,
                    section_number: s.section_number,
                    storage_class: s.storage_class,
                    weak_tag,
                });
            }
            (sym_class::STATIC | sym_class::LABEL, n) if n > 0 => {
                // `n > 0` (match guard), so the `as u32` cast is exact.
                obj_syms[s.index as usize] = ObjSym::Local {
                    section: SectionNumber(n as u32),
                    value: s.value,
                };
            }
            (sym_class::STATIC, IMAGE_SYM_ABSOLUTE) => {
                if s.name == "@feat.00" {
                    feat00 = s.value;
                }
                obj_syms[s.index as usize] = ObjSym::Abs(s.value)
            }
            _ => {}
        }
    }
    Ok(ParsedObject {
        name,
        obj,
        sections,
        obj_syms,
        externals,
        selection,
        assoc,
        leader,
        directives,
        feat00,
    })
}

/// Sections that never go into the image.
///
/// - `.debug$S`/`.debug$T`: CodeView debug info (goes to the PDB, not supported yet).
/// - `.gfids$y` etc.: Control Flow Guard tables, consumed by the linker with `/GUARD:CF`.
fn is_discarded_section_name(name: &str) -> bool {
    name.starts_with(".debug$")
        || matches!(
            name,
            ".gfids$y" | ".giats$y" | ".gljmp$y" | ".gehcont$y" | ".sxdata" | ".llvm_addrsig"
        )
}

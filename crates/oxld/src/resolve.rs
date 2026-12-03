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
use rustc_hash::{FxHashMap, FxHashSet};

use crate::config::{Config, Directives, normalize_lib_name};
use crate::error::{Error, Result, warn};
use crate::ids::{ArchiveId, ChunkId, FileId, ImportId, IndexVec, SectionNumber, SymId};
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
    /// `false` if discarded (e.g. a duplicate COMDAT or `.drectve`).
    pub live: bool,
    /// Chunk assigned by layout, or `ChunkId::NONE`.
    pub chunk: ChunkId,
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
    /// Code/data/const. Not needed for the import tables themselves (the
    /// thunk decision is made when loading), but kept for diagnostics and
    /// future delay-load support.
    #[expect(dead_code, reason = "kept for diagnostics / delay-load")]
    pub kind: ImportKind,
    /// The `__imp_X` symbol.
    pub imp_sym: SymId,
    /// The thunk symbol `X`, for code imports.
    pub thunk_sym: Option<SymId>,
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
    /// Archive members waiting to be loaded: (archive, member header offset).
    queue: VecDeque<(ArchiveId, u32)>,
    /// Normalized names of libraries already added (to avoid adding twice).
    added_libs: FxHashSet<String>,
    /// Default libraries requested by `.drectve`, not yet added.
    pending_default_libs: Vec<String>,
    fail_if_mismatch: FxHashMap<String, (String, String)>,
    /// Non-fatal errors (e.g. duplicate symbols) collected so we can report them all.
    pub errors: Vec<Error>,
}

/// Memory-maps a file and leaks the mapping (see [`leak`] for why).
pub fn read_file(path: &Path) -> Result<&'static [u8]> {
    let open_err = |e: std::io::Error| {
        err!(
            "LINK",
            1181,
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
            queue: VecDeque::new(),
            added_libs: FxHashSet::default(),
            pending_default_libs: Vec::new(),
            fail_if_mismatch: FxHashMap::default(),
            errors: Vec::new(),
        }
    }

    // -----------------------------------------------------------------------
    // Library search
    // -----------------------------------------------------------------------

    /// Finds a library file the way link.exe does: as given (relative to the
    /// current directory), then in each `/LIBPATH`, then in each `LIB` env dir.
    ///
    /// e.g. `kernel32` => `C:\Program Files (x86)\Windows Kits\10\lib\...\um\x64\kernel32.lib`.
    pub fn find_lib(&self, name: &str) -> Option<PathBuf> {
        let mut names = vec![PathBuf::from(name)];
        if Path::new(name).extension().is_none() {
            names.push(PathBuf::from(format!("{name}.lib")));
        }
        for n in &names {
            if n.is_file() {
                return Some(n.clone());
            }
        }
        // Absolute paths are not searched in library directories.
        if Path::new(name).is_absolute() {
            return None;
        }
        let env_dirs: Vec<PathBuf> = std::env::var_os("LIB")
            .map(|v| std::env::split_paths(&v).collect())
            .unwrap_or_default();
        for dir in self.config.libpaths.iter().chain(&env_dirs) {
            for n in &names {
                let p = dir.join(n);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }

    // -----------------------------------------------------------------------
    // Adding inputs
    // -----------------------------------------------------------------------

    /// Adds a command-line input file.
    pub fn add_input(&mut self, path: &Path) -> Result<()> {
        let is_lib = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("lib"));
        let resolved = if is_lib {
            self.find_lib(&path.to_string_lossy())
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
            self.added_libs.insert(normalize_lib_name(&display));
            return self.add_archive(path, data);
        }
        if import::is_import_object(data) {
            return self.add_import(&display, data);
        }
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("res"))
        {
            bail!(display, 1107, "resource files (.res) are not supported yet");
        }
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("def"))
        {
            bail!(
                display,
                1107,
                "module-definition files (.def) are not supported yet"
            );
        }
        self.add_object(display, data)
    }

    /// Registers the archive's symbol index as lazy symbols.
    fn add_archive(&mut self, path: PathBuf, data: &'static [u8]) -> Result<()> {
        let ar = Archive::parse(data)
            .map_err(|e| err!(path.display(), 1107, "invalid or corrupt file: {e}"))?;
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
        Ok(())
    }

    /// Loads one archive member (an object or an import object).
    fn load_member(&mut self, archive_id: ArchiveId, member_off: u32) -> Result<()> {
        let ar = &mut self.archives[archive_id];
        if !ar.loaded.insert(member_off) {
            return Ok(());
        }
        let member = ar
            .ar
            .member_at(member_off)
            .map_err(|e| err!(ar.path.display(), 1107, "invalid or corrupt file: {e}"))?;
        let lib = ar.path.file_name().unwrap_or_default().to_string_lossy();
        let display = format!("{lib}({})", member.name);
        if import::is_import_object(member.data) {
            self.add_import(&display, member.data)
        } else {
            self.add_object(display, member.data)
        }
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
            _ => {
                let name = sym.name;
                let e = err!(file_name, 2005, "{name} already defined in another object");
                if self.config.force {
                    warn(file_name, 4088, &e.message);
                } else {
                    self.errors.push(e);
                }
            }
        }
    }

    /// Adds a short import object (member of an import library).
    fn add_import(&mut self, display: &str, data: &'static [u8]) -> Result<()> {
        let imp = ImportObject::parse(data)
            .map_err(|e| err!(display, 1107, "invalid or corrupt file: {e}"))?;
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
                    1112,
                    "machine type {} is not supported yet (only X64)",
                    m.name()
                );
            }
            self.machine = m;
        } else if self.machine != m {
            bail!(
                display,
                1112,
                "module machine type '{}' conflicts with target machine type '{}'",
                m.name(),
                self.machine.name()
            );
        }
        Ok(())
    }

    /// Adds an object file: sections, COMDAT decisions, symbols, directives.
    fn add_object(&mut self, name: String, data: &'static [u8]) -> Result<()> {
        let obj = ObjectFile::parse(data)
            .map_err(|e| err!(name, 1107, "invalid or corrupt file: {e}"))?;
        self.check_machine(&name, obj.machine)?;
        let file_id = self.files.next_id();
        let corrupt = |e: oxld_coff::ParseError| err!(name, 1107, "invalid or corrupt file: {e}");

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
                | SymKind::Absolute {
                    linker_defined: false,
                    ..
                } => {
                    if sel == comdat_select::NODUPLICATES {
                        self.errors.push(err!(
                            name,
                            2005,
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

        // --- Pass D: all other symbols ---------------------------------------
        let mut obj_syms = vec![ObjSym::None; obj.num_symbols as usize];
        for s in &syms {
            let idx = s.index as usize;
            match (s.storage_class, s.section_number) {
                (sym_class::EXTERNAL, n) if n > 0 => {
                    let (id, _) = self.symtab.intern(s.name);
                    obj_syms[idx] = ObjSym::Global(id);
                    // `n > 0` by the match guard: no wrap.
                    let sec = (n as usize).wrapping_sub(1);
                    if comdat_leader_of.contains_key(&s.index) || sec >= nsec || !sections[sec].live
                    {
                        continue;
                    }
                    let comdat = sections[sec].characteristics & IMAGE_SCN_LNK_COMDAT != 0;
                    // `n > 0` (match guard), so the `as u32` cast is exact.
                    let kind = SymKind::Defined {
                        file: file_id,
                        section: SectionNumber(n as u32),
                        value: s.value,
                        comdat,
                    };
                    self.define(id, kind, &name);
                }
                (sym_class::EXTERNAL, 0) => {
                    let (id, _) = self.symtab.intern(s.name);
                    obj_syms[idx] = ObjSym::Global(id);
                    if s.value > 0 {
                        // Common symbol: value = size.
                        let sym = self.symtab.get_mut(id);
                        match sym.kind {
                            SymKind::Undefined | SymKind::Lazy { .. } => {
                                sym.kind = SymKind::Common {
                                    file: file_id,
                                    size: s.value,
                                }
                            }
                            SymKind::Common { size, .. } if size < s.value => {
                                sym.kind = SymKind::Common {
                                    file: file_id,
                                    size: s.value,
                                }
                            }
                            _ => {}
                        }
                    } else {
                        self.reference(id);
                    }
                }
                (sym_class::EXTERNAL, IMAGE_SYM_ABSOLUTE) => {
                    let (id, _) = self.symtab.intern(s.name);
                    obj_syms[idx] = ObjSym::Global(id);
                    let kind = SymKind::Absolute {
                        value: s.value as u64,
                        linker_defined: false,
                    };
                    self.define(id, kind, &name);
                }
                (sym_class::WEAK_EXTERNAL, _) => {
                    // "Use `s.name` if someone defines it, else the tag symbol."
                    let aux = obj.weak_external_aux(s).map_err(corrupt)?;
                    let tag = obj.symbol(aux.tag_index).map_err(corrupt)?;
                    let (id, _) = self.symtab.intern(s.name);
                    obj_syms[idx] = ObjSym::Global(id);
                    let sym = self.symtab.get_mut(id);
                    if sym.alias.is_none() {
                        sym.alias = Some(tag.name);
                    }
                }
                (sym_class::STATIC | sym_class::LABEL, n) if n > 0 => {
                    // `n > 0` (match guard), so the `as u32` cast is exact.
                    obj_syms[idx] = ObjSym::Local {
                        section: SectionNumber(n as u32),
                        value: s.value,
                    };
                }
                (sym_class::STATIC, IMAGE_SYM_ABSOLUTE) => obj_syms[idx] = ObjSym::Abs(s.value),
                _ => {}
            }
        }

        self.files.push(ObjFile {
            name: name.clone(),
            obj,
            sections,
            syms: obj_syms,
        });

        if let Some(d) = directives {
            let text = crate::cmdline::decode_text(d);
            let d = Directives::parse(&name, &text)?;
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
        for (key, value) in d.fail_if_mismatch {
            match self.fail_if_mismatch.get(&key) {
                Some((v, first)) if *v != value => bail!(
                    origin,
                    2038,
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
            bail!("LINK", 1561, "no input files specified");
        }
        for path in &inputs {
            self.add_input(path)?;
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
                warn("LINK", 4031, "no subsystem specified; CONSOLE assumed");
                Subsystem::WindowsCui
            } else {
                bail!("LINK", 1561, "entry point must be defined");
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
        let (id, _) = self.symtab.intern(leak(entry));
        self.entry = Some(id);
        self.roots.push(id);
        self.reference(id);
        for inc in std::mem::take(&mut self.config.includes) {
            let (id, _) = self.symtab.intern(leak(inc));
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
            while let Some((a, m)) = self.queue.pop_front() {
                self.load_member(a, m)?;
            }
            if !self.pending_default_libs.is_empty() {
                for lib in std::mem::take(&mut self.pending_default_libs) {
                    let norm = normalize_lib_name(&lib);
                    if self.config.is_default_lib_excluded(&lib) || !self.added_libs.insert(norm) {
                        continue;
                    }
                    let Some(path) = self.find_lib(&lib) else {
                        bail!("LINK", 1104, "cannot open file '{lib}'");
                    };
                    let data = read_file(&path)?;
                    if self.config.verbose {
                        eprintln!("Searching {}", path.display());
                    }
                    self.add_archive(path, data)?;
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

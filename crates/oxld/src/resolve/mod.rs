//! Loading input files and resolving symbols.
//!
//! Structure inspired by LLVM lld's COFF port (`lld/COFF/SymbolTable.cpp`,
//! `lld/COFF/InputFiles.cpp`, `lld/COFF/Driver.cpp`): archives contribute *lazy*
//! symbols and members are loaded on demand from a work queue.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! (No code was copied verbatim; this note records the design reference.)

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use oxld_coff::archive::Archive;
use oxld_coff::consts::{IMAGE_SCN_LNK_COMDAT, Machine};
use oxld_coff::import::ImportKind;
use oxld_coff::object::ObjectFile;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::config::Config;
use crate::err;
use crate::error::Lnk;
use crate::error::{Error, Result};
use crate::exports::{Export, ExportSource, ExportSpec};
use crate::ids::{ArchiveId, BitcodeId, ChunkId, FileId, ImportId, IndexVec, SectionNumber, SymId};
use crate::symtab::SymbolTable;

mod bitcode;
mod directives;
mod driver;
mod load;
mod merge;
mod parse;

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
    /// Value of the `@vol.md` symbol (0 if absent): see [`crate::volatile`].
    pub vol_md: u32,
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
    /// Symbols that more than one archive defines: the definitions after
    /// the first (which is in the symbol's `SymKind::Lazy`), in archive order.
    /// e.g. `_guard_check_icall`, in both `LIBCMT.lib` and `libucrt.lib`.
    lazy_alternatives: FxHashMap<SymId, Vec<(ArchiveId, u32)>>,
    /// The archive whose member is being merged, if any (see [`Linker::reference`]).
    loading_from: Option<ArchiveId>,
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
    /// x86 SafeSEH table, collected after `/OPT:REF`, taken by layout.
    pub safeseh: Option<crate::safeseh::SafeSeh>,
    /// `/GUARDSYM` directives of the loaded objects: (symbol, suppressed).
    pub guard_syms: Vec<(SymId, bool)>,
    /// Volatile metadata, collected after `/OPT:REF`, taken by layout.
    pub volatile: Option<crate::volatile::VolatileMetadata>,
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
            lazy_alternatives: FxHashMap::default(),
            loading_from: None,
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
            safeseh: None,
            guard_syms: Vec::new(),
            volatile: None,
            bitcode: IndexVec::new(),
            lto: None,
        }
    }
}

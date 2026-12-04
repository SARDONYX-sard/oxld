//! Reading input files: objects, archives (members loaded on demand) and
//! import libraries.

use std::path::{Path, PathBuf};

use oxld_coff::archive::{self, Archive};
use oxld_coff::import::{self, ImportObject};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

use crate::config::normalize_lib_name;
use crate::diag::Diag;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{ArchiveId, Idx};
use crate::symtab::SymKind;
use crate::{bail, err};

use super::parse::{ParsedObject, parse_object};
use super::{ArchiveFile, Linker, read_file};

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
pub(super) enum Loaded {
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
pub(super) fn load_input(lib_dirs: &[PathBuf], path: &Path, diag: &Diag) -> Result<Loaded> {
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

impl Linker {
    /// Merges an input that was read/parsed (possibly in parallel) by [`load_input`]
    /// or [`load_member`].
    pub(super) fn merge_loaded(&mut self, loaded: Loaded) -> Result<()> {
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

    /// The path a library was opened from, by its file name as shown in
    /// member names: e.g. `LIBCMT.lib` (from `LIBCMT.lib(secchk.obj)`) =>
    /// `C:\...\lib\x86\LIBCMT.lib`, found through the `LIB` search path.
    pub(crate) fn archive_path(&self, file_name: &str) -> Option<&Path> {
        self.archives.iter().map(|a| a.path.as_path()).find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy() == file_name)
        })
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
            } else if matches!(sym.kind, SymKind::Lazy { archive, .. } if archive != archive_id) {
                // Also in an earlier archive: see `Linker::reference`.
                self.lazy_alternatives
                    .entry(id)
                    .or_default()
                    .push((archive_id, member));
            }
        }
        self.archives.push(ArchiveFile {
            path,
            ar,
            loaded: FxHashSet::default(),
        });
    }

    /// Queues every member of the archive registered last
    /// (`/WHOLEARCHIVE`), in archive order, including members that define
    /// no symbol at all.
    pub(super) fn queue_all_members(&mut self) -> Result<()> {
        let Some(archive_id) = self.archives.next_id().index().checked_sub(1) else {
            return Ok(());
        };
        let archive_id = ArchiveId::from_usize(archive_id);
        let ar = &self.archives[archive_id];
        for m in ar.ar.members() {
            let m = m.map_err(|e| {
                err!(
                    ar.path.display(),
                    Lnk::InvalidOrCorruptFile,
                    "invalid or corrupt file: {e}"
                )
            })?;
            self.queue.push_back((archive_id, m.offset));
        }
        Ok(())
    }

    /// Loads every queued archive member.
    ///
    /// The queue is processed in *waves*: all members currently queued are
    /// parsed in parallel, then merged one by one in queue order. Merging may
    /// queue more members, which form the next wave. This is the same order a
    /// one-at-a-time FIFO would produce, so results are deterministic.
    pub(super) fn load_queued_members(&mut self) -> Result<()> {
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
            for (l, &(a, _)) in loaded.into_iter().zip(&wave) {
                self.loading_from = Some(a);
                let r = l.and_then(|l| self.merge_loaded(l));
                self.loading_from = None;
                r?;
            }
        }
        Ok(())
    }
}

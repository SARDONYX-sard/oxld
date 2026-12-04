//! The resolve phase as a whole: the work loop, the entry point and
//! subsystem inference, linker-defined symbols and error reporting.

use oxld_coff::consts::{Machine, Subsystem};
use rayon::prelude::*;

use crate::arch::c_symbol;
use crate::config::normalize_lib_name;
use crate::error::Lnk;
use crate::error::Result;
use crate::exports::ExportSource;
use crate::symtab::{SymKind, leak};
use crate::{bail, err};

use super::Linker;
use super::load::{Loaded, find_lib, load_input};

impl Linker {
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

    /// Loads all command-line inputs.
    pub fn add_inputs(&mut self) -> Result<()> {
        for lib in std::mem::take(&mut self.config.default_libs) {
            self.request_default_lib(lib);
        }
        for (from, to) in std::mem::take(&mut self.config.alternate_names) {
            self.add_alternate_name(from, to);
        }
        let mut inputs = std::mem::take(&mut self.config.inputs);
        // `/WHOLEARCHIVE:lib` also adds `lib` as an input, unless it is one.
        // e.g. `a.obj /WHOLEARCHIVE:x.lib` links like `a.obj x.lib`.
        let whole: Vec<String> = (self.config.whole_archive.iter())
            .map(|p| normalize_lib_name(&p.to_string_lossy()))
            .collect();
        for (p, name) in self.config.whole_archive.iter().zip(&whole) {
            if !inputs
                .iter()
                .any(|i| normalize_lib_name(&i.to_string_lossy()) == *name)
            {
                inputs.push(p.clone());
            }
        }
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
            let l = l?;
            let whole_archive = matches!(&l, Loaded::Archive { path, .. }
                if self.config.whole_archive_all
                    || whole.contains(&normalize_lib_name(&path.to_string_lossy())));
            self.merge_loaded(l)?;
            if whole_archive {
                self.queue_all_members()?;
            }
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

    /// The symbol a C function `name` compiles to on this machine, if one is
    /// in the symbol table (defined or in a library).
    ///
    /// x86 decorates by calling convention, so `WinMain` may be `_WinMain`
    /// (cdecl), `_WinMain@16` (stdcall: `@` + argument bytes) or
    /// `@WinMain@16` (fastcall). Other machines use the plain name.
    /// e.g. on x86 `find_c_function("WinMain")` => `Some("_WinMain@16")`.
    fn find_c_function(&self, name: &str) -> Option<&'static str> {
        let known = |n: &str| {
            self.symtab
                .find(n)
                .is_some_and(|id| self.symtab.get(id).kind != SymKind::Undefined)
        };
        let plain = c_symbol(self.machine, name);
        if known(&plain) {
            return self.symtab.find(&plain).map(|id| self.symtab.get(id).name);
        }
        if self.machine != Machine::I386 {
            return None;
        }
        let stdcall = format!("_{name}@");
        let fastcall = format!("@{name}@");
        self.symtab
            .syms
            .iter()
            .filter(|s| s.kind != SymKind::Undefined)
            .map(|s| s.name)
            .find(|n| n.starts_with(&stdcall) || n.starts_with(&fastcall))
    }

    /// Whether a C function `name` is defined (see [`Self::find_c_function`]).
    fn defines_c_function(&self, name: &str) -> bool {
        self.find_c_function(name)
            .is_some_and(|n| self.is_defined(n))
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
            self.config.subsystem = Some(
                if self.defines_c_function("main") || self.defines_c_function("wmain") {
                    Subsystem::WindowsCui
                } else if self.defines_c_function("WinMain")
                    || self.defines_c_function("wWinMain")
                    || self.config.dll
                {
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
                },
            );
        }
        // Entry names are C names: `mainCRTStartup` is `_mainCRTStartup` on x86.
        let entry = match &self.config.entry {
            // e.g. `/ENTRY:start` => `_start` on x86, or `_start@4` if only
            // a stdcall `start` exists.
            Some(e) => self
                .find_c_function(e)
                .map_or_else(|| c_symbol(self.machine, e), str::to_string),
            // The CRT's DLL entry is `BOOL WINAPI _DllMainCRTStartup(HINSTANCE,
            // DWORD, LPVOID)`: stdcall with 12 bytes of arguments.
            None if self.config.dll && self.machine == Machine::I386 => {
                "__DllMainCRTStartup@12".into()
            }
            None if self.config.dll => "_DllMainCRTStartup".into(),
            None => c_symbol(
                self.machine,
                match self.config.subsystem {
                    Some(Subsystem::WindowsGui) if self.defines_c_function("wWinMain") => {
                        "wWinMainCRTStartup"
                    }
                    Some(Subsystem::WindowsGui) => "WinMainCRTStartup",
                    _ if self.defines_c_function("wmain") => "wmainCRTStartup",
                    _ => "mainCRTStartup",
                },
            ),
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
        // `/DELAYLOAD` needs the helper from delayimp.lib, like an `/INCLUDE`.
        let helper = (!self.config.delay_loads.is_empty())
            .then(|| crate::delayimp::helper(self.machine).to_string());
        for inc in std::mem::take(&mut self.config.includes)
            .into_iter()
            .chain(helper)
        {
            let (id, _) = self.symtab.intern(leak(inc));
            self.roots.push(id);
            self.reference(id);
        }
        // link.exe loads the load-configuration structure from a library on its
        // own if one provides it (e.g. `loadcfg.obj` in the CRT), even when no
        // object references it: the loader reads it from the data directory,
        // and security features such as /GS and CFG depend on it.
        // Unlike `/INCLUDE`, a missing `_load_config_used` is not an error.
        let (id, _) = self
            .symtab
            .intern(leak(c_symbol(self.machine, "_load_config_used")));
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
        let (id, _) = self
            .symtab
            .intern(leak(c_symbol(self.machine, "__ImageBase")));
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
        ]
        .into_iter()
        // x86 only: the SafeSEH table of valid exception handlers (see
        // `crate::safeseh`; stays 0 without a table).
        .chain(
            (self.machine == Machine::I386)
                .then_some(["__safe_se_handler_table", "__safe_se_handler_count"])
                .into_iter()
                .flatten(),
        ) {
            let (id, _) = self.symtab.intern(leak(c_symbol(self.machine, name)));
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
            // x86: `.def` line `add` names the symbol `_add@8`.
            if !progress && self.queue.is_empty() && !self.alias_decorated_exports() {
                return Ok(());
            }
        }
    }
}

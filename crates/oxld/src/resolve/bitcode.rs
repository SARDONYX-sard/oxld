// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! LLVM bitcode inputs and running LTO on them.

use std::path::Path;

use oxld_coff::consts::Machine;

use crate::config::Directives;
use crate::error::Result;
use crate::ids::Idx;
use crate::symtab::SymKind;

use super::parse::parse_object;
use super::{Linker, ObjSym};

impl Linker {
    /// Adds an LLVM bitcode file: its definitions become [`SymKind::Bitcode`]
    /// and its references pull in archive members, exactly like an object's.
    pub(super) fn merge_bitcode(&mut self, display: String, data: &'static [u8]) -> Result<()> {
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
            if let Some(id) = self.symtab.find(&crate::arch::c_symbol(self.machine, name)) {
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
}

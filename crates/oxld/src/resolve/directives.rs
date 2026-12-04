// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Linker directives (`.drectve`) and what they add: exports, default
//! libraries, alternate names, manifest dependencies, resources.

use std::path::Path;

use crate::bail;
use crate::config::{Directives, normalize_lib_name};
use crate::error::Lnk;
use crate::error::Result;
use crate::exports::{ExportSource, ExportSpec};
use crate::ids::SymId;
use crate::symtab::leak;

use super::Linker;

impl Linker {
    pub(super) fn apply_directives(&mut self, origin: &str, d: Directives) -> Result<()> {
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
    pub(super) fn add_export(&mut self, spec: ExportSpec, source: ExportSource) {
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

    pub(super) fn request_default_lib(&mut self, lib: String) {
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

    pub(super) fn add_alternate_name(&mut self, from: String, to: String) {
        let (id, _) = self.symtab.intern(leak(from));
        let sym = self.symtab.get_mut(id);
        if sym.alias.is_none() {
            sym.alias = Some(leak(to));
        }
    }
}

//! Linker directives (`.drectve`) and what they add: exports, default
//! libraries, alternate names, manifest dependencies, resources.

use std::path::Path;

use oxld_coff::consts::Machine;
use rustc_hash::FxHashMap;

use crate::bail;
use crate::config::{Directives, normalize_lib_name};
use crate::error::Lnk;
use crate::error::Result;
use crate::exports::{ExportSource, ExportSpec};
use crate::ids::SymId;
use crate::mangle;
use crate::symtab::{SymKind, leak};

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
        // Precedence, as found with link.exe:
        // - `/SUBSYSTEM`: the directive wins over the command line, and a
        //   later object over an earlier one; its version only if it has
        //   one. e.g. `/SUBSYSTEM:CONSOLE,6.03` on the command line and
        //   `/SUBSYSTEM:WINDOWS` in an object => WINDOWS, version 6.03.
        // - `/ENTRY`: the first one wins (the command line's, else the first
        //   object's); a different one later is ignored with LNK4258.
        // - `/STACK`, `/HEAP`: the command line wins, silently.
        if let Some((subsystem, version)) = d.subsystem {
            self.config.subsystem = Some(subsystem);
            if version.is_some() {
                self.config.subsystem_version = version;
            }
        }
        if let Some(entry) = d.entry {
            match &self.config.entry {
                None => self.config.entry = Some(entry),
                Some(first) if *first != entry => self.config.diag.warn(
                    origin,
                    Lnk::DirectiveNotCompatible,
                    format_args!(
                        "directive '/ENTRY:{entry}' not compatible with switch '/ENTRY:{first}'; ignored"
                    ),
                ),
                Some(_) => {}
            }
        }
        self.config.sections.extend(d.sections);
        if self.config.stack.is_none() {
            self.config.stack = d.stack;
        }
        if self.config.heap.is_none() {
            self.config.heap = d.heap;
        }
        for g in d.guard_syms {
            let (id, _) = self.symtab.intern(leak(g.symbol));
            self.guard_syms.push((id, g.suppressed));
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
    pub(super) fn add_export(&mut self, mut spec: ExportSpec, source: ExportSource) {
        // `/EXPORT:add` and `.def` files name C functions; objects' directives
        // already use symbol names (`/EXPORT:_add`).
        if self.machine == Machine::I386 && source == ExportSource::CommandLine {
            spec.decorate_x86();
        }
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

    /// x86: points each still undefined export at a decorated symbol for its
    /// C name, e.g. `.def` line `add` (symbol `_add`) at `_add@8`, loading
    /// the archive member that defines it. Returns whether anything changed.
    ///
    /// Like link.exe (and lld's `findMangle`); x64 has no decoration.
    pub(super) fn alias_decorated_exports(&mut self) -> bool {
        if self.machine != Machine::I386 {
            return false;
        }
        let pending: Vec<SymId> = self
            .export_requests
            .iter()
            .map(|&(_, _, id)| id)
            .filter(|&id| {
                !id.is_none() && {
                    let s = self.symtab.get(id);
                    s.kind == SymKind::Undefined && s.alias.is_none()
                }
            })
            .collect();
        if pending.is_empty() {
            return false;
        }
        let index = self.decorated_index();
        let mut progress = false;
        for id in pending {
            let Some(&target) = index.get(self.symtab.get(id).name) else {
                continue; // reported as undefined (LNK2001) later
            };
            self.symtab.get_mut(id).alias = Some(target);
            let (target, _) = self.symtab.intern(target);
            if matches!(self.symtab.get(target).kind, SymKind::Lazy { .. }) {
                self.reference(target);
            }
            progress = true;
        }
        progress
    }

    /// x86: cdecl name => the decorated symbol that stands for it (see
    /// [`mangle::plain_name`]), over every known or loadable symbol.
    /// e.g. `_add` => `_add@8`.
    fn decorated_index(&self) -> FxHashMap<String, &'static str> {
        let mut best: FxHashMap<String, (u8, &'static str)> = FxHashMap::default();
        for s in self
            .symtab
            .syms
            .iter()
            .filter(|s| s.kind != SymKind::Undefined)
        {
            if let Some((plain, rank)) = mangle::plain_name(s.name) {
                let e = best.entry(plain).or_insert((rank, s.name));
                if rank < e.0 {
                    *e = (rank, s.name);
                }
            }
        }
        best.into_iter().map(|(k, (_, v))| (k, v)).collect()
    }

    /// Deduplicates and sorts the exports and assigns ordinals; call after [`Linker::resolve`].
    pub fn finalize_exports(&mut self) -> Result<()> {
        let requests = std::mem::take(&mut self.export_requests);
        // x86 forwarders: the import library symbol is decorated like the
        // target, e.g. `fwd = KERNEL32.Sleep` with `_Sleep@4` => `_fwd@4`.
        let forwarders = self.machine == Machine::I386
            && requests.iter().any(|(s, _, _)| s.forward_to.is_some());
        let index = if forwarders {
            self.decorated_index()
        } else {
            FxHashMap::default()
        };
        let symtab = &self.symtab;
        let symbol_of = |spec: &ExportSpec, id: SymId| -> Option<String> {
            match &spec.forward_to {
                None if id.is_none() => None,
                None => Some(symtab.get(symtab.resolve_alias(id)).name.to_string()),
                Some(f) => {
                    let func = f.rsplit_once('.').map_or(f.as_str(), |(_, func)| func);
                    let plain = mangle::decorate(func);
                    let known = symtab
                        .find(&plain)
                        .is_some_and(|id| symtab.get(id).kind != SymKind::Undefined);
                    if known {
                        Some(plain)
                    } else {
                        index.get(&plain).map(|s| s.to_string())
                    }
                }
            }
        };
        self.exports =
            crate::exports::finalize(requests, self.machine, symbol_of, &self.config.diag)?;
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

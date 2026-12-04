//! SafeSEH (`/SAFESEH`, x86 only): the table of valid exception handlers.
//!
//! # Why x86 needs a table
//!
//! On x86, a function with `__try`/`__except` (or C++ `try`) pushes an
//! exception record onto the stack: a link to the previous record and the
//! address of its handler (e.g. `__except_handler4` from the CRT). When an
//! exception happens, Windows walks those records and calls each handler.
//!
//! ```text
//! push offset __except_handler4   ; handler address, on the stack
//! push dword ptr fs:[0]           ; previous record
//! mov  fs:[0], esp                ; this record is now the first one
//! ```
//!
//! A stack buffer overflow can overwrite such a record, so that the next
//! exception "handles" itself by jumping to the attacker's code. With
//! SafeSEH, Windows only calls a handler whose RVA is in a table of the
//! image (pointed to by the load config structure). x64 has no such records
//! (its unwind data is in `.pdata`), so the table is x86 only.
//!
//! # Where the linker finds the handlers
//!
//! - An object built with SafeSEH support says so with bit 0 of `@feat.00`
//!   (`cl` always sets it; `ml` with `/safeseh`), and lists the functions it
//!   uses as handlers, as symbol-table indices in its `.sxdata` section.
//! - A table is only correct if *every* object was checked: one object
//!   without the bit may register a handler the table does not list. Then
//!   link.exe builds no table at all (or fails, with an explicit `/SAFESEH`).
//!
//! # `IMAGE_DLLCHARACTERISTICS_NO_SEH`
//!
//! If every object supports SafeSEH but none has a handler, the image says
//! "no SEH handlers at all" in its header, and Windows refuses any. e.g. a
//! program without the CRT. Same without a load config structure, which is
//! where the table would be found.
//!
//! Follows lld's `Writer::createSEHTable` and `maybeAddRVATable`, with
//! link.exe's defaults (measured): without `/SAFESEH`, an incompatible
//! object means "no table", not an error.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: lld/COFF/Writer.cpp)

use oxld_coff::consts::Machine;

use crate::arch::c_symbol;
use crate::error::{Lnk, Result};
use crate::ids::ChunkId;
use crate::layout::Layout;
use crate::resolve::{Linker, ObjFile};
use crate::rva_table::{Target, set_absolute};
use crate::symtab::{SymKind, leak};
use crate::{bail, err};

/// `@feat.00` bit: the object supports SafeSEH (it lists its handlers).
const FEAT_SAFESEH: u32 = 0x1;

/// Name of the table's chunk in the image (sorted into `.rdata`).
pub const CHUNK_NAME: &str = ".rdata$sxdata";

/// The SafeSEH table of one link: handlers collected before layout, RVAs after.
#[derive(Debug)]
pub struct SafeSeh {
    handlers: Vec<Target>,
    /// Chunk of the table (`ChunkId::NONE` if there are no handlers), set by layout.
    pub chunk: ChunkId,
    /// Sorted, unique handler RVAs, set by [`finalize`].
    pub rvas: Vec<u32>,
    /// Set `IMAGE_DLLCHARACTERISTICS_NO_SEH`: there is no handler, or no load
    /// config structure to find the table through.
    pub no_seh: bool,
}

impl SafeSeh {
    /// Upper bound of the table size in bytes (4 per RVA), for layout.
    pub fn max_size(&self) -> u32 {
        // At most one entry per `.sxdata` index of the inputs, far below 2^30;
        // saturate instead of wrapping regardless.
        u32::try_from(self.handlers.len())
            .unwrap_or(u32::MAX)
            .saturating_mul(4)
    }
}

/// Collects the handlers (before layout, after `/OPT:REF`).
///
/// Returns `None` when no table is built: not x86, `/SAFESEH:NO`, or (by
/// default) an object without SafeSEH support. With an explicit `/SAFESEH`,
/// such objects are errors (LNK2026, then LNK1281).
pub fn collect(lk: &Linker) -> Result<Option<SafeSeh>> {
    if lk.machine != Machine::I386 || lk.config.safeseh == Some(false) {
        return Ok(None);
    }
    // Objects whose sections were all discarded (e.g. by `/OPT:REF`) add no code.
    let loaded = |f: &ObjFile| f.sections.iter().any(|s| s.live);

    let mut unsafe_files = lk
        .files
        .iter()
        .filter(|f| loaded(f) && f.feat00 & FEAT_SAFESEH == 0)
        .peekable();
    if unsafe_files.peek().is_some() {
        if lk.config.safeseh != Some(true) {
            return Ok(None);
        }
        for f in unsafe_files {
            lk.config.diag.error(&err!(
                f.name,
                Lnk::ModuleUnsafeForSafeSeh,
                "module unsafe for SAFESEH image."
            ));
        }
        let out = lk
            .config
            .out
            .as_deref()
            .map_or_else(|| "LINK".into(), |p| p.display().to_string());
        bail!(
            out,
            Lnk::SafeSehImageFailed,
            "Unable to generate SAFESEH image."
        );
    }

    let handlers = handlers(lk);

    let load_config = leak(c_symbol(lk.machine, "_load_config_used"));
    let has_load_config = lk
        .symtab
        .find(load_config)
        .is_some_and(|id| matches!(lk.symtab.get(id).kind, SymKind::Defined { .. }));
    Ok(Some(SafeSeh {
        no_seh: handlers.is_empty() || !has_load_config,
        handlers,
        chunk: ChunkId::NONE,
        rvas: Vec::new(),
    }))
}

/// Points `___safe_se_handler_table` at the table's chunk (from layout).
pub fn define_table_symbol(lk: &mut Linker, t: &SafeSeh) {
    if t.chunk.is_none() {
        return; // no handlers: stays 0
    }
    let (id, _) = lk
        .symtab
        .intern(leak(c_symbol(lk.machine, "__safe_se_handler_table")));
    let sym = lk.symtab.get_mut(id);
    sym.kind = SymKind::LinkerChunk;
    sym.chunk = t.chunk;
}

/// After layout: resolves the handlers to sorted RVAs and sets
/// `___safe_se_handler_count`.
pub fn finalize(lk: &mut Linker, layout: &Layout, t: &mut SafeSeh) {
    let mut rvas: Vec<u32> = t
        .handlers
        .iter()
        .filter_map(|&h| h.rva(lk, layout))
        .collect();
    // `/OPT:ICF` can fold two handlers into one address.
    rvas.sort_unstable();
    rvas.dedup();
    set_absolute(lk, "__safe_se_handler_count", rvas.len() as u64);
    t.rvas = rvas;
}

/// The exception handlers that the loaded objects declare in `.sxdata`,
/// sorted and unique.
fn handlers(lk: &Linker) -> Vec<Target> {
    let mut handlers = Vec::new();
    for (fi, f) in lk.files.iter_enumerated() {
        if !f.sections.iter().any(|s| s.live) {
            continue; // not loaded
        }
        for sec in f.sections.iter().filter(|s| s.name == ".sxdata") {
            // e.g. `05 00 00 00` = symbol #5 of this object, `__except_handler4`.
            let (indices, _) = sec.data.as_chunks::<4>();
            handlers.extend(
                indices
                    .iter()
                    .filter_map(|b| Target::of(f, fi, u32::from_le_bytes(*b))),
            );
        }
    }
    handlers.sort_unstable();
    handlers.dedup();
    handlers
}

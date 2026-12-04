//! Parsing an object file into the linker's view of its sections and
//! symbols (done in parallel, before merging).

use oxld_coff::consts::{
    IMAGE_SCN_LNK_COMDAT, IMAGE_SCN_LNK_INFO, IMAGE_SCN_LNK_REMOVE, IMAGE_SYM_ABSOLUTE,
    comdat_select, section_alignment, sym_class,
};
use oxld_coff::object::ObjectFile;

use crate::config::Directives;
use crate::diag::Diag;
use crate::err;
use crate::error::Lnk;
use crate::error::Result;
use crate::ids::{ChunkId, SectionNumber};

use super::{InputSection, ObjSym};

/// An external symbol record, pre-digested for [`Linker::merge_object`].
pub(super) struct ExtSym {
    /// Symbol table index.
    pub(super) index: u32,
    pub(super) name: &'static str,
    /// `hash_name(name)`, computed on a worker thread.
    pub(super) hash: u64,
    pub(super) value: u32,
    pub(super) section_number: i32,
    pub(super) storage_class: u8,
    /// For weak externals: the fallback symbol's name.
    pub(super) weak_tag: Option<&'static str>,
}

/// An object file parsed without touching any shared state, so many can be
/// parsed in parallel (see [`Linker::merge_object`] for the sequential half).
pub(crate) struct ParsedObject {
    pub(super) name: String,
    pub(super) obj: ObjectFile<'static>,
    pub(super) sections: Vec<InputSection>,
    /// Per symbol-table index: locals already resolved; externals are filled in at merge time.
    pub(super) obj_syms: Vec<ObjSym>,
    /// External (and weak external) symbols, with precomputed name hashes.
    pub(super) externals: Vec<ExtSym>,
    /// Per section: COMDAT selection (0 = not a COMDAT).
    pub(super) selection: Vec<u8>,
    /// Per section: associated section number for `ASSOCIATIVE` COMDATs.
    pub(super) assoc: Vec<u32>,
    /// Per section: symbol index of the COMDAT leader, or `u32::MAX`.
    pub(super) leader: Vec<u32>,
    /// Parsed `.drectve` contents.
    pub(super) directives: Option<Directives>,
    pub(super) feat00: u32,
    pub(super) vol_md: u32,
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
    let mut vol_md = 0;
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
                match s.name {
                    "@feat.00" => feat00 = s.value,
                    "@vol.md" => vol_md = s.value,
                    _ => {}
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
        vol_md,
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

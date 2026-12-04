// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Resources: `.res` inputs become the image's `.rsrc` section; `/MANIFEST`.
//!
//! # What resources are
//!
//! Read-only data the program and Windows look up by *type*, *name* and
//! *language* at run time: icons shown by Explorer, version info shown in the
//! file's Properties dialog, dialog templates, string tables, and the
//! application manifest (which tells Windows e.g. "run without admin rights"
//! or "use Common Controls v6"). `rc.exe` compiles a `.rc` script to a `.res`
//! file; link.exe (through `cvtres.exe`) turns all `.res` inputs into one
//! `.rsrc` section and points data directory 2 (RESOURCE) at it.
//!
//! # The `.rsrc` format
//!
//! A three-level tree (type -> name -> language) of
//! `IMAGE_RESOURCE_DIRECTORY` tables:
//!
//! ```text
//! u32 Characteristics, u32 TimeDateStamp, u16 Major, u16 Minor,
//! u16 NumberOfNamedEntries, u16 NumberOfIdEntries,
//! then entries of { u32 NameOrId, u32 OffsetToData }:
//!   NameOrId:     bit 31 set => offset of a name string, else a 16-bit ordinal
//!   OffsetToData: bit 31 set => offset of a sub-directory, else of a data entry
//! ```
//!
//! Named entries come first, sorted; then ordinals, ascending (Windows
//! binary-searches them). Offsets are relative to the start of `.rsrc`.
//! Leaves are `IMAGE_RESOURCE_DATA_ENTRY { u32 DataRVA, u32 Size, u32 CodePage,
//! u32 Reserved }`; `DataRVA` is an RVA (not an offset), so it is only known
//! once the section has an address.
//!
//! Order inside the section (the same as link.exe, checked with dumpbin):
//! all directory tables breadth-first, then data entries, then name strings
//! (`u16 length` + UTF-16, no terminator), then the data, each blob 8-aligned.
//!
//! Design follows LLVM's `WindowsResource.cpp` (the `cvtres` equivalent used by lld).
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: llvm/lib/Object/WindowsResource.cpp, lld/COFF/DriverUtils.cpp)

use std::collections::BTreeMap;
use std::path::Path;

use oxld_coff::bytes::put_u32;
use oxld_coff::res::{ResEntry, ResName};

use crate::config::{Config, ManifestMode};
use crate::error::Lnk;
use crate::error::Result;
use crate::{bail, err};

/// `RT_MANIFEST`: resource type of an application manifest.
const RT_MANIFEST: u16 = 24;
/// Language of the generated manifest: 1033 = English (United States), as link.exe.
const LANG_EN_US: u16 = 1033;

/// A finished `.rsrc` image, except for the RVAs in its data entries.
#[derive(Debug)]
pub struct ResourceTable {
    /// The section contents, with data-entry RVA fields holding *offsets*.
    pub bytes: Vec<u8>,
    /// Positions of the `DataRVA` fields; the section RVA is added at write time.
    fixups: Vec<u32>,
}

type Langs<'a> = BTreeMap<u16, (usize, &'a [u8])>; // language -> (input order, data)
type Names<'a> = BTreeMap<ResName, Langs<'a>>;

impl ResourceTable {
    /// Builds the tree. Each entry's `origin` names its file for diagnostics.
    /// The same (type, name, language) twice is an error, as in link.exe (CVT1100).
    pub fn build(entries: &[(String, ResEntry<'_>)]) -> Result<Option<Self>> {
        if entries.is_empty() {
            return Ok(None);
        }
        let too_big = || err!("LINK", Lnk::ImageTooLarge, ".rsrc section too large");
        let mut tree: BTreeMap<ResName, Names<'_>> = BTreeMap::new();
        for (i, (origin, e)) in entries.iter().enumerate() {
            let langs = tree
                .entry(e.typ.clone())
                .or_default()
                .entry(e.name.clone())
                .or_default();
            if langs.insert(e.language, (i, e.data)).is_some() {
                bail!(
                    origin,
                    Lnk::CoffConversionFailed,
                    "duplicate resource. type:{}, name:{}, language:{:#06x}",
                    e.typ,
                    e.name,
                    e.language
                );
            }
        }

        // --- Sizes ------------------------------------------------------
        // Counts are bounded by the number of input entries; every input entry
        // came from a file in memory, so these products fit in usize. The
        // final size is checked against u32 below.
        let table = |n: usize| 16 + 8 * n;
        let mut dir_size = table(tree.len());
        for names in tree.values() {
            dir_size += table(names.len());
            dir_size += names.values().map(|l| table(l.len())).sum::<usize>();
        }
        let data_entries_off = dir_size;
        let strings_off = data_entries_off + 16 * entries.len();
        // Name strings: one per named tree node (a type, or a name under a
        // type), in order of first appearance in the input, type before name;
        // this is where link.exe puts them.
        type NodeKey<'k> = (&'k ResName, Option<&'k ResName>);
        let mut str_off: rustc_hash::FxHashMap<NodeKey<'_>, usize> = Default::default();
        let mut string_list: Vec<(usize, &[u16])> = Vec::new();
        let mut next_string = strings_off;
        for (_, e) in entries {
            for k in [(&e.typ, None), (&e.typ, Some(&e.name))] {
                let ResName::Name(s) = k.1.unwrap_or(k.0) else {
                    continue;
                };
                str_off.entry(k).or_insert_with(|| {
                    string_list.push((next_string, s));
                    next_string += 2 + 2 * s.len();
                    next_string - 2 - 2 * s.len()
                });
            }
        }
        // link.exe starts the data on a 16-byte boundary.
        let mut data_off = next_string.next_multiple_of(16);
        // Data blobs in input order, 8-aligned.
        let mut blob_off = vec![0usize; entries.len()];
        for (i, (_, e)) in entries.iter().enumerate() {
            blob_off[i] = data_off;
            data_off = (data_off + e.data.len()).next_multiple_of(8);
        }
        let total = data_off;
        u32::try_from(total).map_err(|_| too_big())?;

        // --- Contents -----------------------------------------------------
        // All offsets below are < `total`, which fits in u32 (checked above).
        let mut b = vec![0u8; total];
        let mut fixups = Vec::with_capacity(entries.len());
        let mut next_dir = 0usize; // where the next directory table goes (BFS)
        let mut next_data_entry = data_entries_off;

        // Writes a directory header for `keys` at `at` and returns the offset of
        // its first entry. Named keys are counted separately from ordinals.
        let header = |b: &mut [u8], at: usize, keys: &mut dyn Iterator<Item = &ResName>| {
            let (mut named, mut ids) = (0u16, 0u16);
            for k in keys {
                // Counts <= 65535 per table: a table has at most one entry per
                // distinct u16 ordinal plus names; wrapping is unreachable in practice.
                match k {
                    ResName::Name(_) => named = named.wrapping_add(1),
                    ResName::Id(_) => ids = ids.wrapping_add(1),
                }
            }
            b[at + 12..at + 14].copy_from_slice(&named.to_le_bytes());
            b[at + 14..at + 16].copy_from_slice(&ids.to_le_bytes());
            at + 16
        };
        for &(at, units) in &string_list {
            // `u16` length: a name longer than 65535 units cannot come from rc.exe;
            // `as u16` would truncate, so such names are cut short consistently.
            b[at..at + 2].copy_from_slice(&(units.len() as u16).to_le_bytes());
            for (i, u) in units.iter().enumerate() {
                b[at + 2 + 2 * i..][..2].copy_from_slice(&u.to_le_bytes());
            }
        }
        let key = |node: NodeKey<'_>| match node.1.unwrap_or(node.0) {
            ResName::Id(id) => u32::from(*id),
            ResName::Name(_) => str_off[&node] as u32 | 0x8000_0000,
        };

        // Level 0: the root, whose entries point at one table per type.
        let root = next_dir;
        next_dir += table(tree.len());
        let mut e = header(&mut b, root, &mut tree.keys());
        let mut type_dirs = Vec::with_capacity(tree.len());
        for (t, names) in &tree {
            let k = key((t, None));
            put_u32(&mut b, e, k);
            put_u32(&mut b, e + 4, next_dir as u32 | 0x8000_0000);
            type_dirs.push(next_dir);
            next_dir += table(names.len());
            e += 8;
        }
        // Level 1: per type, entries point at one table per name.
        let mut name_dirs = Vec::new();
        for ((t, names), &at) in tree.iter().zip(&type_dirs) {
            let mut e = header(&mut b, at, &mut names.keys());
            for (n, langs) in names {
                let k = key((t, Some(n)));
                put_u32(&mut b, e, k);
                put_u32(&mut b, e + 4, next_dir as u32 | 0x8000_0000);
                name_dirs.push((next_dir, langs));
                next_dir += table(langs.len());
                e += 8;
            }
        }
        // Level 2: per name, one entry per language, pointing at a data entry.
        for (at, langs) in name_dirs {
            let mut e = header(&mut b, at, &mut langs.keys().map(|_| &ResName::Id(0)));
            for (&lang, &(i, data)) in langs {
                put_u32(&mut b, e, u32::from(lang));
                put_u32(&mut b, e + 4, next_data_entry as u32);
                let d = next_data_entry;
                put_u32(&mut b, d, blob_off[i] as u32); // becomes an RVA in `write`
                put_u32(&mut b, d + 4, data.len() as u32); // < total: fits
                fixups.push(d as u32);
                b[blob_off[i]..][..data.len()].copy_from_slice(data);
                next_data_entry += 16;
                e += 8;
            }
        }
        debug_assert_eq!(next_dir, data_entries_off);
        Ok(Some(Self { bytes: b, fixups }))
    }

    pub fn size(&self) -> u32 {
        self.bytes.len() as u32 // checked to fit when built
    }

    /// Copies the table into `out`, turning data offsets into RVAs.
    pub fn write(&self, out: &mut [u8], rva: u32) {
        out.copy_from_slice(&self.bytes);
        for &f in &self.fixups {
            let f = f as usize;
            let off = u32::from_le_bytes(out[f..f + 4].try_into().unwrap());
            // `rva + off` is inside the image (< 2 GiB): no overflow.
            put_u32(out, f, rva.wrapping_add(off));
        }
    }
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

/// The application manifest link.exe generates, byte for byte (single
/// quotes, CRLF line ends). e.g. with defaults:
///
/// ```text
/// <?xml version='1.0' encoding='UTF-8' standalone='yes'?>
/// <assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>
///   <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
///     <security>
///       <requestedPrivileges>
///         <requestedExecutionLevel level='asInvoker' uiAccess='false' />
///       </requestedPrivileges>
///     </security>
///   </trustInfo>
/// </assembly>
/// ```
pub fn manifest_xml(config: &Config, dependencies: &[String]) -> String {
    let mut s = String::from(
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\r\n\
         <assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>\r\n",
    );
    if let Some((level, ui_access)) = &config.manifest_uac {
        s.push_str(
            "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n    \
             <security>\r\n      <requestedPrivileges>\r\n",
        );
        s.push_str(&format!(
            "        <requestedExecutionLevel level={level} uiAccess={ui_access} />\r\n"
        ));
        s.push_str("      </requestedPrivileges>\r\n    </security>\r\n  </trustInfo>\r\n");
    }
    for dep in dependencies {
        s.push_str(&format!(
            "  <dependency>\r\n    <dependentAssembly>\r\n      \
             <assemblyIdentity {dep} />\r\n    </dependentAssembly>\r\n  </dependency>\r\n"
        ));
    }
    s.push_str("</assembly>\r\n");
    s
}

/// `/MANIFEST` handling. With `EMBED`, returns the manifest XML to add as
/// resource (type 24, the given ID, language 1033). Without it, writes the
/// side-by-side file (`/MANIFESTFILE`, default `<output>.manifest`).
pub fn manifest(config: &Config, dependencies: &[String], out: &Path) -> Result<Option<String>> {
    if !config.manifest_inputs.is_empty() && config.manifest != ManifestMode::No {
        config.diag.warn(
            "LINK",
            Lnk::UnrecognizedOption,
            "/MANIFESTINPUT is not supported yet (needs manifest merging); ignored",
        );
    }
    match config.manifest {
        ManifestMode::No => Ok(None),
        ManifestMode::Embed => Ok(Some(manifest_xml(config, dependencies))),
        ManifestMode::SideBySide => {
            let path = config.manifest_file.clone().unwrap_or_else(|| {
                let mut p = out.as_os_str().to_owned();
                p.push(".manifest");
                p.into()
            });
            std::fs::write(&path, manifest_xml(config, dependencies)).map_err(|e| {
                err!(
                    "LINK",
                    Lnk::CannotOpenFile,
                    "cannot open file '{}': {e}",
                    path.display()
                )
            })?;
            Ok(None)
        }
    }
}

/// The resource entry for an embedded manifest.
/// ID: `/MANIFEST:EMBED,ID=n`, default 1 for an EXE and 2 for a DLL (link.exe).
pub fn manifest_entry<'a>(config: &Config, xml: &'a str) -> ResEntry<'a> {
    let default_id = if config.dll { 2 } else { 1 };
    ResEntry {
        typ: ResName::Id(RT_MANIFEST),
        name: ResName::Id(config.manifest_id.unwrap_or(default_id)),
        language: LANG_EN_US,
        data: xml.as_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> ResName {
        ResName::Name(s.encode_utf16().collect())
    }

    /// Same input as `rc.exe` produces for
    /// `MYDATA RCDATA {"abc"}`, `7 RCDATA {"seven"}`, `CUSTOM NAMED {"xyz"}`,
    /// `7 RCDATA {"nana"}` (Japanese) and a string table; compared with link.exe's
    /// output (dumped from `.rsrc`).
    #[test]
    fn tree_layout_matches_link_exe() {
        let e = |t: ResName, n: ResName, lang: u16, d: &'static [u8]| {
            (
                "r.res".to_string(),
                ResEntry {
                    typ: t,
                    name: n,
                    language: lang,
                    data: d,
                },
            )
        };
        let entries = vec![
            e(ResName::Id(10), name("MYDATA"), 1033, b"abc"),
            e(ResName::Id(10), ResName::Id(7), 1033, b"seven"),
            e(name("NAMED"), name("CUSTOM"), 1033, b"xyz"),
            e(ResName::Id(10), ResName::Id(7), 1041, b"nana"),
            e(ResName::Id(6), ResName::Id(1), 1033, &[0; 0x34]),
        ];
        let t = ResourceTable::build(&entries).unwrap().unwrap();
        let mut out = vec![0; t.bytes.len()];
        t.write(&mut out, 0x5000);
        let u32_at = |o: usize| u32::from_le_bytes(out[o..o + 4].try_into().unwrap());
        // link.exe: size 0x1b8, root has 1 named + 2 ID entries.
        assert_eq!(out.len(), 0x1b8);
        assert_eq!(&out[12..16], &[1, 0, 2, 0]);
        // Second-level tables at 0x28 (NAMED), 0x40 (6), 0x58 (10).
        assert_eq!(u32_at(16 + 4), 0x8000_0028);
        assert_eq!(u32_at(16 + 8 + 4), 0x8000_0040);
        assert_eq!(u32_at(16 + 16 + 4), 0x8000_0058);
        // Data entries start at 0xe0; data at 0x160 (abc), 0x168 (seven) ...
        assert_eq!(u32_at(0x100), 0x5160, "MYDATA -> abc");
        assert_eq!(u32_at(0x110), 0x5168, "7/1033 -> seven");
        assert_eq!(u32_at(0x120), 0x5178, "7/1041 -> nana");
        assert_eq!(&out[0x160..0x163], b"abc");

        let dup = vec![entries[0].clone(), entries[0].clone()];
        assert!(ResourceTable::build(&dup).is_err(), "duplicate resource");
    }

    #[test]
    fn manifest_text_matches_link_exe() {
        let mut c = Config::default();
        let xml = manifest_xml(&c, &[]);
        assert_eq!(xml.len(), 0x17d, "same size as link.exe's default manifest");
        assert!(xml.contains("<requestedExecutionLevel level='asInvoker' uiAccess='false' />\r\n"));
        c.manifest_uac = None;
        assert!(!manifest_xml(&c, &["type='win32'".into()]).contains("trustInfo"));
    }
}

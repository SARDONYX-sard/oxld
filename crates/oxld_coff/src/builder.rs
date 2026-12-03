//! Minimal writers for COFF objects, short import objects and archives.
//!
//! Used by the linker to write import libraries (`/IMPLIB`), and by tests to
//! create `.obj` files byte-by-byte without a compiler, e.g.
//!
//! ```
//! use oxld_coff::builder::ObjectBuilder;
//! use oxld_coff::consts::{Machine, IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, sym_class};
//!
//! let mut b = ObjectBuilder::new(Machine::Amd64);
//! // `mov eax, 42; ret`
//! let text = b.add_section(".text", IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
//!                          &[0xb8, 42, 0, 0, 0, 0xc3]);
//! b.add_symbol("main", 0, text as i32, sym_class::EXTERNAL);
//! let bytes = b.build();
//! let obj = oxld_coff::object::ObjectFile::parse(&bytes).unwrap();
//! assert_eq!(obj.sections[0].name, ".text");
//! ```
//!
//! Only what the readers need is emitted: no line numbers, no checksums.
//!
//! Arithmetic note: unlike the readers, every size here comes from the caller
//! (the linker's own data or test code), not from an untrusted file, and is
//! tiny compared to `usize`, so plain `+`/`*` are used; an overflow would be a
//! bug and panics in debug builds. Narrowing casts that could truncate use
//! `try_from(..).expect(..)`.

use crate::consts::Machine;

struct Section {
    name: String,
    characteristics: u32,
    data: Vec<u8>,
    /// For uninitialized sections: size without file data.
    bss_size: u32,
    /// (offset, symbol index, type)
    relocs: Vec<(u32, u32, u16)>,
}

struct Sym {
    name: String,
    value: u32,
    section_number: i32,
    storage_class: u8,
    aux: Vec<[u8; 18]>,
}

/// Builds a regular (non-bigobj) COFF object in memory.
pub struct ObjectBuilder {
    machine: Machine,
    sections: Vec<Section>,
    symbols: Vec<Sym>,
}

impl ObjectBuilder {
    pub fn new(machine: Machine) -> Self {
        Self {
            machine,
            sections: Vec::new(),
            symbols: Vec::new(),
        }
    }

    /// Adds a section and returns its 1-based section number.
    pub fn add_section(&mut self, name: &str, characteristics: u32, data: &[u8]) -> u16 {
        self.sections.push(Section {
            name: name.into(),
            characteristics,
            data: data.to_vec(),
            bss_size: 0,
            relocs: Vec::new(),
        });
        u16::try_from(self.sections.len()).expect("too many sections")
    }

    /// Adds an uninitialized (`.bss`-like) section of `size` bytes.
    pub fn add_bss_section(&mut self, name: &str, characteristics: u32, size: u32) -> u16 {
        let n = self.add_section(name, characteristics, &[]);
        self.sections[n as usize - 1].bss_size = size;
        n
    }

    /// Adds a symbol and returns its symbol table index.
    pub fn add_symbol(
        &mut self,
        name: &str,
        value: u32,
        section_number: i32,
        storage_class: u8,
    ) -> u32 {
        self.add_symbol_with_aux(name, value, section_number, storage_class, Vec::new())
    }

    /// Adds a symbol followed by raw aux records.
    pub fn add_symbol_with_aux(
        &mut self,
        name: &str,
        value: u32,
        section_number: i32,
        storage_class: u8,
        aux: Vec<[u8; 18]>,
    ) -> u32 {
        let index: usize = self.symbols.iter().map(|s| 1 + s.aux.len()).sum();
        self.symbols.push(Sym {
            name: name.into(),
            value,
            section_number,
            storage_class,
            aux,
        });
        u32::try_from(index).expect("too many symbols")
    }

    /// Adds a STATIC section-definition symbol with its aux record.
    ///
    /// For COMDAT sections, `selection` is one of [`crate::consts::comdat_select`] and
    /// `assoc` the associated section number (for `ASSOCIATIVE`).
    pub fn add_section_symbol(&mut self, section: u16, selection: u8, assoc: u16) -> u32 {
        let s = &self.sections[section as usize - 1];
        let mut aux = [0u8; 18];
        aux[0..4].copy_from_slice(&(s.data.len() as u32).to_le_bytes());
        aux[4..6].copy_from_slice(&(s.relocs.len() as u16).to_le_bytes());
        aux[12..14].copy_from_slice(&assoc.to_le_bytes());
        aux[14] = selection;
        let name = s.name.clone();
        self.add_symbol_with_aux(
            &name,
            0,
            section as i32,
            crate::consts::sym_class::STATIC,
            vec![aux],
        )
    }

    /// Adds a WEAK_EXTERNAL symbol `name` whose fallback is symbol `tag_index`.
    pub fn add_weak_external(&mut self, name: &str, tag_index: u32, characteristics: u32) -> u32 {
        let mut aux = [0u8; 18];
        aux[0..4].copy_from_slice(&tag_index.to_le_bytes());
        aux[4..8].copy_from_slice(&characteristics.to_le_bytes());
        self.add_symbol_with_aux(
            name,
            0,
            0,
            crate::consts::sym_class::WEAK_EXTERNAL,
            vec![aux],
        )
    }

    /// Adds a relocation to `section` (1-based).
    pub fn add_reloc(&mut self, section: u16, offset: u32, symbol_index: u32, kind: u16) {
        self.sections[section as usize - 1]
            .relocs
            .push((offset, symbol_index, kind));
    }

    /// Serializes the object.
    pub fn build(&self) -> Vec<u8> {
        let mut strtab: Vec<u8> = vec![0; 4]; // size placeholder
        let mut long_name = |name: &str| -> u32 {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            off
        };

        let header_size = 20 + 40 * self.sections.len();
        let mut out = vec![0u8; header_size];
        // Section data and relocations.
        let mut sec_headers = Vec::new();
        for s in &self.sections {
            let data_off = if s.data.is_empty() {
                0
            } else {
                out.len() as u32
            };
            out.extend_from_slice(&s.data);
            let reloc_off = if s.relocs.is_empty() {
                0
            } else {
                out.len() as u32
            };
            for &(off, sym, kind) in &s.relocs {
                out.extend_from_slice(&off.to_le_bytes());
                out.extend_from_slice(&sym.to_le_bytes());
                out.extend_from_slice(&kind.to_le_bytes());
            }
            let mut h = [0u8; 40];
            if s.name.len() <= 8 {
                h[..s.name.len()].copy_from_slice(s.name.as_bytes());
            } else {
                let n = format!("/{}", long_name(&s.name));
                h[..n.len()].copy_from_slice(n.as_bytes());
            }
            let size = if s.data.is_empty() {
                s.bss_size
            } else {
                s.data.len() as u32
            };
            h[16..20].copy_from_slice(&size.to_le_bytes());
            h[20..24].copy_from_slice(&data_off.to_le_bytes());
            h[24..28].copy_from_slice(&reloc_off.to_le_bytes());
            h[32..34].copy_from_slice(&(s.relocs.len() as u16).to_le_bytes());
            h[36..40].copy_from_slice(&s.characteristics.to_le_bytes());
            sec_headers.push(h);
        }
        // Symbol table.
        let symtab_off = out.len() as u32;
        let mut nsyms = 0u32;
        for s in &self.symbols {
            let mut r = [0u8; 18];
            if s.name.len() <= 8 {
                r[..s.name.len()].copy_from_slice(s.name.as_bytes());
            } else {
                r[4..8].copy_from_slice(&long_name(&s.name).to_le_bytes());
            }
            r[8..12].copy_from_slice(&s.value.to_le_bytes());
            r[12..14].copy_from_slice(&(s.section_number as i16).to_le_bytes());
            r[16] = s.storage_class;
            r[17] = s.aux.len() as u8;
            out.extend_from_slice(&r);
            for a in &s.aux {
                out.extend_from_slice(a);
            }
            nsyms += 1 + s.aux.len() as u32;
        }
        let strtab_len = strtab.len() as u32;
        strtab[0..4].copy_from_slice(&strtab_len.to_le_bytes());
        out.extend_from_slice(&strtab);

        // File header.
        out[0..2].copy_from_slice(&(self.machine as u16).to_le_bytes());
        out[2..4].copy_from_slice(&(self.sections.len() as u16).to_le_bytes());
        out[8..12].copy_from_slice(&symtab_off.to_le_bytes());
        out[12..16].copy_from_slice(&nsyms.to_le_bytes());
        for (i, h) in sec_headers.iter().enumerate() {
            out[20 + 40 * i..][..40].copy_from_slice(h);
        }
        out
    }
}

/// Builds a short import object (one member of an import library).
///
/// `typ` = kind (0 code, 1 data, 2 const) | name type << 2.
pub fn import_object(machine: Machine, symbol: &str, dll: &str, hint: u16, typ: u16) -> Vec<u8> {
    let mut v = vec![0u8; 20];
    v[2..4].copy_from_slice(&0xffffu16.to_le_bytes());
    v[6..8].copy_from_slice(&(machine as u16).to_le_bytes());
    let size = (symbol.len() + dll.len() + 2) as u32;
    v[12..16].copy_from_slice(&size.to_le_bytes());
    v[16..18].copy_from_slice(&hint.to_le_bytes());
    v[18..20].copy_from_slice(&typ.to_le_bytes());
    v.extend_from_slice(symbol.as_bytes());
    v.push(0);
    v.extend_from_slice(dll.as_bytes());
    v.push(0);
    v
}

// ---------------------------------------------------------------------------
// Import library members
// ---------------------------------------------------------------------------
//
// An import library (`foo.lib` for `foo.dll`) holds one short import object per
// export (see [`import_object`]) plus three small regular objects. Linkers that
// build the import directory themselves (oxld, lld, modern link.exe) do not
// need them, but older tools pull `__IMPORT_DESCRIPTOR_foo` to get the
// directory entry the way pre-short-import libraries worked, so every import
// library carries them. Their layout follows LLVM's `COFFImportFile.cpp`.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: llvm/lib/Object/COFFImportFile.cpp)

const IMAGE_SCN_ALIGN_2BYTES: u32 = 0x0020_0000;
const IMAGE_SCN_ALIGN_4BYTES: u32 = 0x0030_0000;
const IMAGE_SCN_ALIGN_8BYTES: u32 = 0x0040_0000;
const IDATA_RW: u32 = crate::consts::IMAGE_SCN_CNT_INITIALIZED_DATA
    | crate::consts::IMAGE_SCN_MEM_READ
    | crate::consts::IMAGE_SCN_MEM_WRITE;

/// The "image-relative 32-bit" relocation type of `machine` (`ADDR32NB` on x64).
fn rva_reloc(machine: Machine) -> u16 {
    match machine {
        Machine::I386 => 0x7,  // IMAGE_REL_I386_DIR32NB
        Machine::Arm64 => 0x2, // IMAGE_REL_ARM64_ADDR32NB
        Machine::ArmNt => 0x2, // IMAGE_REL_ARM_ADDR32NB
        _ => crate::consts::amd64::ADDR32NB,
    }
}

/// Symbol names that tie the three descriptor objects of `dll` together.
///
/// e.g. `foo.dll` => (`__IMPORT_DESCRIPTOR_foo`, `__NULL_IMPORT_DESCRIPTOR`,
/// `\x7ffoo_NULL_THUNK_DATA`). The `\x7f` byte keeps the name from clashing
/// with any C identifier.
pub fn import_descriptor_names(dll: &str) -> (String, &'static str, String) {
    let stem = dll.rsplit_once('.').map_or(dll, |(s, _)| s);
    (
        format!("__IMPORT_DESCRIPTOR_{stem}"),
        "__NULL_IMPORT_DESCRIPTOR",
        format!("\x7f{stem}_NULL_THUNK_DATA"),
    )
}

/// `__IMPORT_DESCRIPTOR_foo`: one 20-byte import directory entry (`.idata$2`)
/// whose name, lookup-table and address-table fields are relocated to the
/// DLL name (`.idata$6`) and to the `.idata$4` / `.idata$5` groups.
pub fn import_descriptor(machine: Machine, dll: &str) -> Vec<u8> {
    let (desc, null_desc, null_thunk) = import_descriptor_names(dll);
    let mut b = ObjectBuilder::new(machine);
    let idt = b.add_section(".idata$2", IMAGE_SCN_ALIGN_4BYTES | IDATA_RW, &[0; 20]);
    let mut name = dll.as_bytes().to_vec();
    name.push(0);
    let name_sec = b.add_section(".idata$6", IMAGE_SCN_ALIGN_2BYTES | IDATA_RW, &name);
    use crate::consts::sym_class::{EXTERNAL, SECTION, STATIC};
    b.add_symbol(&desc, 0, idt as i32, EXTERNAL);
    b.add_symbol(".idata$2", 0, idt as i32, SECTION);
    let s_name = b.add_symbol(".idata$6", 0, name_sec as i32, STATIC);
    let s_ilt = b.add_symbol(".idata$4", 0, 0, SECTION);
    let s_iat = b.add_symbol(".idata$5", 0, 0, SECTION);
    b.add_symbol(null_desc, 0, 0, EXTERNAL);
    b.add_symbol(&null_thunk, 0, 0, EXTERNAL);
    let r = rva_reloc(machine);
    // IMAGE_IMPORT_DESCRIPTOR: ILT RVA @0, TimeDateStamp @4, ForwarderChain @8,
    // Name RVA @12, IAT RVA @16.
    b.add_reloc(idt, 12, s_name, r);
    b.add_reloc(idt, 0, s_ilt, r);
    b.add_reloc(idt, 16, s_iat, r);
    b.build()
}

/// `__NULL_IMPORT_DESCRIPTOR`: the all-zero entry that ends the import directory
/// (`.idata$3` sorts after every DLL's `.idata$2`).
pub fn null_import_descriptor(machine: Machine) -> Vec<u8> {
    let mut b = ObjectBuilder::new(machine);
    let s = b.add_section(".idata$3", IMAGE_SCN_ALIGN_4BYTES | IDATA_RW, &[0; 20]);
    b.add_symbol(
        "__NULL_IMPORT_DESCRIPTOR",
        0,
        s as i32,
        crate::consts::sym_class::EXTERNAL,
    );
    b.build()
}

/// `\x7ffoo_NULL_THUNK_DATA`: the zero entries that end this DLL's import
/// address table (`.idata$5`) and import lookup table (`.idata$4`).
pub fn null_thunk(machine: Machine, dll: &str) -> Vec<u8> {
    let (_, _, null_thunk) = import_descriptor_names(dll);
    let (size, align) = match machine {
        Machine::I386 | Machine::ArmNt => (4, IMAGE_SCN_ALIGN_4BYTES),
        _ => (8, IMAGE_SCN_ALIGN_8BYTES),
    };
    let zeros = vec![0u8; size];
    let mut b = ObjectBuilder::new(machine);
    let iat = b.add_section(".idata$5", align | IDATA_RW, &zeros);
    b.add_section(".idata$4", align | IDATA_RW, &zeros);
    b.add_symbol(
        &null_thunk,
        0,
        iat as i32,
        crate::consts::sym_class::EXTERNAL,
    );
    b.build()
}

/// Builds an `ar` archive (`.lib`) in the Microsoft format.
///
/// `members` = `(member name, contents, symbols defined by it)`.
///
/// Layout (Microsoft PE/COFF spec, "Archive (Library) File Format"):
///
/// 1. `!<arch>\n` magic.
/// 2. First linker member `/`: big-endian symbol count, big-endian member
///    offsets (one per symbol), then the NUL-terminated symbol names, in
///    member order. This is the traditional System V index.
/// 3. Second linker member `/`: little-endian member count and offsets, then
///    the symbol count, 1-based u16 member *indices* and names, sorted by
///    name so a linker can binary-search it. link.exe reads this one.
/// 4. Long-names member `//` for member names of 16 bytes or more.
/// 5. The members, each after a 60-byte header and padded to an even offset.
///
/// Used for import libraries written with `/IMPLIB` and by tests.
pub fn archive(members: &[(&str, &[u8], &[&str])]) -> Vec<u8> {
    fn header(name: &str, size: usize) -> Vec<u8> {
        // name(16) date(12) uid(6) gid(6) mode(8) size(10) "`\n"(2) = 60 bytes.
        // `mode` 0 matches what link.exe/lib.exe write for import libraries.
        let h = format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, "", "", 0);
        assert_eq!(h.len(), 60);
        h.into_bytes()
    }
    let pad = |n: usize| n + (n & 1);

    // Long names table for names >= 16 chars.
    let mut long_names = Vec::new();
    let names: Vec<String> = members
        .iter()
        .map(|(n, _, _)| {
            if n.len() < 16 {
                format!("{n}/")
            } else {
                let off = long_names.len();
                long_names.extend_from_slice(n.as_bytes());
                long_names.extend_from_slice(b"/\n");
                format!("/{off}")
            }
        })
        .collect();

    let nsyms: usize = members.iter().map(|m| m.2.len()).sum();
    let sym_names_len: usize = members.iter().flat_map(|m| m.2).map(|s| s.len() + 1).sum();
    let first_size = 4 + 4 * nsyms + sym_names_len;
    let second_size = 4 + 4 * members.len() + 4 + 2 * nsyms + sym_names_len;

    // Compute member offsets.
    let mut off = 8 + 60 + pad(first_size) + 60 + pad(second_size);
    if !long_names.is_empty() {
        off += 60 + pad(long_names.len());
    }
    let mut offsets = Vec::new();
    for (_, data, _) in members {
        offsets.push(u32::try_from(off).expect("archive too large"));
        off += 60 + pad(data.len());
    }

    let mut out = b"!<arch>\n".to_vec();
    let align = |out: &mut Vec<u8>| {
        if out.len() % 2 == 1 {
            out.push(b'\n');
        }
    };

    // First linker member (big-endian, member order).
    out.extend(header("/", first_size));
    out.extend_from_slice(&(nsyms as u32).to_be_bytes());
    for (i, m) in members.iter().enumerate() {
        for _ in m.2.iter() {
            out.extend_from_slice(&offsets[i].to_be_bytes());
        }
    }
    for m in members {
        for s in m.2.iter() {
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        }
    }
    align(&mut out);

    // Second linker member (little-endian, sorted by name).
    let mut sorted: Vec<(&str, u16)> = members
        .iter()
        .enumerate()
        .flat_map(|(i, m)| {
            let idx = u16::try_from(i + 1).expect("too many archive members");
            m.2.iter().map(move |s| (*s, idx))
        })
        .collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    out.extend(header("/", second_size));
    out.extend_from_slice(&(members.len() as u32).to_le_bytes());
    for o in &offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend_from_slice(&(nsyms as u32).to_le_bytes());
    for (_, idx) in &sorted {
        out.extend_from_slice(&idx.to_le_bytes());
    }
    for (name, _) in &sorted {
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    align(&mut out);

    if !long_names.is_empty() {
        out.extend(header("//", long_names.len()));
        out.extend_from_slice(&long_names);
        align(&mut out);
    }
    for (i, (_, data, _)) in members.iter().enumerate() {
        out.extend(header(&names[i], data.len()));
        out.extend_from_slice(data);
        align(&mut out);
    }
    out
}

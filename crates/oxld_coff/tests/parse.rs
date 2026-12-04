// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Round-trip tests: build COFF/archive/import bytes with `builder`, parse them back.

use oxld_coff::archive::{self, Archive};
use oxld_coff::builder::{ObjectBuilder, archive, import_object};
use oxld_coff::bytes::{add, align_to, cstr, mul, slice};
use oxld_coff::consts::*;
use oxld_coff::import::{self, ImportKind, ImportNameType, ImportObject};
use oxld_coff::object::ObjectFile;

const TEXT: u32 = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | 0x0050_0000;

#[test]
fn bytes_helpers() {
    assert_eq!(align_to(0x1234, 0x1000), Some(0x2000));
    assert_eq!(align_to(0x2000, 0x1000), Some(0x2000));
    assert_eq!(align_to(0, 16), Some(0));
    assert_eq!(
        align_to(u64::MAX - 1, 16),
        None,
        "overflow must be reported"
    );
    assert!(add(usize::MAX, 1).is_err());
    assert!(mul(usize::MAX, 2).is_err());
    assert_eq!(cstr(b"abc\0def\0", 4).unwrap(), "def");
    assert_eq!(cstr(b"no-nul", 0).unwrap(), "no-nul");
    assert!(slice(b"abc", 2, 2).is_err());
    assert!(
        slice(b"abc", usize::MAX, 2).is_err(),
        "offset + len overflow"
    );
}

#[test]
fn section_alignment_decoding() {
    assert_eq!(section_alignment(0x0010_0000), 1);
    assert_eq!(section_alignment(0x0030_0000), 4);
    assert_eq!(section_alignment(0x0050_0000), 16);
    assert_eq!(section_alignment(0x00E0_0000), 8192);
    assert_eq!(section_alignment(0), 16, "no alignment bits => default 16");
}

#[test]
fn object_round_trip() {
    let mut b = ObjectBuilder::new(Machine::Amd64);
    // call rel32 to `foo`
    let text = b.add_section(".text$mn", TEXT, &[0xe8, 0, 0, 0, 0, 0xc3]);
    let data = b.add_section(
        ".a_very_long_section_name",
        IMAGE_SCN_CNT_INITIALIZED_DATA,
        &[1, 2, 3, 4],
    );
    let bss = b.add_bss_section(".bss", IMAGE_SCN_CNT_UNINITIALIZED_DATA, 64);
    b.add_section_symbol(text, 0, 0);
    let main = b.add_symbol("main", 0, text as i32, sym_class::EXTERNAL);
    let foo = b.add_symbol("a_long_symbol_name_foo", 0, 0, sym_class::EXTERNAL);
    b.add_symbol("buf", 64, 0, sym_class::EXTERNAL); // common
    b.add_reloc(text, 1, foo, amd64::REL32);
    let bytes = b.build();

    let obj = ObjectFile::parse(&bytes).unwrap();
    assert_eq!(obj.machine, Machine::Amd64);
    assert_eq!(obj.sections.len(), 3);
    assert_eq!(obj.sections[0].name, ".text$mn");
    assert_eq!(
        obj.sections[1].name, ".a_very_long_section_name",
        "long name via string table"
    );
    assert_eq!(obj.section_data(&obj.sections[1]).unwrap(), &[1, 2, 3, 4]);
    assert_eq!(obj.sections[2].size_of_raw_data, 64);
    assert!(
        obj.section_data(&obj.sections[2]).unwrap().is_empty(),
        "bss has no file data"
    );
    let _ = (data, bss);

    let syms: Vec<_> = obj.symbols().collect::<Result<_, _>>().unwrap();
    // section symbol (1 aux) + main + foo + buf
    assert_eq!(syms.len(), 4);
    assert_eq!(obj.num_symbols, 5);
    assert_eq!(syms[1].index, main);
    assert_eq!(syms[1].name, "main");
    assert_eq!(syms[1].section_number, 1);
    assert_eq!(syms[2].name, "a_long_symbol_name_foo");
    assert_eq!(syms[2].section_number, IMAGE_SYM_UNDEFINED);
    assert_eq!(syms[3].value, 64);

    let aux = obj.section_definition_aux(&syms[0]).unwrap().unwrap();
    assert_eq!(aux.length, 6);

    let relocs: Vec<_> = obj.relocations(&obj.sections[0]).unwrap().collect();
    assert_eq!(relocs.len(), 1);
    assert_eq!(
        (relocs[0].offset, relocs[0].symbol_index, relocs[0].kind),
        (1, foo, amd64::REL32)
    );
}

#[test]
fn weak_external_aux() {
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let def = b.add_symbol("default_impl", 0, 0, sym_class::EXTERNAL);
    let weak = b.add_weak_external("hook", def, weak_search::ALIAS);
    let bytes = b.build();
    let obj = ObjectFile::parse(&bytes).unwrap();
    let s = obj.symbol(weak).unwrap();
    assert_eq!(s.storage_class, sym_class::WEAK_EXTERNAL);
    let aux = obj.weak_external_aux(&s).unwrap();
    assert_eq!(aux.tag_index, def);
    assert_eq!(aux.characteristics, weak_search::ALIAS);
}

#[test]
fn corrupt_objects_are_errors_not_panics() {
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xc3]);
    b.add_symbol("main", 0, t as i32, sym_class::EXTERNAL);
    let good = b.build();

    // Truncate at every length: must never panic.
    for len in 0..good.len() {
        let _ = ObjectFile::parse(&good[..len]);
    }
    // Symbol table pointer far past the end.
    let mut bad = good.clone();
    bad[8..12].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    assert!(ObjectFile::parse(&bad).is_err());
    // Huge symbol count.
    let mut bad = good.clone();
    bad[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(ObjectFile::parse(&bad).is_err());
    // Unknown machine.
    let mut bad = good;
    bad[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
    assert!(ObjectFile::parse(&bad).is_err());
}

#[test]
fn import_object_round_trip() {
    let code = import_object(Machine::Amd64, "ExitProcess", "KERNEL32.dll", 0x167, 1 << 2);
    assert!(import::is_import_object(&code));
    let imp = ImportObject::parse(&code).unwrap();
    assert_eq!(imp.symbol_name, "ExitProcess");
    assert_eq!(imp.dll_name, "KERNEL32.dll");
    assert_eq!(imp.ordinal_or_hint, 0x167);
    assert_eq!(imp.kind, ImportKind::Code);
    assert_eq!(imp.name_type, ImportNameType::Name);
    assert_eq!(imp.export_name(), Some("ExitProcess"));

    let data = import_object(Machine::Amd64, "_environ", "msvcrt.dll", 0, 1 | (2 << 2));
    let imp = ImportObject::parse(&data).unwrap();
    assert_eq!(imp.kind, ImportKind::Data);
    assert_eq!(
        imp.export_name(),
        Some("environ"),
        "NOPREFIX strips one leading _"
    );

    let und = import_object(Machine::I386, "_Sleep@4", "KERNEL32.dll", 0, 3 << 2);
    assert_eq!(
        ImportObject::parse(&und).unwrap().export_name(),
        Some("Sleep")
    );

    let ord = import_object(Machine::Amd64, "Foo", "x.dll", 42, 0);
    let imp = ImportObject::parse(&ord).unwrap();
    assert_eq!(imp.export_name(), None, "ordinal import has no name");
    assert_eq!(imp.ordinal_or_hint, 42);
}

#[test]
fn archive_round_trip() {
    let m1 = import_object(Machine::Amd64, "ExitProcess", "KERNEL32.dll", 1, 1 << 2);
    let m2 = vec![1u8, 2, 3]; // odd size: exercises padding
    let ar = archive(&[
        ("KERNEL32.dll", &m1, &["ExitProcess", "__imp_ExitProcess"]),
        ("a_member_with_a_long_name.obj", &m2, &["foo"]),
    ]);
    assert!(archive::is_archive(&ar));
    let a = Archive::parse(&ar).unwrap();
    assert_eq!(a.symbols.len(), 3);
    assert_eq!(a.symbols[0].0, "ExitProcess");
    assert_eq!(
        a.symbols[0].1, a.symbols[1].1,
        "both names map to the same member"
    );

    let m = a.member_at(a.symbols[2].1).unwrap();
    assert_eq!(m.name, "a_member_with_a_long_name.obj");
    assert_eq!(m.data, &[1, 2, 3]);

    let names: Vec<_> = a.members().map(|m| m.unwrap().name).collect();
    assert_eq!(names, ["KERNEL32.dll", "a_member_with_a_long_name.obj"]);

    // Truncations must not panic.
    for len in 0..ar.len() {
        let _ = Archive::parse(&ar[..len]);
    }
}

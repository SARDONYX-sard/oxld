// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Tests of the section rules.

use oxld_coff::consts::{
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_DISCARDABLE,
    IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};

use super::FILE_ALIGN;
use super::rules::{
    add_u32, align_u32, headers_size, output_characteristics, output_section_name, section_rank,
};

#[test]
fn grouping_rules() {
    let merges = vec![
        (".xdata".to_string(), ".rdata".to_string()),
        (".rdata".into(), ".text".into()),
    ];
    assert_eq!(output_section_name(".text$mn", &[]), ".text");
    assert_eq!(output_section_name(".CRT$XCU", &[]), ".CRT");
    assert_eq!(
        output_section_name(".xdata$x", &merges),
        ".text",
        "merge chains are followed"
    );
    let cyclic = vec![
        (".a".to_string(), ".b".to_string()),
        (".b".into(), ".a".into()),
    ];
    let _ = output_section_name(".a", &cyclic); // must terminate
}

#[test]
fn characteristics_rules() {
    let data_bss = IMAGE_SCN_CNT_INITIALIZED_DATA
        | IMAGE_SCN_CNT_UNINITIALIZED_DATA
        | IMAGE_SCN_MEM_READ
        | 0x0030_0000;
    let c = output_characteristics(".data", data_bss);
    assert_eq!(
        c,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        "align bits removed, init wins"
    );
    assert_eq!(
        output_characteristics(".CRT", IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_WRITE),
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        ".CRT is read-only"
    );
}

#[test]
fn headers_fit_file_alignment() {
    assert_eq!(headers_size(1, 240), 0x200);
    assert_eq!(headers_size(5, 240), 0x400); // 0x188 + 5*40 = 0x250 => 0x400
    assert_eq!(headers_size(5, 240) % FILE_ALIGN, 0);
    // PE32: 0x178 + 16*40 = 0x3f8 => 0x400, where PE32+ needs 0x408 => 0x600.
    assert_eq!(headers_size(16, 224), 0x400);
    assert_eq!(headers_size(16, 240), 0x600);
}

#[test]
fn section_order() {
    let mut names = [".reloc", ".data", ".pdata", ".foo", ".text", ".rdata"];
    names.sort_by_key(|n| {
        let c = if *n == ".reloc" {
            IMAGE_SCN_MEM_DISCARDABLE
        } else {
            0
        };
        section_rank(n, c)
    });
    assert_eq!(
        names,
        [".text", ".rdata", ".data", ".pdata", ".foo", ".reloc"]
    );
}

#[test]
fn align_overflow_is_error() {
    assert_eq!(align_u32(0x1001, 0x1000).unwrap(), 0x2000);
    assert!(align_u32(u32::MAX, 0x1000).is_err());
    assert!(add_u32(0x7fff_ffff, 1).is_err());
}

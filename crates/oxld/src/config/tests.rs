//! Tests of option parsing.

use super::values::split_option;
use super::*;

#[test]
fn options() {
    assert_eq!(
        split_option("-OUT:C:\\a.exe"),
        Some(("out".into(), Some("C:\\a.exe")))
    );
    assert_eq!(split_option("/NoLogo"), Some(("nologo".into(), None)));
    assert_eq!(split_option("a.obj"), None);
    assert_eq!(normalize_lib_name("LIBCMT"), "libcmt.lib");
    assert_eq!(normalize_lib_name("C:\\x\\Kernel32.Lib"), "kernel32.lib");
    assert_eq!(parse_int("0x140000000"), Some(0x1_4000_0000));
}

#[test]
fn opt_ref_default_depends_on_debug() {
    let gc = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        Config::parse(&args, Diag::default()).unwrap().gc_sections()
    };
    assert!(gc(&["a.obj"]), "REF by default");
    assert!(!gc(&["a.obj", "/DEBUG"]), "NOREF with /DEBUG");
    assert!(gc(&["a.obj", "/DEBUG:NONE"]));
    assert!(
        gc(&["a.obj", "/DEBUG", "/OPT:REF,ICF"]),
        "explicit REF wins"
    );
    assert!(!gc(&["a.obj", "/opt:noref"]));

    let icf = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        Config::parse(&args, Diag::default()).unwrap().icf()
    };
    assert!(icf(&["a.obj"]), "ICF by default");
    assert!(!icf(&["a.obj", "/DEBUG"]));
    assert!(icf(&["a.obj", "/DEBUG", "/OPT:REF,ICF=3"]));
    assert!(!icf(&["a.obj", "/OPT:NOICF"]));
}

/// Each DLL once, case-insensitively. (The helper, whose name depends on the
/// machine, is added when resolution starts: see `crate::delayimp::helper`.)
#[test]
fn delay_load_dlls_are_deduplicated() {
    let args: Vec<String> = [
        "a.obj",
        "/DELAYLOAD:User32.dll",
        "/delayload:user32.dll",
        "/DELAYLOAD:x.dll",
    ]
    .iter()
    .map(|a| a.to_string())
    .collect();
    let c = Config::parse(&args, Diag::default()).unwrap();
    assert_eq!(c.delay_loads, ["user32.dll", "x.dll"]);
    assert!(c.includes.is_empty());
}

#[test]
fn directives() {
    let d = Directives::parse(
        "t.obj",
        r#"   /DEFAULTLIB:"LIBCMT" /FAILIFMISMATCH:"_MSC_VER=1900""#,
        &Diag::default(),
    )
    .unwrap();
    assert_eq!(d.default_libs, ["LIBCMT"]);
    assert_eq!(d.fail_if_mismatch, [("_MSC_VER".into(), "1900".into())]);
}

#[test]
fn subsystem_entry_stack_heap_directives() {
    let d = Directives::parse(
        "gui.obj",
        r#"/SUBSYSTEM:WINDOWS,6.02 /ENTRY:"mainCRTStartup" /STACK:0x200000 /HEAP:0x300000,0x3000"#,
        &Diag::default(),
    )
    .unwrap();
    assert_eq!(d.subsystem, Some((Subsystem::WindowsGui, Some((6, 2)))));
    assert_eq!(d.entry.as_deref(), Some("mainCRTStartup"));
    assert_eq!(d.stack, Some((0x20_0000, 0x1000)));
    assert_eq!(d.heap, Some((0x30_0000, 0x3000)));
}

#[test]
fn guardsym_directive() {
    use super::directives::GuardSym;
    let d = Directives::parse(
        "longjmpc.obj",
        "/GUARDSYM:longjmp,S /GUARDSYM:?f@@YAXXZ,",
        &Diag::default(),
    )
    .unwrap();
    assert_eq!(
        d.guard_syms,
        [
            GuardSym {
                symbol: "longjmp".into(),
                suppressed: true
            },
            GuardSym {
                symbol: "?f@@YAXXZ".into(),
                suppressed: false
            },
        ]
    );
}

#[test]
fn section_attributes() {
    use oxld_coff::consts::{
        IMAGE_SCN_CNT_INITIALIZED_DATA as DATA, IMAGE_SCN_MEM_DISCARDABLE as D,
        IMAGE_SCN_MEM_EXECUTE as E, IMAGE_SCN_MEM_READ as R, IMAGE_SCN_MEM_SHARED as S,
        IMAGE_SCN_MEM_WRITE as W,
    };
    // Each case: attributes applied to a read/write data section, and the
    // result link.exe gives.
    let rw = DATA | R | W;
    for (attrs, expected) in [
        ("S", rw | S),    // R/W/E kept when none is given
        ("s", rw | S),    // case-insensitive
        ("!W", DATA | R), // negated: only clears
        ("E", DATA | E),  // a positive R/W/E replaces all three
        ("ER", DATA | E | R),
        ("RWSDKP", rw | S | D), // K and P are ignored
        ("!R!W", DATA | W),     // `!` toggles: R cleared, W set
        ("!RW", DATA),          // both negated
        ("R!W", DATA | R),
        ("!!W", DATA | W),
        ("RW!", rw),
        ("", rw),
    ] {
        let a = SectionAttrs::parse(&format!(".shr,{attrs}")).unwrap();
        assert_eq!(a.name, ".shr");
        assert_eq!(a.apply(rw), expected, "{attrs:?}");
    }
    for bad in [".shr", ".shr,X", ".shr,ALIGN=0x1000", ",RW"] {
        assert!(SectionAttrs::parse(bad).is_err(), "{bad:?}");
    }
}

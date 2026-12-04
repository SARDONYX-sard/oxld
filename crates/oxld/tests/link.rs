//! End-to-end tests: link, then *run* the produced executable.
//!
//! Two kinds of tests:
//! - **Toolchain-free**: object files and import libraries are synthesized in
//!   the test with `oxld_coff::builder` (hand-written x64 machine code), so
//!   they run anywhere Windows runs.
//! - **MSVC**: C/C++ fixtures are compiled with `cl.exe`, linked by both oxld
//!   and the real `link.exe`, and the two programs' outputs must match. These
//!   are skipped (with a message) when Visual Studio is not installed.

#![cfg(windows)]

use std::collections::HashMap;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use oxld_coff::builder::{ObjectBuilder, archive, import_object};
use oxld_coff::consts::*;

const TEXT: u32 = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | 0x0050_0000;
const DATA: u32 =
    IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | 0x0040_0000;

fn oxld() -> Command {
    Command::new(env!("CARGO_BIN_EXE_oxld"))
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

/// Runs oxld in `dir` and asserts success.
fn link_ok(dir: &Path, args: &[&str]) {
    let out = oxld().current_dir(dir).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "oxld failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run(exe: &Path) -> Output {
    Command::new(exe).output().unwrap()
}

/// A fake `kernel32.lib` with just `ExitProcess`.
fn kernel32_lib() -> Vec<u8> {
    let exit = import_object(Machine::Amd64, "ExitProcess", "KERNEL32.dll", 0, 1 << 2);
    archive(&[("KERNEL32.dll", &exit, &["ExitProcess", "__imp_ExitProcess"])])
}

// ---------------------------------------------------------------------------
// Toolchain-free tests
// ---------------------------------------------------------------------------

/// The smallest possible program: the entry point returns 42.
/// (Returning from the entry point ends the process with that exit code.)
#[test]
fn minimal_exe_returns_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xb8, 42, 0, 0, 0, 0xc3]); // mov eax, 42; ret
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    write(dir.path(), "min.obj", &b.build());

    link_ok(
        dir.path(),
        &["/ENTRY:start", "/SUBSYSTEM:CONSOLE", "min.obj"],
    );
    assert_eq!(
        run(&dir.path().join("min.exe")).status.code(),
        Some(42),
        "default /OUT = first input + .exe"
    );
}

/// Calls `ExitProcess(7)` both through the import thunk (`call ExitProcess`)
/// and directly through the IAT (`call [__imp_ExitProcess]`).
#[test]
fn import_library_thunk_and_iat() {
    for via_iat in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut b = ObjectBuilder::new(Machine::Amd64);
        let mut code = vec![
            0x48, 0x83, 0xec, 0x28, // sub rsp, 40   (shadow space + 16-byte alignment)
            0xb9, 7, 0, 0, 0, // mov ecx, 7
        ];
        let reloc_at = if via_iat {
            code.extend([0xff, 0x15, 0, 0, 0, 0]); // call [rip + __imp_ExitProcess]
            code.len() - 4
        } else {
            code.extend([0xe8, 0, 0, 0, 0]); // call ExitProcess (thunk)
            code.len() - 4
        };
        code.push(0xcc);
        let t = b.add_section(".text$mn", TEXT, &code);
        b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
        let target = if via_iat {
            "__imp_ExitProcess"
        } else {
            "ExitProcess"
        };
        let sym = b.add_symbol(target, 0, 0, sym_class::EXTERNAL);
        b.add_reloc(t, reloc_at as u32, sym, amd64::REL32);
        write(dir.path(), "imp.obj", &b.build());
        write(dir.path(), "kernel32.lib", &kernel32_lib());

        link_ok(
            dir.path(),
            &[
                "/ENTRY:start",
                "/SUBSYSTEM:CONSOLE",
                "/OUT:imp.exe",
                "imp.obj",
                "kernel32.lib",
            ],
        );
        assert_eq!(
            run(&dir.path().join("imp.exe")).status.code(),
            Some(7),
            "via_iat = {via_iat}"
        );
    }
}

/// A pointer in `.data` (ADDR64 relocation) must be fixed up by the loader
/// through `.reloc` when ASLR moves the image.
#[test]
fn data_pointer_with_base_relocation() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    // value: dd 1234 ; ptr: dq value
    let d = b.add_section(
        ".data",
        DATA,
        &[0xd2, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    let code = [
        0x48, 0x8b, 0x05, 0, 0, 0, 0, // mov rax, [rip + ptr]
        0x8b, 0x00, // mov eax, [rax]
        0xc3, // ret
    ];
    let t = b.add_section(".text", TEXT, &code);
    let sec_sym = b.add_section_symbol(d, 0, 0);
    let ptr = b.add_symbol("ptr", 8, d as i32, sym_class::STATIC);
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    b.add_reloc(t, 3, ptr, amd64::REL32);
    b.add_reloc(d, 8, sec_sym, amd64::ADDR64); // ptr = &.data + 0
    write(dir.path(), "data.obj", &b.build());

    for extra in ["/DYNAMICBASE", "/FIXED"] {
        link_ok(
            dir.path(),
            &[
                "/ENTRY:start",
                "/SUBSYSTEM:CONSOLE",
                "/OUT:data.exe",
                extra,
                "data.obj",
            ],
        );
        assert_eq!(
            run(&dir.path().join("data.exe")).status.code(),
            Some(1234),
            "{extra}"
        );
    }
}

/// Two objects define the same COMDAT (like an inline function); one copy wins.
#[test]
fn comdat_any_is_deduplicated() {
    let dir = tempfile::tempdir().unwrap();
    for (i, ret) in [(1, 5u8), (2, 6u8)] {
        let mut b = ObjectBuilder::new(Machine::Amd64);
        let t = b.add_section(
            ".text$mn",
            TEXT | IMAGE_SCN_LNK_COMDAT,
            &[0xb8, ret, 0, 0, 0, 0xc3],
        );
        b.add_section_symbol(t, comdat_select::ANY, 0);
        b.add_symbol("inline_fn", 0, t as i32, sym_class::EXTERNAL);
        if i == 1 {
            // start: jmp inline_fn
            let s = b.add_section(".text", TEXT, &[0xe9, 0, 0, 0, 0]);
            b.add_symbol("start", 0, s as i32, sym_class::EXTERNAL);
            let f = b.add_symbol("inline_fn", 0, 0, sym_class::EXTERNAL);
            b.add_reloc(s, 1, f, amd64::REL32);
        }
        write(dir.path(), &format!("c{i}.obj"), &b.build());
    }
    link_ok(
        dir.path(),
        &["/ENTRY:start", "/SUBSYSTEM:CONSOLE", "c1.obj", "c2.obj"],
    );
    assert_eq!(
        run(&dir.path().join("c1.exe")).status.code(),
        Some(5),
        "first definition wins"
    );
}

/// `/OPT:ICF` (the default without `/DEBUG`) folds identical COMDAT code and
/// read-only data, also when the copies call further identical functions
/// (`f1 -> g1`, `f2 -> g2`); writable data stays distinct.
#[test]
fn opt_icf_folds_identical_comdats() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let code = [
        0x48, 0x83, 0xec, 0x28, // sub rsp, 40
        0xe8, 0, 0, 0, 0, // call f1
        0x89, 0xc1, // mov ecx, eax
        0xe8, 0, 0, 0, 0, // call f2
        0x01, 0xc8, // add eax, ecx
        0x48, 0x83, 0xc4, 0x28, // add rsp, 40
        0xc3, // ret
    ];
    let s = b.add_section(".text", TEXT, &code);
    b.add_symbol("start", 0, s as i32, sym_class::EXTERNAL);
    let comdat = |b: &mut ObjectBuilder, name: &str, chars: u32, data: &[u8]| {
        let sec = b.add_section(name, chars | IMAGE_SCN_LNK_COMDAT, data);
        b.add_section_symbol(sec, comdat_select::ANY, 0);
        sec
    };
    // g1, g2: mov eax, 21; ret   (identical)
    let mut g = Vec::new();
    for name in ["g1", "g2"] {
        let sec = comdat(&mut b, ".text$mn", TEXT, &[0xb8, 21, 0, 0, 0, 0xc3]);
        g.push(b.add_symbol(name, 0, sec as i32, sym_class::EXTERNAL));
    }
    // f1: jmp g1, f2: jmp g2   (identical once g1 and g2 are)
    let mut f = Vec::new();
    for (name, target) in [("f1", g[0]), ("f2", g[1])] {
        let sec = comdat(&mut b, ".text$mn", TEXT, &[0xe9, 0, 0, 0, 0]);
        b.add_reloc(sec, 1, target, amd64::REL32);
        f.push(b.add_symbol(name, 0, sec as i32, sym_class::EXTERNAL));
    }
    b.add_reloc(s, 5, f[0], amd64::REL32);
    b.add_reloc(s, 12, f[1], amd64::REL32);
    // Read-only and writable data pairs, kept alive by pointers in `.data`.
    let rdata = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | 0x0040_0000;
    let ptrs = b.add_section(".data", DATA, &[0; 32]);
    for (i, (name, chars, bytes)) in [
        ("r1", rdata, b"ROSTRING"),
        ("r2", rdata, b"ROSTRING"),
        ("w1", DATA, b"RWSTRING"),
        ("w2", DATA, b"RWSTRING"),
    ]
    .into_iter()
    .enumerate()
    {
        let sec = comdat(&mut b, ".rdata", chars, bytes);
        let sym = b.add_symbol(name, 0, sec as i32, sym_class::EXTERNAL);
        b.add_reloc(ptrs, (i * 8) as u32, sym, amd64::ADDR64);
    }
    write(dir.path(), "icf.obj", &b.build());

    let count =
        |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).filter(|w| *w == needle).count();
    for (i, (opt, copies)) in [(None, 1), (Some("/OPT:NOICF"), 2), (Some("/OPT:ICF"), 1)]
        .into_iter()
        .enumerate()
    {
        // A fresh output per run: Windows may still hold the previous exe
        // (just run) open for a moment, which makes overwriting it flaky.
        let out = format!("/OUT:icf{i}.exe");
        let mut args = vec!["/ENTRY:start", "/SUBSYSTEM:CONSOLE", "icf.obj", &out];
        args.extend(opt);
        link_ok(dir.path(), &args);
        let exe = dir.path().join(format!("icf{i}.exe"));
        assert_eq!(run(&exe).status.code(), Some(42), "{opt:?}");
        let bytes = std::fs::read(&exe).unwrap();
        assert_eq!(
            count(&bytes, &[0xb8, 21, 0, 0, 0, 0xc3]),
            copies,
            "g1/g2, {opt:?}"
        );
        assert_eq!(
            count(&bytes, b"ROSTRING"),
            copies,
            "read-only data, {opt:?}"
        );
        assert_eq!(count(&bytes, b"RWSTRING"), 2, "writable data, {opt:?}");
    }
}

/// `/OPT:REF` (the default without `/DEBUG`) drops COMDAT sections nothing
/// reaches, together with their ASSOCIATIVE children, and imports only they used.
/// `/OPT:NOREF` keeps everything.
#[test]
fn opt_ref_discards_unreferenced_comdats() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    // start: jmp used   (non-COMDAT: always a GC root)
    let s = b.add_section(".text", TEXT, &[0xe9, 0, 0, 0, 0]);
    b.add_symbol("start", 0, s as i32, sym_class::EXTERNAL);
    // used: mov eax, 3; ret   (COMDAT reached from `start`)
    let u = b.add_section(
        ".text$mn",
        TEXT | IMAGE_SCN_LNK_COMDAT,
        &[0xb8, 3, 0, 0, 0, 0xc3],
    );
    b.add_section_symbol(u, comdat_select::ANY, 0);
    let used = b.add_symbol("used", 0, u as i32, sym_class::EXTERNAL);
    b.add_reloc(s, 1, used, amd64::REL32);
    // unused: call ExitProcess   (COMDAT nobody references)
    let d = b.add_section(
        ".text$mn",
        TEXT | IMAGE_SCN_LNK_COMDAT,
        &[0xe8, 0, 0, 0, 0, 0xcc],
    );
    b.add_section_symbol(d, comdat_select::ANY, 0);
    b.add_symbol("unused", 0, d as i32, sym_class::EXTERNAL);
    let exit = b.add_symbol("ExitProcess", 0, 0, sym_class::EXTERNAL);
    b.add_reloc(d, 1, exit, amd64::REL32);
    // Data that belongs to `unused` (like its unwind info).
    let x = b.add_section(".rdata", DATA | IMAGE_SCN_LNK_COMDAT, b"DEADMARK");
    b.add_section_symbol(x, comdat_select::ASSOCIATIVE, d);
    write(dir.path(), "gc.obj", &b.build());
    write(dir.path(), "kernel32.lib", &kernel32_lib());

    for (opt, kept) in [
        (None, false),
        (Some("/OPT:NOREF"), true),
        (Some("/OPT:REF"), false),
    ] {
        let mut args = vec![
            "/ENTRY:start",
            "/SUBSYSTEM:CONSOLE",
            "gc.obj",
            "kernel32.lib",
        ];
        args.extend(opt);
        link_ok(dir.path(), &args);
        let exe = dir.path().join("gc.exe");
        assert_eq!(run(&exe).status.code(), Some(3), "{opt:?}");
        let bytes = std::fs::read(&exe).unwrap();
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        assert_eq!(has(b"DEADMARK"), kept, "associative child, {opt:?}");
        assert_eq!(
            has(b"KERNEL32.dll"),
            kept,
            "import used only by dead code, {opt:?}"
        );
    }
}

/// A DLL exporting `add` (via `/EXPORT`) with its own import library, then
/// a program linked against that library which calls `add(2, 40)` and
/// returns the result as its exit code.
#[test]
fn dll_export_and_import_library() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    // add: lea eax, [rcx + rdx]; ret
    let t = b.add_section(".text", TEXT, &[0x8d, 0x04, 0x11, 0xc3]);
    b.add_symbol("add_impl", 0, t as i32, sym_class::EXTERNAL);
    // dll_entry: mov eax, 1; ret   (TRUE = loading succeeded)
    let e = b.add_section(".text", TEXT, &[0xb8, 1, 0, 0, 0, 0xc3]);
    b.add_symbol("dll_entry", 0, e as i32, sym_class::EXTERNAL);
    // `add` is also exported through a directive, like __declspec(dllexport).
    b.add_section(
        ".drectve",
        IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE,
        b" /EXPORT:other=add_impl ",
    );
    write(dir.path(), "math.obj", &b.build());
    link_ok(
        dir.path(),
        &[
            "/DLL",
            "/ENTRY:dll_entry",
            "/EXPORT:add=add_impl",
            "/OUT:math.dll",
            "math.obj",
        ],
    );
    assert!(dir.path().join("math.lib").exists(), "default /IMPLIB");

    // Ends with ExitProcess instead of returning from the entry point:
    // loading a DLL may start loader worker threads, and returning only ends
    // the main thread (the process would exit later with code 0).
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let code = [
        0x48, 0x83, 0xec, 0x28, // sub rsp, 40
        0xb9, 2, 0, 0, 0, // mov ecx, 2
        0xba, 40, 0, 0, 0, // mov edx, 40
        0xe8, 0, 0, 0, 0, // call add   (thunk from math.lib)
        0x89, 0xc1, // mov ecx, eax
        0xe8, 0, 0, 0, 0,    // call ExitProcess
        0xcc, // int3 (not reached)
    ];
    let t = b.add_section(".text", TEXT, &code);
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    let add = b.add_symbol("add", 0, 0, sym_class::EXTERNAL);
    let exit = b.add_symbol("ExitProcess", 0, 0, sym_class::EXTERNAL);
    b.add_reloc(t, 15, add, amd64::REL32);
    b.add_reloc(t, 22, exit, amd64::REL32);
    write(dir.path(), "main.obj", &b.build());
    write(dir.path(), "kernel32.lib", &kernel32_lib());
    link_ok(
        dir.path(),
        &[
            "/ENTRY:start",
            "/SUBSYSTEM:CONSOLE",
            "main.obj",
            "math.lib",
            "kernel32.lib",
        ],
    );
    assert_eq!(run(&dir.path().join("main.exe")).status.code(), Some(42));

    // /NOENTRY + /NOIMPLIB: a DLL without entry point and no .lib.
    std::fs::remove_file(dir.path().join("math.lib")).unwrap();
    link_ok(
        dir.path(),
        &[
            "/DLL",
            "/NOENTRY",
            "/NOIMPLIB",
            "/EXPORT:add=add_impl",
            "/OUT:math2.dll",
            "math.obj",
        ],
    );
    assert!(!dir.path().join("math2.lib").exists());
}

/// `/MAP`: section pieces, symbols with their object, the entry point and
/// (`/MAPINFO:EXPORTS`) the exports, in link.exe's format.
#[test]
fn map_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0x8d, 0x04, 0x11, 0xc3]);
    b.add_symbol("add_impl", 0, t as i32, sym_class::EXTERNAL);
    let e = b.add_section(".text", TEXT, &[0xb8, 1, 0, 0, 0, 0xc3]);
    b.add_symbol("dll_entry", 0, e as i32, sym_class::EXTERNAL);
    b.add_symbol("local_label", 4, t as i32, sym_class::STATIC);
    write(dir.path(), "math.obj", &b.build());
    link_ok(
        dir.path(),
        &[
            "/DLL",
            "/ENTRY:dll_entry",
            "/EXPORT:add=add_impl,@3",
            "/OUT:math.dll",
            "/MAP",
            "/MAPINFO:EXPORTS",
            "math.obj",
        ],
    );
    let map = std::fs::read_to_string(dir.path().join("math.map")).unwrap();
    // The two `.text` pieces are 16-byte aligned: `dll_entry` is at 0x10.
    for expected in [
        " math\r\n",
        " Preferred load address is 0000000180000000\r\n",
        " 0001:00000000 00000016H .text                   CODE\r\n",
        " 0000:00000000       __ImageBase                0000000180000000     <linker-defined>\r\n",
        " 0001:00000000       add_impl                   0000000180001000     math.obj\r\n",
        " 0001:00000010       dll_entry                  0000000180001010     math.obj\r\n",
        " entry point at        0001:00000010\r\n",
        " Static symbols\r\n\r\n 0001:00000004       local_label                0000000180001004     math.obj\r\n",
        "        3    add_impl\r\n               exported name: add\r\n",
    ] {
        assert!(map.contains(expected), "{expected:?} not in:\n{map}");
    }

    // A name given to /MAP is used as is.
    link_ok(
        dir.path(),
        &["/DLL", "/NOENTRY", "/MAP:x.txt", "/OUT:m2.dll", "math.obj"],
    );
    assert!(dir.path().join("x.txt").exists());
}

/// `/WHOLEARCHIVE` loads library members nobody references, including one
/// absent from the library's symbol index; the forms match link.exe's.
#[test]
fn whole_archive_loads_unreferenced_members() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xc3]);
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    write(dir.path(), "main.obj", &b.build());
    let member = |name: &str| {
        let mut b = ObjectBuilder::new(Machine::Amd64);
        let t = b.add_section(".text", TEXT, &[0xc3]);
        b.add_symbol(name, 0, t as i32, sym_class::EXTERNAL);
        b.build()
    };
    let (indexed, hidden) = (member("indexed_fn"), member("hidden_fn"));
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    write(
        dir.path(),
        "sub/extra.lib",
        &archive(&[
            ("indexed.obj", &indexed, &["indexed_fn"]),
            ("hidden.obj", &hidden, &[]),
        ]),
    );

    let base = ["/ENTRY:start", "/SUBSYSTEM:CONSOLE", "/MAP", "main.obj"];
    let cases: [(&[&str], bool); 5] = [
        (&[r"sub\extra.lib"], false),
        (&[r"sub\extra.lib", r"/WHOLEARCHIVE:sub\extra.lib"], true),
        // By file name, case-insensitive, `.lib` optional.
        (&[r"sub\extra.lib", "/WHOLEARCHIVE:EXTRA"], true),
        // Not an input: added as one (found through /LIBPATH).
        (&["/LIBPATH:sub", "/WHOLEARCHIVE:extra.lib"], true),
        // Every command-line library.
        (&[r"sub\extra.lib", "/WHOLEARCHIVE"], true),
    ];
    for (extra, loaded) in cases {
        let args: Vec<&str> = base.iter().chain(extra).copied().collect();
        link_ok(dir.path(), &args);
        let map = std::fs::read_to_string(dir.path().join("main.map")).unwrap();
        for sym in [" indexed_fn ", " hidden_fn "] {
            assert_eq!(map.contains(sym), loaded, "{sym:?} with {extra:?}:\n{map}");
        }
    }
}

/// `/SECTION` from `.drectve` (a shared data section) and from the
/// command line, applied in that order like link.exe.
#[test]
fn section_option_and_directive() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xb8, 7, 0, 0, 0, 0xc3]); // mov eax, 7; ret
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    b.add_section(".shared", DATA, &[0; 4]);
    b.add_section(".other", DATA, &[0; 4]);
    b.add_section(
        ".drectve",
        IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE,
        b" /SECTION:.shared,RWS ",
    );
    write(dir.path(), "s.obj", &b.build());
    let out = oxld()
        .current_dir(dir.path())
        .args([
            "/ENTRY:start",
            "/SUBSYSTEM:CONSOLE",
            "/SECTION:.other,R",
            "/SECTION:.nosuch,S",
            "s.obj",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        output.contains(
            "LINK : warning LNK4039: section '.nosuch' specified with /SECTION option does not exist"
        ),
        "{output}"
    );
    let exe = dir.path().join("s.exe");
    assert_eq!(run(&exe).status.code(), Some(7));
    let image = std::fs::read(&exe).unwrap();
    let rw = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    assert_eq!(
        section_flags(&image, ".shared"),
        Some(rw | IMAGE_SCN_MEM_SHARED)
    );
    // `R` alone replaces read/write with read-only.
    assert_eq!(
        section_flags(&image, ".other"),
        Some(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ)
    );
}

/// `/SUBSYSTEM`, `/ENTRY`, `/STACK` and `/HEAP` in `.drectve`, as a GUI
/// program's `#pragma comment(linker, ...)` puts them, with link.exe's
/// precedence over the command line.
#[test]
fn drectve_subsystem_entry_stack_heap() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xb8, 42, 0, 0, 0, 0xc3]); // mov eax, 42; ret
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    b.add_section(
        ".drectve",
        IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE,
        b" /SUBSYSTEM:WINDOWS,6.02 /ENTRY:start /STACK:0x200000,0x2000 /HEAP:0x300000 ",
    );
    write(dir.path(), "gui.obj", &b.build());
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xc3]);
    b.add_symbol("other", 0, t as i32, sym_class::EXTERNAL);
    b.add_section(
        ".drectve",
        IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE,
        b" /ENTRY:other ",
    );
    write(dir.path(), "other.obj", &b.build());

    // Only the directives.
    link_ok(dir.path(), &["/OUT:a.exe", "gui.obj"]);
    let exe = dir.path().join("a.exe");
    assert_eq!(run(&exe).status.code(), Some(42), "entry point from /ENTRY");
    let image = std::fs::read(&exe).unwrap();
    assert_eq!(opt_u16(&image, 68), 2, "WINDOWS");
    assert_eq!((opt_u16(&image, 48), opt_u16(&image, 50)), (6, 2));
    assert_eq!(
        (opt_u32(&image, 72), opt_u32(&image, 80)),
        (0x20_0000, 0x2000)
    );
    assert_eq!(
        (opt_u32(&image, 88), opt_u32(&image, 96)),
        (0x30_0000, 0x1000)
    );

    // The directive's /SUBSYSTEM (with its version) beats the command
    // line's; the command line's /STACK beats the directive's; the first
    // /ENTRY wins, a later one warns.
    let out = oxld()
        .current_dir(dir.path())
        .args([
            "/OUT:b.exe",
            "/SUBSYSTEM:CONSOLE,6.03",
            "/STACK:0x500000",
            "gui.obj",
            "other.obj",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        output.contains(
            "other.obj : warning LNK4258: directive '/ENTRY:other' not compatible with switch '/ENTRY:start'; ignored"
        ),
        "{output}"
    );
    let exe = dir.path().join("b.exe");
    assert_eq!(run(&exe).status.code(), Some(42));
    let image = std::fs::read(&exe).unwrap();
    assert_eq!(opt_u16(&image, 68), 2, "WINDOWS");
    assert_eq!((opt_u16(&image, 48), opt_u16(&image, 50)), (6, 2));
    assert_eq!(
        (opt_u32(&image, 72), opt_u32(&image, 80)),
        (0x50_0000, 0x1000)
    );
}

#[test]
fn undefined_export_is_lnk2001() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xc3]);
    b.add_symbol("e", 0, t as i32, sym_class::EXTERNAL);
    write(dir.path(), "x.obj", &b.build());
    let out = oxld()
        .current_dir(dir.path())
        .args(["/DLL", "/ENTRY:e", "/EXPORT:missing", "x.obj"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("LNK2001") && err.contains("missing"), "{err}");
}

/// A `.res` file with one `RCDATA` resource (type 10, ID 1, en-US), as rc.exe writes it.
fn res_file(data: &[u8]) -> Vec<u8> {
    let mut v = oxld_coff::res::RES_MAGIC.to_vec();
    v.extend((data.len() as u32).to_le_bytes()); // DataSize
    v.extend(32u32.to_le_bytes()); // HeaderSize
    v.extend([0xff, 0xff, 10, 0, 0xff, 0xff, 1, 0]); // Type = 10, Name = 1
    v.extend(0u32.to_le_bytes()); // DataVersion
    v.extend(0x30u16.to_le_bytes()); // MemoryFlags
    v.extend(1033u16.to_le_bytes()); // LanguageId
    v.extend([0; 8]); // Version, Characteristics
    v.extend(data);
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
    v
}

/// A `.res` named `.lib` (what the `winres` crate passes), plain `/MANIFEST`
/// (a side-by-side manifest file), and a `.def` file given as an input.
#[test]
fn res_input_side_by_side_manifest_and_def_input() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0x31, 0xc0, 0xc3]); // xor eax, eax; ret
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    b.add_symbol("helper", 0, t as i32, sym_class::EXTERNAL);
    write(dir.path(), "r.obj", &b.build());
    write(dir.path(), "resource.lib", &res_file(b"payload"));
    write(dir.path(), "r.def", b"EXPORTS\n  helper\n");
    link_ok(
        dir.path(),
        &[
            "/ENTRY:start",
            "/SUBSYSTEM:CONSOLE",
            "/MANIFEST",
            "/MANIFESTUAC:level=requireAdministrator",
            // Not `r.exe.manifest`: Windows would honor it and refuse to start
            // the test program without elevation (ERROR_ELEVATION_REQUIRED).
            "/MANIFESTFILE:side.manifest",
            "r.obj",
            "resource.lib",
            "r.def",
        ],
    );
    let exe = std::fs::read(dir.path().join("r.exe")).unwrap();
    let rsrc = normalized_rsrc(&exe);
    assert!(
        rsrc.windows(7).any(|w| w == b"payload"),
        "resource embedded"
    );
    let manifest = std::fs::read_to_string(dir.path().join("side.manifest")).unwrap();
    assert!(
        manifest.contains("level='requireAdministrator' uiAccess='false'"),
        "{manifest}"
    );
    assert!(
        exe.windows(7).any(|w| w == b"helper\0"),
        ".def input exported"
    );
    assert_eq!(run(&dir.path().join("r.exe")).status.code(), Some(0));
}

/// `/DEBUG` writes a PDB (an MSF file) and a debug directory whose RSDS
/// record names it (`/PDBALTPATH` expanded) with the PDB's GUID. With
/// `/Brepro`, image and PDB are byte-identical across links.
#[test]
fn debug_writes_pdb_and_debug_directory() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xb8, 42, 0, 0, 0, 0xc3]);
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    write(dir.path(), "min.obj", &b.build());

    let args = [
        "/ENTRY:start",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
        "/Brepro",
        "/PDB:sym.pdb",
        "/PDBALTPATH:%_PDB%",
        "min.obj",
    ];
    link_ok(dir.path(), &args);
    let exe = std::fs::read(dir.path().join("min.exe")).unwrap();
    let pdb = std::fs::read(dir.path().join("sym.pdb")).unwrap();
    assert!(pdb.starts_with(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"));
    assert_eq!(pdb.len() % 4096, 0);

    // RSDS, GUID[16], Age 1, "sym.pdb\0"
    let at = exe
        .windows(4)
        .position(|w| w == b"RSDS")
        .expect("RSDS record");
    let guid = &exe[at + 4..at + 20];
    assert_eq!(&exe[at + 20..at + 24], &1u32.to_le_bytes());
    assert_eq!(&exe[at + 24..at + 32], b"sym.pdb\0");
    assert_ne!(guid, &[0u8; 16], "/Brepro GUID is a content hash");
    assert!(
        pdb.windows(16).any(|w| w == guid),
        "the PDB info stream carries the same GUID"
    );
    assert_eq!(run(&dir.path().join("min.exe")).status.code(), Some(42));

    link_ok(dir.path(), &args);
    assert_eq!(std::fs::read(dir.path().join("min.exe")).unwrap(), exe);
    assert_eq!(std::fs::read(dir.path().join("sym.pdb")).unwrap(), pdb);
}

#[test]
fn undefined_symbol_is_lnk2019() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xe8, 0, 0, 0, 0, 0xc3]);
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    let m = b.add_symbol("missing", 0, 0, sym_class::EXTERNAL);
    b.add_reloc(t, 1, m, amd64::REL32);
    write(dir.path(), "u.obj", &b.build());

    let out = oxld()
        .current_dir(dir.path())
        .args(["/ENTRY:start", "/SUBSYSTEM:CONSOLE", "u.obj"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("LNK2019") && err.contains("missing"), "{err}");
    assert!(err.contains("LNK1120"), "{err}");
    assert!(!dir.path().join("u.exe").exists(), "no output on error");
}

#[test]
fn duplicate_symbol_is_lnk2005() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..2 {
        let mut b = ObjectBuilder::new(Machine::Amd64);
        let t = b.add_section(".text", TEXT, &[0xc3]);
        b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
        write(dir.path(), &format!("d{i}.obj"), &b.build());
    }
    let out = oxld()
        .current_dir(dir.path())
        .args(["/ENTRY:start", "/SUBSYSTEM:CONSOLE", "d0.obj", "d1.obj"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("LNK2005") && err.contains("LNK1169"), "{err}");
}

#[test]
fn unknown_option_warns_lnk4044_and_response_file_works() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xb8, 3, 0, 0, 0, 0xc3]);
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    write(dir.path(), "r.obj", &b.build());
    write(
        dir.path(),
        "args.rsp",
        b"/ENTRY:start\r\n/SUBSYSTEM:CONSOLE \"/OUT:with space.exe\" r.obj",
    );

    let out = oxld()
        .current_dir(dir.path())
        .args(["/bogus", "@args.rsp"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("LNK4044"));
    assert_eq!(
        run(&dir.path().join("with space.exe")).status.code(),
        Some(3)
    );
}

// ---------------------------------------------------------------------------
// MSVC comparison tests
// ---------------------------------------------------------------------------

/// The machine MSVC compiles for (each has its own `vcvars*.bat`).
#[derive(Debug, Clone, Copy)]
enum Target {
    X64,
    /// x86, built by the x64-hosted cross compiler.
    X86,
}

impl Target {
    fn vcvars(self) -> &'static str {
        match self {
            Self::X64 => "vcvars64.bat",
            Self::X86 => "vcvarsamd64_x86.bat",
        }
    }

    /// The `/MACHINE` value.
    fn machine(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::X86 => "x86",
        }
    }
}

/// Environment variables set by `vcvars64.bat`, or `None` if MSVC is not installed.
fn msvc_env() -> Option<&'static HashMap<String, String>> {
    msvc_env_for(Target::X64)
}

/// Environment variables set by the `vcvars*.bat` of `target`, or `None` if
/// MSVC (or its tools for `target`) is not installed.
fn msvc_env_for(target: Target) -> Option<&'static HashMap<String, String>> {
    static ENV: [OnceLock<Option<HashMap<String, String>>>; 2] = [OnceLock::new(), OnceLock::new()];
    ENV[target as usize]
        .get_or_init(|| {
            let installer = r"C:\Program Files (x86)\Microsoft Visual Studio\Installer";
            let vswhere = Path::new(installer).join("vswhere.exe");
            let out = Command::new(vswhere)
                .args([
                    "-latest",
                    "-products",
                    "*",
                    "-requires",
                    "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                ])
                .args(["-property", "installationPath"])
                .output()
                .ok()?;
            let vs = String::from_utf8(out.stdout).ok()?.trim().to_string();
            if vs.is_empty() {
                return None;
            }
            let vcvars = Path::new(&vs)
                .join(r"VC\Auxiliary\Build")
                .join(target.vcvars());
            let path = format!("{installer};{}", std::env::var("PATH").unwrap_or_default());
            let out = Command::new("cmd")
                .env("PATH", path)
                // `raw_arg`: `cmd` does not understand the `\"` escaping that `arg`
                // would apply to the quotes around a path with spaces.
                .raw_arg(format!("/c \"\"{}\" >nul && set\"", vcvars.display()))
                .output()
                .ok()?;
            let env: HashMap<String, String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            env.contains_key("VCToolsInstallDir").then_some(env)
        })
        .as_ref()
}

fn msvc(env: &HashMap<String, String>, dir: &Path, tool: &str, args: &[&str]) -> Output {
    let out = Command::new(tool)
        .env_clear()
        .envs(env)
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{tool} {args:?} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Compiles `sources` (from tests/fixtures) with `cflags`, links with link.exe
/// and oxld (using `ldflags`), runs both, and compares exit code + stdout.
fn compare_with_link_exe(sources: &[&str], cflags: &[&str], ldflags: &[&str]) {
    compare_with_link_exe_on(Target::X64, sources, cflags, ldflags);
}

/// [`compare_with_link_exe`] for `target`.
fn compare_with_link_exe_on(target: Target, sources: &[&str], cflags: &[&str], ldflags: &[&str]) {
    let Some(env) = msvc_env_for(target) else {
        eprintln!("skipped: MSVC (cl.exe/link.exe) not found");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut objs = Vec::new();
    for src in sources {
        std::fs::copy(fixtures.join(src), dir.path().join(src)).unwrap();
        objs.push(
            Path::new(src)
                .with_extension("obj")
                .to_string_lossy()
                .into_owned(),
        );
    }
    let mut cl_args = vec!["/nologo", "/c"];
    cl_args.extend(cflags);
    cl_args.extend(sources);
    msvc(env, dir.path(), "cl.exe", &cl_args);

    let objs: Vec<&str> = objs.iter().map(String::as_str).collect();
    let mut link_args = vec!["/nologo", "/OUT:ref.exe"];
    link_args.extend(ldflags);
    link_args.extend(&objs);
    msvc(env, dir.path(), "link.exe", &link_args);

    let mut ox_args = vec!["/nologo".to_string(), "/OUT:ox.exe".to_string()];
    ox_args.extend(ldflags.iter().map(|s| s.to_string()));
    ox_args.extend(objs.iter().map(|s| s.to_string()));
    let out = oxld()
        .env_clear()
        .envs(env)
        .current_dir(dir.path())
        .args(&ox_args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "oxld failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    if let Target::X86 = target {
        let read = |name: &str| std::fs::read(dir.path().join(name)).unwrap();
        let (ref_no_seh, ref_handlers) = safeseh_info(&read("ref.exe"));
        let (ox_no_seh, ox_handlers) = safeseh_info(&read("ox.exe"));
        assert_eq!(
            ox_no_seh, ref_no_seh,
            "IMAGE_DLLCHARACTERISTICS_NO_SEH differs"
        );
        assert_eq!(
            ox_handlers.len(),
            ref_handlers.len(),
            "SafeSEH handler count differs"
        );
    }
    if ldflags.iter().any(|f| f.eq_ignore_ascii_case("/GUARD:CF")) {
        let read = |name: &str| std::fs::read(dir.path().join(name)).unwrap();
        assert_eq!(
            guard_info(&read("ox.exe")),
            guard_info(&read("ref.exe")),
            "/GUARD:CF tables differ"
        );
    }

    let expected = run(&dir.path().join("ref.exe"));
    let actual = run(&dir.path().join("ox.exe"));
    assert_eq!(
        actual.status.code(),
        expected.status.code(),
        "exit code differs"
    );
    assert_eq!(
        String::from_utf8_lossy(&actual.stdout),
        String::from_utf8_lossy(&expected.stdout),
        "stdout differs"
    );
}

#[test]
fn msvc_c_without_crt() {
    compare_with_link_exe(
        &["c_nocrt.c"],
        &["/GS-", "/O1"],
        &["/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", "kernel32.lib"],
    );
}

/// x86: PE32 headers, `DIR32` relocations with `HIGHLOW` base relocations,
/// 32-bit IAT entries, and `_`-prefixed C names (`_mainCRTStartup`).
#[test]
fn msvc_x86_c_without_crt() {
    compare_with_link_exe_on(
        Target::X86,
        &["c_nocrt.c"],
        &["/GS-", "/O1"],
        &["/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", "kernel32.lib"],
    );
}

#[test]
fn msvc_x86_c_static_crt() {
    compare_with_link_exe_on(Target::X86, &["c_crt.c"], &["/O2", "/MT"], &[]);
}

#[test]
fn msvc_x86_c_dynamic_crt() {
    compare_with_link_exe_on(Target::X86, &["c_crt.c"], &["/O2", "/MD"], &[]);
}

#[test]
fn msvc_x86_cpp_static_crt() {
    compare_with_link_exe_on(
        Target::X86,
        &["cpp_main.cpp", "cpp_join.cpp"],
        &["/O2", "/EHsc", "/MT"],
        &[],
    );
}

/// Reads the SafeSEH state of an x86 (PE32) image: whether
/// `IMAGE_DLLCHARACTERISTICS_NO_SEH` is set, and the handler RVAs of the load
/// config structure's `SEHandlerTable` (empty without one).
fn safeseh_info(image: &[u8]) -> (bool, Vec<u32>) {
    let u16_at = |o: usize| u16::from_le_bytes(image[o..o + 2].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(image[o..o + 4].try_into().unwrap());
    let pe = u32_at(0x3c) as usize;
    let opt = pe + 24;
    assert_eq!(u16_at(opt), 0x10b, "not a PE32 image");
    let sections = opt + u16_at(pe + 20) as usize;
    let file_off = |rva: u32| {
        (0..u16_at(pe + 6) as usize)
            .map(|i| sections + 40 * i)
            .find_map(|h| {
                let delta = rva.checked_sub(u32_at(h + 12))?;
                (delta < u32_at(h + 16)).then(|| (u32_at(h + 20) + delta) as usize)
            })
            .expect("RVA in a section")
    };
    let image_base = u32_at(opt + 28);
    let no_seh = u16_at(opt + 70) & 0x400 != 0;

    // Data directory 10 = load config; `SEHandlerTable` (a VA) at 64,
    // `SEHandlerCount` at 68.
    let lc_rva = u32_at(opt + 96 + 10 * 8);
    if lc_rva == 0 {
        return (no_seh, Vec::new());
    }
    let lc = file_off(lc_rva);
    let (table_va, count) = (u32_at(lc + 64), u32_at(lc + 68));
    if count == 0 {
        return (no_seh, Vec::new());
    }
    let table = file_off(table_va - image_base);
    let handlers = (0..count as usize).map(|i| u32_at(table + 4 * i)).collect();
    (no_seh, handlers)
}

/// What `/GUARD:CF` put in an image's load config structure, comparable
/// between two links of the same program (no addresses): `GuardFlags`, the
/// function table's flag bytes (sorted: e.g. `[0, 0, 1]` = one entry marked
/// suppressed), the address-taken IAT and `longjmp` table lengths, and
/// whether there is volatile metadata.
#[derive(Debug, PartialEq, Eq)]
struct GuardInfo {
    flags: u32,
    fid_flags: Vec<u8>,
    iat_count: u64,
    longjmp_count: u64,
    volatile_metadata: bool,
}

fn guard_info(image: &[u8]) -> GuardInfo {
    let u16_at = |o: usize| u16::from_le_bytes(image[o..o + 2].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(image[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(image[o..o + 8].try_into().unwrap());
    let pe = u32_at(0x3c) as usize;
    let opt = pe + 24;
    let pe32 = u16_at(opt) == 0x10b;
    let sections = opt + u16_at(pe + 20) as usize;
    let file_off = |rva: u64| {
        (0..u16_at(pe + 6) as usize)
            .map(|i| sections + 40 * i)
            .find_map(|h| {
                let delta = rva.checked_sub(u64::from(u32_at(h + 12)))?;
                (delta < u64::from(u32_at(h + 16)))
                    .then(|| u32_at(h + 20) as usize + delta as usize)
            })
            .expect("RVA in a section")
    };
    // Data directory 10 = load config.
    let (image_base, dirs) = if pe32 {
        (u64::from(u32_at(opt + 28)), opt + 96)
    } else {
        (u64_at(opt + 24), opt + 112)
    };
    let lc = file_off(u64::from(u32_at(dirs + 10 * 8)));
    // Field offsets of IMAGE_LOAD_CONFIG_DIRECTORY32 / 64: function table
    // and count, GuardFlags, IAT table count, long jump table count,
    // VolatileMetadataPointer.
    let (ptr, table, count, flags, iat, longjmp, volatile) = if pe32 {
        (4, 80, 84, 88, 108, 116, 160)
    } else {
        (8, 128, 136, 144, 168, 184, 256)
    };
    let word = |o: usize| {
        if ptr == 4 {
            u64::from(u32_at(o))
        } else {
            u64_at(o)
        }
    };
    let flags = u32_at(lc + flags);
    // Bits 28..31: bytes after each RVA; the first one is the flag byte.
    let stride = 4 + (flags >> 28) as usize;
    let n = word(lc + count) as usize;
    let mut fid_flags = Vec::new();
    if n > 0 && stride > 4 {
        let t = file_off(word(lc + table) - image_base);
        fid_flags = (0..n).map(|i| image[t + i * stride + 4]).collect();
        fid_flags.sort_unstable();
    }
    GuardInfo {
        flags,
        fid_flags,
        iat_count: word(lc + iat),
        longjmp_count: word(lc + longjmp),
        // The structure's own size says which fields it has.
        volatile_metadata: u32_at(lc) as usize >= volatile + ptr && word(lc + volatile) != 0,
    }
}

/// x86 SafeSEH without MSVC: an object lists its exception handler in
/// `.sxdata`, and `@feat.00` bit 0 says it lists them all. Like link.exe:
/// - every object compatible: the handler goes into the table;
/// - no handler, or no load config structure: `NO_SEH` instead;
/// - an incompatible object: no table, or with `/SAFESEH` LNK2026 + LNK1281;
/// - `/SAFESEH:NO`: no table and no `NO_SEH`.
#[test]
fn x86_safeseh_table_and_no_seh_flag() {
    const RDATA: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | 0x0030_0000;
    // `safe`: set `@feat.00` bit 0. `handler`: list `_handler` in `.sxdata`.
    // `load_config`: define `__load_config_used`, which refers to the table.
    let obj = |safe: bool, handler: bool, load_config: bool| {
        let mut b = ObjectBuilder::new(Machine::I386);
        // _start: xor eax, eax; ret    _handler: ret
        let t = b.add_section(".text", TEXT, &[0x31, 0xc0, 0xc3, 0xc3]);
        b.add_symbol("_start", 0, t as i32, sym_class::EXTERNAL);
        let h = b.add_symbol("_handler", 3, t as i32, sym_class::STATIC);
        if safe {
            b.add_symbol("@feat.00", 1, IMAGE_SYM_ABSOLUTE, sym_class::STATIC);
        }
        if handler {
            b.add_section(".sxdata", IMAGE_SCN_LNK_INFO, &h.to_le_bytes());
        }
        if load_config {
            // `Size` = 72; `SEHandlerTable` at 64, `SEHandlerCount` at 68.
            let mut lc = vec![0u8; 72];
            lc[0] = 72;
            let s = b.add_section(".rdata", RDATA, &lc);
            b.add_symbol("__load_config_used", 0, s as i32, sym_class::EXTERNAL);
            let table = b.add_symbol("___safe_se_handler_table", 0, 0, sym_class::EXTERNAL);
            let count = b.add_symbol("___safe_se_handler_count", 0, 0, sym_class::EXTERNAL);
            b.add_reloc(s, 64, table, i386::DIR32);
            b.add_reloc(s, 68, count, i386::DIR32);
        }
        b.build()
    };
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "safe.obj", &obj(true, true, true));
    write(dir.path(), "nohandler.obj", &obj(true, false, true));
    write(dir.path(), "nolc.obj", &obj(true, true, false));
    write(dir.path(), "unsafe.obj", &obj(false, true, true));
    // An object without SafeSEH support (e.g. assembly), with data only.
    let mut b = ObjectBuilder::new(Machine::I386);
    b.add_section(".data", DATA, &[1, 2, 3, 4]);
    write(dir.path(), "asm.obj", &b.build());

    let link = |out: &str, args: &[&str]| {
        let out_arg = format!("/OUT:{out}");
        let mut all = vec!["/ENTRY:start", "/SUBSYSTEM:CONSOLE", "/OPT:NOREF", &out_arg];
        all.extend(args);
        link_ok(dir.path(), &all);
        let image = std::fs::read(dir.path().join(out)).unwrap();
        assert_eq!(run(&dir.path().join(out)).status.code(), Some(0), "{out}");
        (safeseh_info(&image), opt_u32(&image, 16))
    };

    // `_start` is the first byte of `.text` and `_handler` 3 bytes later.
    let ((no_seh, handlers), entry) = link("safe.exe", &["safe.obj"]);
    assert!(!no_seh);
    assert_eq!(handlers, [entry + 3]);

    let info = |out: &str, args: &[&str]| link(out, args).0;
    assert_eq!(info("nohandler.exe", &["nohandler.obj"]), (true, vec![]));
    assert_eq!(info("nolc.exe", &["nolc.obj"]), (true, vec![]));
    assert_eq!(info("unsafe.exe", &["unsafe.obj"]), (false, vec![]));
    assert_eq!(info("mixed.exe", &["safe.obj", "asm.obj"]), (false, vec![]));
    assert_eq!(
        info("off.exe", &["safe.obj", "/SAFESEH:NO"]),
        (false, vec![])
    );

    let out = oxld()
        .current_dir(dir.path())
        .args(["/ENTRY:start", "/SUBSYSTEM:CONSOLE", "/SAFESEH"])
        .args(["/OUT:err.exe", "safe.obj", "asm.obj"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("asm.obj : error LNK2026") && stderr.contains("fatal error LNK1281"),
        "{stderr}"
    );
}

#[test]
fn msvc_c_static_crt() {
    compare_with_link_exe(&["c_crt.c"], &["/O2", "/MT"], &[]);
}

#[test]
fn msvc_c_dynamic_crt() {
    compare_with_link_exe(&["c_crt.c"], &["/O2", "/MD"], &[]);
}

/// `/DELAYLOAD`: version.dll is loaded by the first call into it (through
/// `__delayLoadHelper2` from delayimp.lib), not at startup. The fixture
/// prints whether it was loaded before/after, as link.exe's output does.
#[test]
fn msvc_delay_load() {
    compare_with_link_exe(
        &["delay_main.c"],
        &["/O2", "/MD"],
        &["version.lib", "delayimp.lib", "/DELAYLOAD:version.dll"],
    );
}

/// x86 `/DELAYLOAD`: 4-byte delay IAT entries, load thunks and tail merge
/// with absolute operands (`HIGHLOW` base relocations), and the stdcall
/// helper `___delayLoadHelper2@8`.
#[test]
fn msvc_x86_delay_load() {
    compare_with_link_exe_on(
        Target::X86,
        &["delay_main.c"],
        &["/O2", "/MD"],
        &["version.lib", "delayimp.lib", "/DELAYLOAD:version.dll"],
    );
}

/// `/GUARD:CF` with `/DELAYLOAD`: a delay-loaded function called through a
/// pointer is first its load thunk, which must be a valid target.
#[test]
fn msvc_guard_cf_delay_load() {
    guard_cf_delay_load_on(Target::X64);
}

/// x86: the guard symbols are `_`-prefixed (`___guard_fids_table`).
#[test]
fn msvc_x86_guard_cf_delay_load() {
    guard_cf_delay_load_on(Target::X86);
}

fn guard_cf_delay_load_on(target: Target) {
    compare_with_link_exe_on(
        target,
        &["cfg_delay.c"],
        &["/O2", "/MD", "/guard:cf"],
        &[
            "/GUARD:CF",
            "version.lib",
            "user32.lib",
            "delayimp.lib",
            "/DELAYLOAD:version.dll",
            "/DELAYLOAD:user32.dll",
        ],
    );
}

/// `/GUARD:CF`: valid indirect calls and `longjmp` work like with link.exe,
/// a call into the middle of a function terminates the process.
#[test]
fn msvc_guard_cf() {
    guard_cf_on(Target::X64);
}

#[test]
fn msvc_x86_guard_cf() {
    guard_cf_on(Target::X86);
}

/// [`msvc_guard_cf`] for `target`.
fn guard_cf_on(target: Target) {
    compare_with_link_exe_on(
        target,
        &["cfg.c"],
        &["/O2", "/MT", "/guard:cf"],
        &["/GUARD:CF"],
    );

    let Some(env) = msvc_env_for(target) else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    std::fs::copy(fixtures.join("cfg.c"), dir.path().join("cfg.c")).unwrap();
    msvc(
        env,
        dir.path(),
        "cl.exe",
        &["/nologo", "/c", "/O2", "/MT", "/guard:cf", "cfg.c"],
    );
    let out = oxld()
        .env_clear()
        .envs(env)
        .current_dir(dir.path())
        .args(["/nologo", "/GUARD:CF", "cfg.obj"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exe = dir.path().join("cfg.exe");
    let image = std::fs::read(&exe).unwrap();
    // DllCharacteristics: IMAGE_DLLCHARACTERISTICS_GUARD_CF.
    assert_ne!(opt_u16(&image, 70) & 0x4000, 0);
    let bad = Command::new(&exe).arg("bad").output().unwrap();
    // STATUS_STACK_BUFFER_OVERRUN (fast fail), as an i32 exit code.
    assert_eq!(bad.status.code(), Some(0xC000_0409_u32 as i32));
}

/// `/DELAYLOAD` of a missing DLL: the helper's "module not found" exception
/// unwinds through the tail merge (needs its `.pdata`/unwind info) and is
/// caught by the program.
#[test]
fn msvc_delay_load_missing_dll_exception() {
    delay_load_missing_dll_on(Target::X64);
}

/// x86: the exception unwinds through the tail merge by SEH frames (no
/// `.pdata` on x86).
#[test]
fn msvc_x86_delay_load_missing_dll_exception() {
    delay_load_missing_dll_on(Target::X86);
}

/// [`msvc_delay_load_missing_dll_exception`] for `target`.
fn delay_load_missing_dll_on(target: Target) {
    let Some(env) = msvc_env_for(target) else {
        eprintln!("skipped: MSVC (cl.exe/link.exe) not found");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    std::fs::copy(
        fixtures.join("delay_missing.c"),
        dir.path().join("delay_missing.c"),
    )
    .unwrap();
    // An import library for `nosuch.dll`, which does not exist.
    std::fs::write(
        dir.path().join("nosuch.def"),
        "LIBRARY nosuch\nEXPORTS\n  ghost_fn\n",
    )
    .unwrap();
    let machine = format!("/machine:{}", target.machine());
    let def = ["/nologo", "/def:nosuch.def", &machine, "/out:nosuch.lib"];
    msvc(env, dir.path(), "lib.exe", &def);
    msvc(
        env,
        dir.path(),
        "cl.exe",
        &["/nologo", "/c", "/O2", "delay_missing.c"],
    );
    let args = [
        "/nologo",
        "delay_missing.obj",
        "nosuch.lib",
        "delayimp.lib",
        "/DELAYLOAD:nosuch.dll",
        "/OUT:ox.exe",
    ];
    msvc(env, dir.path(), env!("CARGO_BIN_EXE_oxld"), &args);
    let out = run(&dir.path().join("ox.exe"));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "caught missing dll"
    );
}

#[test]
fn msvc_cpp_static_crt() {
    compare_with_link_exe(
        &["cpp_main.cpp", "cpp_join.cpp"],
        &["/O2", "/EHsc", "/MT"],
        &[],
    );
}

#[test]
fn msvc_cpp_dynamic_crt() {
    compare_with_link_exe(
        &["cpp_main.cpp", "cpp_join.cpp"],
        &["/O2", "/EHsc", "/MD"],
        &[],
    );
}

#[test]
fn msvc_cpp_debug_crt() {
    compare_with_link_exe(
        &["cpp_main.cpp", "cpp_join.cpp"],
        &["/Od", "/EHsc", "/MDd"],
        &[],
    );
}

/// Builds `mylib.dll` (exports via dllexport and a .def file) and a program
/// using it, three ways: all link.exe, all oxld, and an oxld DLL + import
/// library consumed by link.exe. All three programs must print the same.
#[test]
fn msvc_cpp_dll_exports() {
    dll_exports_on(Target::X64);
}

/// x86: `.def` names (`def_only`) and `__declspec(dllexport)` directives
/// (`/EXPORT:_add`) are decorated symbols, exported undecorated (`add`);
/// the DLL entry is `__DllMainCRTStartup@12`.
#[test]
fn msvc_x86_cpp_dll_exports() {
    dll_exports_on(Target::X86);
}

/// [`msvc_cpp_dll_exports`] for `target`.
fn dll_exports_on(target: Target) {
    let Some(env) = msvc_env_for(target) else {
        eprintln!("skipped: MSVC (cl.exe/link.exe) not found");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for f in ["dll_lib.cpp", "dll_lib.def", "dll_main.cpp"] {
        std::fs::copy(fixtures.join(f), dir.path().join(f)).unwrap();
    }
    msvc(
        env,
        dir.path(),
        "cl.exe",
        &[
            "/nologo",
            "/c",
            "/O2",
            "/EHsc",
            "/MD",
            "dll_lib.cpp",
            "dll_main.cpp",
        ],
    );

    let oxld = env!("CARGO_BIN_EXE_oxld");
    let mut outputs = Vec::new();
    for (variant, dll_linker, exe_linker) in [
        ("ms", "link.exe", "link.exe"),
        ("ox", oxld, oxld),
        ("mix", oxld, "link.exe"),
    ] {
        let sub = dir.path().join(variant);
        std::fs::create_dir(&sub).unwrap();
        for f in ["dll_lib.obj", "dll_lib.def", "dll_main.obj"] {
            std::fs::copy(dir.path().join(f), sub.join(f)).unwrap();
        }
        msvc(
            env,
            &sub,
            dll_linker,
            &[
                "/nologo",
                "/DLL",
                "/DEF:dll_lib.def",
                "/OUT:mylib.dll",
                "dll_lib.obj",
            ],
        );
        msvc(
            env,
            &sub,
            exe_linker,
            &["/nologo", "dll_main.obj", "mylib.lib", "/OUT:main.exe"],
        );
        let out = Command::new(sub.join("main.exe"))
            .current_dir(&sub)
            .output()
            .unwrap();
        assert!(out.status.success(), "{variant}: {out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        outputs.push((variant, stdout));
    }
    assert!(
        outputs[0]
            .1
            .starts_with("5 hello, dll 41 15 12 1\ncaught negative\nordinal 7: 30"),
        "{outputs:?}"
    );
    for (variant, out) in &outputs[1..] {
        assert_eq!(out, &outputs[0].1, "{variant} differs from link.exe");
    }
}

/// x86 export names, ordinals and import library symbols (with their name
/// types) for cdecl, stdcall, fastcall, `.def` renames and forwarders must
/// equal link.exe's, as `dumpbin` shows them.
#[test]
fn msvc_x86_export_decoration_matches_link_exe() {
    let Some(env) = msvc_env_for(Target::X86) else {
        eprintln!("skipped: MSVC (cl.exe/link.exe) not found");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for f in ["dll_x86_conv.c", "dll_x86_conv.def"] {
        std::fs::copy(fixtures.join(f), dir.path().join(f)).unwrap();
    }
    msvc(
        env,
        dir.path(),
        "cl.exe",
        &["/nologo", "/c", "/O1", "dll_x86_conv.c"],
    );

    let oxld = env!("CARGO_BIN_EXE_oxld");
    let mut dumps = Vec::new();
    for (variant, linker) in [("ms", "link.exe"), ("ox", oxld)] {
        let sub = dir.path().join(variant);
        std::fs::create_dir(&sub).unwrap();
        for f in ["dll_x86_conv.obj", "dll_x86_conv.def"] {
            std::fs::copy(dir.path().join(f), sub.join(f)).unwrap();
        }
        let args = [
            "/nologo",
            "/DLL",
            "/DEF:dll_x86_conv.def",
            "/OUT:conv.dll",
            "dll_x86_conv.obj",
        ];
        msvc(env, &sub, linker, &args);
        // `ordinal hint RVA name` rows, and the import objects' fields.
        let dumpbin = |args: &[&str]| {
            String::from_utf8_lossy(&msvc(env, &sub, "dumpbin.exe", args).stdout).into_owned()
        };
        let exports: Vec<String> = dumpbin(&["/nologo", "/exports", "conv.dll"])
            .lines()
            .filter(|l| l.trim_start().starts_with(|c: char| c.is_ascii_digit()))
            .filter(|l| !l.contains("time date stamp"))
            .map(str::to_string)
            .collect();
        let imports: Vec<String> = dumpbin(&["/nologo", "/headers", "conv.lib"])
            .lines()
            .filter(|l| {
                ["Symbol name", "Name type", "Type  "]
                    .iter()
                    .any(|k| l.contains(k))
            })
            .map(str::to_string)
            .collect();
        assert!(exports.iter().any(|l| l.contains(" sc_def")), "{exports:?}");
        dumps.push((exports, imports));
    }
    assert_eq!(dumps[1].0, dumps[0].0, "export table differs from link.exe");
    assert_eq!(
        dumps[1].1, dumps[0].1,
        "import library differs from link.exe"
    );
}

/// Returns the resource section of a PE image with every data-entry RVA made
/// relative to the section, so images with different layouts compare equal.
fn normalized_rsrc(image: &[u8]) -> Vec<u8> {
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap());
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let pe = u32_at(image, 0x3c) as usize;
    let nsec = u16_at(image, pe + 6) as usize;
    let opt = pe + 24;
    let sections = opt + u16_at(image, pe + 20) as usize;
    let (rva, size) = (u32_at(image, opt + 112 + 16), u32_at(image, opt + 112 + 20));
    let off = (0..nsec)
        .map(|i| sections + 40 * i)
        .find(|&h| u32_at(image, h + 12) == rva)
        .map(|h| u32_at(image, h + 20) as usize)
        .expect("resource directory at a section start");
    let mut r = image[off..off + size as usize].to_vec();
    // Walk the tree; rewrite each data entry's RVA as an offset.
    let mut stack = vec![0usize];
    while let Some(d) = stack.pop() {
        let n = u16_at(&r, d + 12) as usize + u16_at(&r, d + 14) as usize;
        for i in 0..n {
            let to = u32_at(&r, d + 16 + 8 * i + 4);
            if to & 0x8000_0000 != 0 {
                stack.push((to & 0x7fff_ffff) as usize);
            } else {
                let e = to as usize;
                let v = u32_at(&r, e) - rva;
                r[e..e + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
    }
    r
}

/// A `cl /Z7` program linked with `/DEBUG` asks dbghelp.dll (the library
/// behind debuggers' and Rust's backtraces) about itself: the PDB must load
/// and resolve a function name, its source line, global/static variables and
/// a struct type (merged from `.debug$T`), exactly as with link.exe's PDB.
#[test]
fn msvc_pdb_symbols_and_lines() {
    pdb_symbols_and_lines_on(Target::X64);
}

/// x86: `S_COMPILE3` machine, `_`-prefixed publics, 32-bit addresses.
#[test]
fn msvc_x86_pdb_symbols_and_lines() {
    pdb_symbols_and_lines_on(Target::X86);
}

/// [`msvc_pdb_symbols_and_lines`] for `target`.
fn pdb_symbols_and_lines_on(target: Target) {
    let Some(env) = msvc_env_for(target) else {
        eprintln!("skipped: MSVC (cl.exe/link.exe) not found");
        return;
    };
    // /Z7 keeps the types in the object; /Zi (MSVC's default) in a
    // separate "type server" PDB (`vc140.pdb`) that the linker must read.
    for debug_flag in ["/Z7", "/Zi"] {
        let dir = tempfile::tempdir().unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        std::fs::copy(fixtures.join("pdb_main.c"), dir.path().join("pdb_main.c")).unwrap();
        msvc(
            env,
            dir.path(),
            "cl.exe",
            &["/nologo", "/c", debug_flag, "/Od", "pdb_main.c"],
        );
        let oxld = env!("CARGO_BIN_EXE_oxld");
        let mut outputs = Vec::new();
        for (linker, exe) in [(oxld, "ox.exe"), ("link.exe", "ms.exe")] {
            let out_arg = format!("/OUT:{exe}");
            let args = [
                "/nologo",
                "/DEBUG",
                "/INCREMENTAL:NO",
                "pdb_main.obj",
                "dbghelp.lib",
                &out_arg,
            ];
            let linked = msvc(env, dir.path(), linker, &args);
            // The CRT's type server PDBs (e.g. `libcmt.i386.pdb`) are found
            // next to the libraries, wherever `LIB` points.
            let stderr = String::from_utf8_lossy(&linked.stderr);
            assert!(!stderr.contains("LNK4099"), "{exe}: {stderr}");
            let out = run(&dir.path().join(exe));
            assert!(out.status.success(), "{exe}: {out:?}");
            outputs.push(String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"));
        }
        // symtype 3 = SymPdb; tag 11 = SymTagUDT.
        assert_eq!(
            outputs[0],
            "symtype 3 lines 1\nsym helper+1\nline pdb_main.c:15\nvar global_value\n\
             static static_counter\ntype Point size 16\nvar g_point size 16 tag 11\n5\n",
            "{debug_flag}"
        );
        assert_eq!(outputs[0], outputs[1], "oxld vs link.exe ({debug_flag})");

        if debug_flag == "/Zi" {
            // Without the type server PDB: a warning, and the link still works.
            std::fs::remove_file(dir.path().join("vc140.pdb")).unwrap();
            let args = [
                "/nologo",
                "/DEBUG",
                "pdb_main.obj",
                "dbghelp.lib",
                "/OUT:nopdb.exe",
            ];
            let out = msvc(env, dir.path(), oxld, &args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("warning LNK4099: PDB 'vc140.pdb' was not found"),
                "{stderr}"
            );
        }
    }
}

/// `.res` input and `/MANIFEST:EMBED`: the program finds every resource,
/// and the `.rsrc` section is byte-identical to link.exe's. Also links the
/// cvtres.exe-converted object (`.rsrc$01/$02` sections) instead of the `.res`.
#[test]
fn msvc_resources_and_manifest() {
    let Some(env) = msvc_env() else {
        eprintln!("skipped: MSVC (cl.exe/link.exe) not found");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for f in ["res.rc", "res_main.c"] {
        std::fs::copy(fixtures.join(f), dir.path().join(f)).unwrap();
    }
    msvc(env, dir.path(), "rc.exe", &["/nologo", "res.rc"]);
    msvc(
        env,
        dir.path(),
        "cvtres.exe",
        &["/nologo", "/machine:x64", "/out:res_obj.obj", "res.res"],
    );
    msvc(
        env,
        dir.path(),
        "cl.exe",
        &["/nologo", "/c", "/O2", "/MD", "res_main.c"],
    );

    let oxld = env!("CARGO_BIN_EXE_oxld");
    let common = [
        "/nologo",
        "res_main.obj",
        "user32.lib",
        "/MANIFEST:EMBED",
        "/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'",
    ];
    let mut outputs = Vec::new();
    for (exe, linker, input) in [
        ("ms.exe", "link.exe", "res.res"),
        ("ox.exe", oxld, "res.res"),
        ("ox_cvtres.exe", oxld, "res_obj.obj"),
    ] {
        let out_arg = format!("/OUT:{exe}");
        let mut args = common.to_vec();
        args.extend([input, out_arg.as_str()]);
        if input.ends_with(".obj") {
            args.retain(|a| !a.starts_with("/MANIFEST")); // cannot be combined with an object .rsrc
        }
        msvc(env, dir.path(), linker, &args);
        let out = run(&dir.path().join(exe));
        assert!(out.status.success(), "{exe}: {out:?}");
        outputs.push(String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"));
    }
    assert!(
        outputs[0].starts_with("hello world\nabc\nseven\nnana\nxyz\nmanifest: "),
        "{outputs:?}"
    );
    assert_eq!(outputs[1], outputs[0], "oxld vs link.exe");
    assert!(outputs[2].ends_with("manifest: 0 bytes\n"), "{outputs:?}");
    assert_eq!(
        outputs[2].lines().take(5).collect::<Vec<_>>(),
        outputs[0].lines().take(5).collect::<Vec<_>>()
    );

    let ms = std::fs::read(dir.path().join("ms.exe")).unwrap();
    let ox = std::fs::read(dir.path().join("ox.exe")).unwrap();
    assert!(
        normalized_rsrc(&ms) == normalized_rsrc(&ox),
        ".rsrc differs from link.exe's"
    );
}

// ---------------------------------------------------------------------------
// LTO (LLVM bitcode from clang-cl -flto)
// ---------------------------------------------------------------------------

/// Visual Studio's clang-cl, which comes with the `LTO.dll` oxld loads.
fn clang_cl(env: &HashMap<String, String>) -> Option<PathBuf> {
    let p = Path::new(env.get("VCINSTALLDIR")?).join(r"Tools\Llvm\x64\bin\clang-cl.exe");
    p.is_file().then_some(p)
}

/// Builds `sources` twice and compares the programs' exit code and stdout:
/// - reference: every source compiled by cl.exe and linked by link.exe;
/// - oxld: `bitcode` sources compiled by `clang-cl -flto` (LLVM bitcode),
///   the others by cl.exe, all linked by oxld (which runs LTO).
fn compare_lto_with_link_exe(sources: &[&str], bitcode: &[&str], cflags: &[&str]) {
    compare_lto_with_link_exe_on(Target::X64, sources, bitcode, cflags);
}

/// [`compare_lto_with_link_exe`] for `target`.
fn compare_lto_with_link_exe_on(
    target: Target,
    sources: &[&str],
    bitcode: &[&str],
    cflags: &[&str],
) {
    let Some(env) = msvc_env_for(target) else {
        eprintln!("skipped: MSVC (cl.exe/link.exe) not found");
        return;
    };
    let Some(clang) = clang_cl(env) else {
        eprintln!("skipped: Visual Studio's clang-cl not installed");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let objs: Vec<String> = sources
        .iter()
        .map(|s| {
            std::fs::copy(fixtures.join(s), dir.path().join(s)).unwrap();
            Path::new(s)
                .with_extension("obj")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let objs: Vec<&str> = objs.iter().map(String::as_str).collect();
    let compile = |tool: &str, extra: &[&str], srcs: &[&str]| {
        let mut args = vec!["/nologo", "/c"];
        args.extend(extra);
        args.extend(cflags);
        args.extend(srcs);
        msvc(env, dir.path(), tool, &args);
    };

    compile("cl.exe", &[], sources);
    let mut link_args = vec!["/nologo", "/OUT:ref.exe"];
    link_args.extend(&objs);
    msvc(env, dir.path(), "link.exe", &link_args);

    // clang-cl targets x64 unless told otherwise (`-m32` = i686).
    let clang_flags: &[&str] = match target {
        Target::X64 => &["-flto"],
        Target::X86 => &["-flto", "-m32"],
    };
    compile(clang.to_str().unwrap(), clang_flags, bitcode);
    let out = oxld()
        .env_clear()
        .envs(env)
        .current_dir(dir.path())
        .args(["/nologo", "/OUT:ox.exe"])
        .args(&objs)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "oxld failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let expected = run(&dir.path().join("ref.exe"));
    let actual = run(&dir.path().join("ox.exe"));
    assert_eq!(
        actual.status.code(),
        expected.status.code(),
        "exit code differs"
    );
    assert_eq!(
        String::from_utf8_lossy(&actual.stdout),
        String::from_utf8_lossy(&expected.stdout),
        "stdout differs"
    );
}

/// C++ with exceptions and iostream, all of it LLVM bitcode.
#[test]
fn lto_cpp_all_bitcode() {
    compare_lto_with_link_exe(
        &["cpp_main.cpp", "cpp_join.cpp"],
        &["cpp_main.cpp", "cpp_join.cpp"],
        &["/O2", "/EHsc", "/MT"],
    );
}

/// Bitcode and a regular object define the same C++ inline functions and
/// vftables (COMDATs): one copy wins, and the native object's references
/// into the bitcode survive LTO.
#[test]
fn lto_cpp_mixed_with_native_object() {
    compare_lto_with_link_exe(
        &["cpp_main.cpp", "cpp_join.cpp"],
        &["cpp_join.cpp"],
        &["/O2", "/EHsc", "/MD"],
    );
}

/// x86 LTO: the bitcode's `i686` triple selects the machine; LLVM emits
/// `_`-prefixed names.
#[test]
fn lto_x86_cpp_mixed_with_native_object() {
    compare_lto_with_link_exe_on(
        Target::X86,
        &["cpp_main.cpp", "cpp_join.cpp"],
        &["cpp_join.cpp"],
        &["/O2", "/EHsc", "/MD"],
    );
}

/// MSVC `/GL` objects are not LLVM bitcode: a clear error, not a crash.
#[test]
fn msvc_gl_object_is_rejected() {
    let Some(env) = msvc_env() else {
        eprintln!("skipped: MSVC (cl.exe/link.exe) not found");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    std::fs::copy(fixtures.join("c_crt.c"), dir.path().join("c_crt.c")).unwrap();
    msvc(
        env,
        dir.path(),
        "cl.exe",
        &["/nologo", "/c", "/GL", "/O2", "c_crt.c"],
    );
    let out = oxld()
        .env_clear()
        .envs(env)
        .current_dir(dir.path())
        .args(["/nologo", "c_crt.obj"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("LNK1257") && stderr.contains("/GL"),
        "{stderr}"
    );
}

// ---------------------------------------------------------------------------
// Library API
// ---------------------------------------------------------------------------

/// Collects every diagnostic `oxld::link` reports.
fn collecting_handler() -> (
    std::sync::Arc<std::sync::Mutex<Vec<oxld::Diagnostic>>>,
    std::sync::Arc<dyn oxld::DiagnosticHandler>,
) {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = seen.clone();
    let handler = std::sync::Arc::new(move |d: &oxld::Diagnostic| {
        sink.lock().unwrap().push(d.clone());
    });
    (seen, handler)
}

/// `oxld::link` links in-process; warnings and `/VERBOSE` lines go to the
/// handler as structured diagnostics.
#[test]
fn library_links_and_reports_to_handler() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xb8, 5, 0, 0, 0, 0xc3]); // mov eax, 5; ret
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    let obj = write(dir.path(), "lib.obj", &b.build());
    let exe = dir.path().join("lib.exe");

    let (seen, handler) = collecting_handler();
    let args = [
        "/ENTRY:start".to_string(),
        "/SUBSYSTEM:CONSOLE".to_string(),
        "/VERBOSE".to_string(),
        "/BOGUS".to_string(),
        format!("/OUT:{}", exe.display()),
        obj.display().to_string(),
    ];
    oxld::link(&args, handler).unwrap();
    assert_eq!(run(&exe).status.code(), Some(5));

    let seen = seen.lock().unwrap();
    let w = seen
        .iter()
        .find(|d| d.severity == oxld::Severity::Warning)
        .expect("LNK4044 warning");
    assert_eq!(
        (w.code, w.origin.as_str()),
        (Some(oxld::Lnk::UnrecognizedOption), "LINK")
    );
    assert!(
        seen.iter()
            .any(|d| d.severity == oxld::Severity::Message && d.message.contains("Loaded")),
        "/VERBOSE lines are messages"
    );
}

/// A failed link returns the final error; earlier ones went to the handler.
#[test]
fn library_returns_error_after_reporting_each_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xe8, 0, 0, 0, 0, 0xc3]);
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    let m = b.add_symbol("missing", 0, 0, sym_class::EXTERNAL);
    b.add_reloc(t, 1, m, amd64::REL32);
    let obj = write(dir.path(), "u.obj", &b.build());

    let (seen, handler) = collecting_handler();
    let args = [
        "/ENTRY:start".to_string(),
        "/SUBSYSTEM:CONSOLE".to_string(),
        format!("/OUT:{}", dir.path().join("u.exe").display()),
        obj.display().to_string(),
    ];
    let err = oxld::link(&args, handler).unwrap_err();
    assert_eq!(err.code, oxld::Lnk::UnresolvedExternals);
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter()
            .any(|d| d.code == Some(oxld::Lnk::UnresolvedExternalReferenced)
                && d.message.contains("missing")),
        "{seen:?}"
    );
}

// ---------------------------------------------------------------------------
// Image header options
// ---------------------------------------------------------------------------

/// Reads a little-endian u16/u32 of the optional header (PE32+) of `image`.
/// `Characteristics` of the image's section `name`, if any.
fn section_flags(image: &[u8], name: &str) -> Option<u32> {
    let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(image[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(image[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let table = pe + 24 + opt_size;
    (0..count)
        .map(|i| &image[table + i * 40..table + (i + 1) * 40])
        .find_map(|h| {
            let n = h[..8].split(|&b| b == 0).next().unwrap();
            (n == name.as_bytes()).then(|| u32::from_le_bytes(h[36..40].try_into().unwrap()))
        })
}

fn opt_u16(image: &[u8], off: usize) -> u16 {
    let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    let o = pe + 24 + off;
    u16::from_le_bytes(image[o..o + 2].try_into().unwrap())
}

fn opt_u32(image: &[u8], off: usize) -> u32 {
    u32::from(opt_u16(image, off)) | (u32::from(opt_u16(image, off + 2)) << 16)
}

/// `CheckSumMappedFile`'s algorithm, written independently of oxld's.
fn reference_checksum(image: &[u8]) -> u32 {
    let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    let skip = pe + 24 + 64;
    let mut sum: u64 = 0;
    for (i, w) in image.chunks(2).enumerate() {
        if i * 2 == skip || i * 2 == skip + 2 {
            continue;
        }
        sum += u64::from(w[0]) | (u64::from(*w.get(1).unwrap_or(&0)) << 8);
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u32).wrapping_add(image.len() as u32)
}

/// `/VERSION`, `/OSVERSION`, `/RELEASE` (checksum), `/CETCOMPAT`
/// (extended DLL characteristics debug entry) and `/FUNCTIONPADMIN`.
#[test]
fn header_version_checksum_cet_and_function_padding() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xb8, 9, 0, 0, 0, 0xc3]);
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    // A function in its own COMDAT: gets the hot-patch padding.
    let f = b.add_section(".text$mn", TEXT | IMAGE_SCN_LNK_COMDAT, &[0xc3]);
    b.add_section_symbol(f, comdat_select::ANY, 0);
    b.add_symbol("f", 0, f as i32, sym_class::EXTERNAL);
    write(dir.path(), "h.obj", &b.build());

    link_ok(
        dir.path(),
        &[
            "/ENTRY:start",
            "/SUBSYSTEM:CONSOLE",
            "/INCLUDE:f",
            "/OPT:NOREF",
            "/VERSION:3.7",
            "/OSVERSION:10.2",
            "/RELEASE",
            "/CETCOMPAT",
            "/FUNCTIONPADMIN:32",
            "h.obj",
        ],
    );
    let exe = dir.path().join("h.exe");
    let image = std::fs::read(&exe).unwrap();
    assert_eq!(
        (opt_u16(&image, 40), opt_u16(&image, 42)),
        (10, 2),
        "OS version"
    );
    assert_eq!(
        (opt_u16(&image, 44), opt_u16(&image, 46)),
        (3, 7),
        "image version"
    );
    assert_eq!(opt_u32(&image, 64), reference_checksum(&image), "checksum");
    // DEBUG data directory (index 6): one 28-byte entry of type 20.
    let (dbg_rva, dbg_size) = (
        opt_u32(&image, 112 + 6 * 8),
        opt_u32(&image, 112 + 6 * 8 + 4),
    );
    assert!(
        dbg_rva != 0 && dbg_size == 28,
        "debug directory {dbg_rva:#x} {dbg_size}"
    );
    // .text: `start` (6 bytes), then >= 32 bytes of int3 before `f`.
    let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    let nsec = usize::from(u16::from_le_bytes([image[pe + 6], image[pe + 7]]));
    let text_off = (0..nsec)
        .map(|i| &image[pe + 24 + 240 + i * 40..][..40])
        .find(|h| h.starts_with(b".text"))
        .map(|h| u32::from_le_bytes(h[20..24].try_into().unwrap()) as usize)
        .expect(".text");
    let text = &image[text_off..];
    assert_eq!(&text[..6], &[0xb8, 9, 0, 0, 0, 0xc3]);
    let f_off = 6 + text[6..].iter().take_while(|&&b| b == 0xcc).count();
    assert!(f_off >= 6 + 32, "padding before f: {}", f_off - 6);
    assert_eq!(text[f_off], 0xc3);
    assert_eq!(run(&exe).status.code(), Some(9));
}

/// `/WX` fails the link on a warning (even one from earlier on the command
/// line) without writing the output; `/IGNORE` suppresses later warnings.
#[test]
fn wx_fails_on_warning_and_ignore_suppresses() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ObjectBuilder::new(Machine::Amd64);
    let t = b.add_section(".text", TEXT, &[0xc3]);
    b.add_symbol("start", 0, t as i32, sym_class::EXTERNAL);
    write(dir.path(), "w.obj", &b.build());
    let base = ["/ENTRY:start", "/SUBSYSTEM:CONSOLE", "w.obj"];

    let out = oxld()
        .current_dir(dir.path())
        .args(["/bogus", "/WX"])
        .args(base)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains("LNK4044") && err.contains("error LNK1218"),
        "{err}"
    );
    assert!(!dir.path().join("w.exe").exists(), "no output with /WX");

    let out = oxld()
        .current_dir(dir.path())
        .args(["/WX:4099", "/bogus"])
        .args(base)
        .output()
        .unwrap();
    assert!(out.status.success(), "/WX:4099 does not cover LNK4044");

    // LNK4031 (no subsystem) is reported after the command line is parsed.
    let out = oxld()
        .current_dir(dir.path())
        .args(["/IGNORE:4031", "/WX", "/ENTRY:start", "w.obj"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && !err.contains("LNK4031"), "{err}");
}

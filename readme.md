# oxld

Oxidize + ld = **oxld**: a fast, `link.exe`-compatible PE/COFF linker written in Rust.

> Status: early. x64 executables and DLLs (C, C++ with exceptions/iostream,
> static or dynamic CRT; Rust binaries, `cdylib`s and proc-macros through
> cargo) link and run. `/DEBUG` writes a PDB with functions, variables,
> line tables, inline sites and merged type information (from `/Z7`
> objects and `/Zi` type server PDBs). LLVM bitcode inputs (`clang-cl -flto`,
> `rustc -Clinker-plugin-lto`) are link-time optimized through LLVM's
> `LTO.dll`. x86 console programs (C, C++ with exceptions, static or
> dynamic CRT, SafeSEH), DLLs with decorated (`stdcall`/`fastcall`)
> exports, `/DELAYLOAD`, `/GUARD:CF`, `/DEBUG` (PDB) and LTO link and run
> too. ARM64 is not implemented yet.

## Usage

oxld accepts the same command line as MSVC `link.exe`:

```console
cl /c /O2 hello.c
oxld /nologo hello.obj /OUT:hello.exe
hello.exe
```

- Options are case-insensitive and may start with `/` or `-` (`/OUT:a.exe`, `-out:a.exe`).
- `@file` response files (UTF-8 or UTF-16) and the `LINK` / `_LINK_` environment
  variables are expanded like link.exe does.
- Libraries are searched in the current directory, `/LIBPATH:` directories,
  then the `LIB` environment variable (set by `vcvars64.bat`).
- Diagnostics use link.exe's format and error numbers (e.g. `LNK2019`), so
  MSBuild and IDEs can parse them.
- `/TIME` prints how long each phase took.

### Link-time optimization

Objects and library members containing LLVM bitcode are compiled together at
link time by LLVM's own libLTO (`LTO.dll`), which oxld loads at run time:

```console
clang-cl /c /O2 -flto a.c b.c
oxld a.obj b.obj /OUT:app.exe
```

`LTO.dll` is searched for in this order: `/LTOLIBRARY:<path>`, the
`OXLD_LTO_LIBRARY` environment variable, next to `oxld.exe`, Visual Studio's
clang (`%VCINSTALLDIR%Tools\Llvm\x64\bin`), `%ProgramFiles%\LLVM\bin`, then
`PATH`. Bitcode can only be read by an LLVM at least as new as the one that
wrote it. `/OPT:LLDLTO=0..3` (default 2) and `/MLLVM:<option>` work like in
lld-link. MSVC `/GL` objects use a private format and are rejected (LNK1257).

### Supported today

#### Inputs

- COFF objects (including `/bigobj`)
- LLVM bitcode (see [Link-time optimization](#link-time-optimization))
- static libraries and import libraries (short import format)
- compiled resources (`.res`, detected by content) and `.def` files
- `.drectve` directives embedded in objects

#### Symbol resolution

- lazy archive loading
- COMDAT (any, nodup, associative)
- weak externals, `/ALTERNATENAME`, `/INCLUDE`, common symbols
- `/FAILIFMISMATCH`

#### Output

- x64 PE32+ executables and DLLs
- x86 PE32 executables and DLLs (`_`-prefixed C names, `DIR32`/`HIGHLOW`
  relocations, SafeSEH handler tables, `/SAFESEH[:NO]`, decorated export
  names like link.exe, delay-load stubs, 8-digit map addresses)
- exports (`.edata`, forwarders, ordinals) and import libraries (`/IMPLIB`)
- imports (`.idata` + thunks) and delay-loaded imports (`/DELAYLOAD`)
- base relocations (ASLR), TLS and load-config directories, sorted `.pdata`
- resources (`.rsrc`, identical to link.exe's) and application manifests
- `/OPT:REF` (remove unreferenced COMDATs) and `/OPT:ICF` (fold identical
  code and read-only data); both on by default without `/DEBUG`, like link.exe
- PDB debug info: symbols, publics, line tables, TPI/IPI type merging
  (including `/Zi` type servers)
- Control Flow Guard (`/GUARD:CF`): valid call target, address-taken IAT,
  `longjmp` and EH continuation tables, including delay-load thunks
- map files (`/MAP`) in link.exe's format

#### Options

- Output: `/OUT` `/DLL` `/ENTRY` `/NOENTRY` `/SUBSYSTEM` `/MACHINE`
- Exports and imports: `/EXPORT` `/DEF` `/IMPLIB` `/NOIMPLIB` `/DELAYLOAD`
- Manifest: `/MANIFEST[:EMBED]` `/MANIFESTUAC` `/MANIFESTDEPENDENCY` `/MANIFESTFILE`
- Image header: `/BASE` `/FIXED` `/DYNAMICBASE` `/HIGHENTROPYVA` `/NXCOMPAT`
  `/LARGEADDRESSAWARE` `/TSAWARE` `/STACK` `/HEAP` `/VERSION` `/OSVERSION`
  `/RELEASE` (checksum) `/CETCOMPAT` `/DEPENDENTLOADFLAG` `/FUNCTIONPADMIN`
- Libraries and symbols: `/LIBPATH` `/DEFAULTLIB` `/NODEFAULTLIB` `/INCLUDE`
  `/ALTERNATENAME` `/MERGE` `/FORCE`
- Optimization: `/OPT:REF` `/OPT:NOREF` `/OPT:ICF` `/OPT:NOICF`
- Security: `/GUARD:{CF|NO|LONGJMP|NOLONGJMP|EHCONT|NOEHCONT}`
- LTO: `/OPT:LLDLTO=N` `/MLLVM` `/LTOLIBRARY`
- Debug info: `/DEBUG` `/PDB` `/PDBALTPATH` `/MAP[:file]` `/MAPINFO:EXPORTS`
- Diagnostics: `/VERBOSE` `/TIME` `/WX[:NO|:nnnn,...]` `/IGNORE:nnnn,...`
- Reproducible output: `/Brepro`

Unknown options print warning `LNK4044` and are ignored, like link.exe.

## Using oxld with Rust (cargo)

Install oxld:

```console
cargo install --git https://github.com/SARDONYX-sard/oxld oxld
```

Then make it the linker for the MSVC target, either per project in
`.cargo/config.toml`:

```toml
[target.x86_64-pc-windows-msvc]
linker = "oxld" # or an absolute path to oxld.exe
```

or for one shell with an environment variable:

```console
set CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=oxld
cargo build --release
```

rustc passes link.exe-style arguments and finds the Windows SDK and MSVC
libraries itself, so a Visual Studio developer prompt is not needed. Binaries,
`cdylib`s and proc-macros link.

### Cross-language LTO with Rust

With `-Clinker-plugin-lto`, rustc writes LLVM bitcode instead of machine code
and oxld optimizes it at link time, also together with C/C++ compiled by
`clang-cl -flto`:

```toml
# .cargo/config.toml
[target.x86_64-pc-windows-msvc]
linker = "oxld"
rustflags = ["-Clinker-plugin-lto"]
```

oxld needs an `LTO.dll` from an LLVM at least as new as rustc's (see
`rustc -vV`, line `LLVM version`). Outside a developer prompt Visual Studio's
`LTO.dll` is not found automatically: point `OXLD_LTO_LIBRARY` at one, or add
`-Clink-arg=/LTOLIBRARY:<path>` to `rustflags`.

## Using oxld as a library

The `oxld` crate links in-process with the same arguments as the executable.
Nothing is printed: every error, warning and `/VERBOSE` / `/TIME` line goes to
a `DiagnosticHandler` as a structured `Diagnostic` (severity, origin, LNK
code, message), and any `Fn(&Diagnostic)` closure is one.

```toml
[dependencies]
oxld = { git = "https://github.com/SARDONYX-sard/oxld" }
```

```rust
use std::sync::Arc;

let result = oxld::link(
    &["/nologo", "/OUT:hello.exe", "hello.obj", "kernel32.lib"],
    Arc::new(|d: &oxld::Diagnostic| eprintln!("{d}")),
);
if let Err(e) = result {
    eprintln!("link failed: {e}"); // e.g. LINK : fatal error LNK1120: ...
}
```

> [!WARNING]
> Like the executable, each link deliberately leaks its memory: input files
> stay memory-mapped (on Windows, locked against overwriting or deleting) and
> parsed data stays allocated until the process exits, so memory grows with
> every link in the same process. Run links in a child process if that
> matters. LLVM options for LTO are taken from the first link in the process
> that runs LTO.

## GitHub Action

```yaml
- uses: SARDONYX-sard/oxld@main
  with:
    version: latest # or a tag such as v0.1.0
    use-for-rust: false # "true" sets CARGO_TARGET_*_LINKER to oxld (experimental)
```

## Building and testing

```console
cargo build --release
cargo test --workspace
```

The end-to-end tests link programs and run them. Tests that need a C/C++
compiler (`cl.exe`) find Visual Studio through `vswhere` and compare every
program's output with the same program linked by the real `link.exe`; they
are skipped when Visual Studio is not installed.

## Layout

- `crates/oxld_coff`: PE/COFF format constants and zero-copy readers for
  objects, archives and import objects (plus a small object builder for tests).
- `crates/oxld`: the linker driver (`oxld.exe`).

New to linkers? [docs/glossary.md](docs/glossary.md) explains the terms used
in the code (RVA, COMDAT, IAT, thunk, CFG, ...).

See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for projects that
informed the design.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

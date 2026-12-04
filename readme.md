# oxld

Oxidize + ld = **oxld**: a fast, `link.exe`-compatible PE/COFF linker written in Rust.

> Status: early. x64 executables and DLLs (C, C++ with exceptions/iostream,
> static or dynamic CRT; Rust binaries, `cdylib`s and proc-macros through
> cargo) link and run. `/DEBUG` writes a PDB with functions, variables,
> line tables, inline sites and merged type information (from `/Z7`
> objects and `/Zi` type server PDBs). LLVM bitcode inputs (`clang-cl -flto`,
> `rustc -Clinker-plugin-lto`) are link-time optimized through LLVM's
> `LTO.dll`. Non-x64 targets are not implemented yet.

## Usage

oxld accepts the same command line as MSVC `link.exe`:

```console
> cl /c /O2 hello.c
> oxld /nologo hello.obj /OUT:hello.exe
> hello.exe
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
> clang-cl /c /O2 -flto a.c b.c
> oxld a.obj b.obj /OUT:app.exe
```

`LTO.dll` is searched for in this order: `/LTOLIBRARY:<path>`, the
`OXLD_LTO_LIBRARY` environment variable, next to `oxld.exe`, Visual Studio's
clang (`%VCINSTALLDIR%Tools\Llvm\x64\bin`), `%ProgramFiles%\LLVM\bin`, then
`PATH`. Bitcode can only be read by an LLVM at least as new as the one that
wrote it. `/OPT:LLDLTO=0..3` (default 2) and `/MLLVM:<option>` work like in
lld-link. MSVC `/GL` objects use a private format and are rejected (LNK1257).

### Supported today

| Area | Supported |
| --- | --- |
| Inputs | COFF objects (incl. `/bigobj`), LLVM bitcode (LTO), static libraries, import libraries (short import format), compiled resources (`.res`, detected by content), `.def` files, `.drectve` directives |
| Symbols | lazy archive loading, COMDAT (any/nodup/associative), weak externals, `/ALTERNATENAME`, `/INCLUDE`, common symbols, `/FAILIFMISMATCH` |
| Output | x64 PE32+ EXE and DLL, exports (`.edata`, forwarders, ordinals) and import libraries (`/IMPLIB`), imports (`.idata` + thunks) and delay-loaded imports (`/DELAYLOAD`), base relocations (ASLR), TLS and load-config directories, sorted `.pdata`, resources (`.rsrc`, identical to link.exe's) and application manifests, `/OPT:REF` removal of unreferenced COMDATs and `/OPT:ICF` folding of identical code and read-only data (both on by default without `/DEBUG`, like link.exe), PDB debug info (symbols, publics, line tables, TPI/IPI type merging, including `/Zi` type servers) |
| Options | `/OUT /ENTRY /NOENTRY /DLL /EXPORT /DEF /IMPLIB /NOIMPLIB /MANIFEST[:EMBED] /MANIFESTUAC /MANIFESTDEPENDENCY /MANIFESTFILE /SUBSYSTEM /MACHINE /BASE /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /LARGEADDRESSAWARE /FIXED /TSAWARE /STACK /HEAP /LIBPATH /DEFAULTLIB /NODEFAULTLIB /INCLUDE /ALTERNATENAME /MERGE /OPT:REF|NOREF|ICF|NOICF|LLDLTO /MLLVM /LTOLIBRARY /DELAYLOAD /DEBUG /PDB /PDBALTPATH /FORCE /VERBOSE /TIME /Brepro`; unknown options warn (`LNK4044`) and are ignored |

## GitHub Action

```yaml
- uses: SARDONYX-sard/oxld@main
  with:
    version: latest      # or a tag such as v0.1.0
    use-for-rust: false  # "true" sets CARGO_TARGET_*_LINKER to oxld (experimental)
```

## Building and testing

```console
> cargo build --release
> cargo test --workspace
```

The end-to-end tests link programs and run them. Tests that need a C/C++
compiler (`cl.exe`) find Visual Studio through `vswhere` and compare every
program's output with the same program linked by the real `link.exe`; they
are skipped when Visual Studio is not installed.

## Layout

- `crates/oxld_coff`: PE/COFF format constants and zero-copy readers for
  objects, archives and import objects (plus a small object builder for tests).
- `crates/oxld`: the linker driver (`oxld.exe`).

See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for projects that
informed the design.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

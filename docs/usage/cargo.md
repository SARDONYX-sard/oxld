# Using oxld with Rust (cargo)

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

## Cross-language LTO with Rust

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

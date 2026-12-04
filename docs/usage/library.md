# Using oxld as a library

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

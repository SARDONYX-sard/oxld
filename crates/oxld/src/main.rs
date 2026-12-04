//! The `oxld` executable: `link.exe`'s command line, diagnostics on stderr.

use std::process::ExitCode;
use std::sync::Arc;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() && std::env::var_os("LINK").is_none() && std::env::var_os("_LINK_").is_none()
    {
        eprintln!("usage: oxld [options] [files] [@commandfile]");
        return ExitCode::SUCCESS;
    }
    match oxld::link(&args, Arc::new(oxld::StderrHandler)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

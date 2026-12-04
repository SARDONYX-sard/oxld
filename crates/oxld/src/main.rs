// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The `oxld` executable: `link.exe`'s command line, diagnostics on stderr.

use std::process::ExitCode;
use std::sync::Arc;

/// Printed for `/?`, `--help` or no arguments.
const HELP: &str = "\
oxld: a link.exe-compatible linker for Windows x64

usage: oxld [options] [files] [@commandfile]

  files         .obj (COFF or LLVM bitcode), .lib, .res, .def
  @commandfile  read more arguments from a response file
  Options are case-insensitive and may start with / or -. The LINK and
  _LINK_ environment variables add arguments; LIB lists library directories.

Output:
  /OUT:file              output path (default: first input + .exe/.dll)
  /DLL                   build a DLL
  /ENTRY:symbol          entry point          /NOENTRY  DLL without one
  /SUBSYSTEM:name[,x.y]  CONSOLE, WINDOWS, ...
  /MACHINE:X64           target machine (only X64 is supported)

Exports and imports:
  /EXPORT:name[=internal][,@ordinal[,NONAME]][,DATA][,PRIVATE]
  /DEF:file              module-definition file
  /IMPLIB:file           import library path  /NOIMPLIB  write none
  /DELAYLOAD:dll         load the DLL on the first call into it

Libraries and symbols:
  /LIBPATH:dir           library search directory
  /DEFAULTLIB:lib        /NODEFAULTLIB[:lib]
  /INCLUDE:symbol        force a symbol to be linked in
  /ALTERNATENAME:a=b     use b if a is not defined
  /MERGE:from=to         merge section from into to
  /FORCE                 write the image despite errors (LNK4088)

Image header:
  /BASE:address  /FIXED  /DYNAMICBASE[:NO]  /HIGHENTROPYVA[:NO]
  /NXCOMPAT[:NO]  /LARGEADDRESSAWARE[:NO]  /TSAWARE[:NO]
  /STACK:reserve[,commit]  /HEAP:reserve[,commit]
  /VERSION:x.y  /OSVERSION:x.y  /RELEASE (checksum)  /CETCOMPAT[:NO]
  /DEPENDENTLOADFLAG:n  /FUNCTIONPADMIN[:n]

Security:
  /GUARD:{CF|NO|LONGJMP|NOLONGJMP|EHCONT|NOEHCONT}  Control Flow Guard

Manifest:
  /MANIFEST[:EMBED[,ID=n]]  /MANIFESTUAC[:...]  /MANIFESTDEPENDENCY:text
  /MANIFESTFILE:file  /MANIFESTINPUT:file

Optimization:
  /OPT:{REF|NOREF|ICF|NOICF}  remove unused code / fold identical code
  /OPT:LLDLTO=n          LTO optimization level (0-3, default 2)
  /MLLVM:option          pass an option to LLVM during LTO
  /LTOLIBRARY:path       LTO.dll to use

Debug info:
  /DEBUG[:FULL|NONE]  /PDB:file  /PDBALTPATH:path
  /MAP[:file]  /MAPINFO:EXPORTS

Diagnostics:
  /VERBOSE  /TIME  /WX[:NO|:nnnn,...]  /IGNORE:nnnn,...  /NOLOGO

Reproducible output:
  /Brepro                timestamp 0 and a content-derived PDB signature

Other link.exe options are accepted and ignored (unknown ones warn LNK4044).
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let no_input = args.is_empty()
        && std::env::var_os("LINK").is_none()
        && std::env::var_os("_LINK_").is_none();
    let help = args.iter().any(|a| {
        matches!(
            a.to_ascii_lowercase().as_str(),
            "/?" | "-?" | "/help" | "-help" | "--help" | "-h"
        )
    });
    if no_input || help {
        print!("{HELP}");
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

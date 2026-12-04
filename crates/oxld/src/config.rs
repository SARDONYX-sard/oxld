//! link.exe options.
//!
//! link.exe options are case-insensitive, start with `/` or `-`, and take a value
//! after `:`. Anything else is an input file.
//!
//! e.g. `link /nologo -out:hello.exe hello.obj kernel32.lib /SUBSYSTEM:CONSOLE`
//!
//! Unknown options produce warning LNK4044 and are ignored, exactly like link.exe,
//! so that existing build scripts keep working while oxld grows.
//!
//! Reference for the option list: <https://learn.microsoft.com/cpp/build/reference/linker-options>

use std::path::PathBuf;

use oxld_coff::consts::{Machine, Subsystem};

use crate::diag::{Diag, WarningsAsErrors};
use crate::error::Lnk;
use crate::error::Result;
use crate::{bail, err};

/// Every option oxld understands, after parsing.
///
/// Each field documents:
/// - **Meaning**: what the option says.
/// - **Action**: what the linker must do because of it (effect on the output file).
/// - **Range**: accepted values and the default.
#[derive(Debug)]
pub struct Config {
    /// Input files (positional arguments) in command-line order.
    ///
    /// - Meaning: files to link. Kind is decided by *content*, not extension:
    ///   `!<arch>\n` => library (`.lib`), import-object signature => single import,
    ///   otherwise a COFF object (`.obj`).
    /// - Action: every object is always linked in; library members only when needed.
    ///   An argument without extension gets `.obj` appended (link.exe rule).
    /// - Range: any number >= 1 (0 => LNK1561 "no input files").
    /// - e.g. `hello.obj util.obj kernel32.lib`.
    pub inputs: Vec<PathBuf>,

    /// `/OUT:filename`
    ///
    /// - Meaning: path of the image to write.
    /// - Action: create/overwrite this file.
    /// - Range: any path. Default: first input's file stem + `.exe` (or `.dll` with `/DLL`).
    /// - e.g. `/OUT:bin\app.exe`; `link a.obj b.obj` => `a.exe`.
    pub out: Option<PathBuf>,

    /// `/ENTRY:symbol`
    ///
    /// - Meaning: the function Windows calls first when the process starts
    ///   (or when a DLL is loaded/unloaded).
    /// - Action: resolve `symbol` (it becomes a root, so its object is pulled in) and
    ///   store its RVA in the optional header field `AddressOfEntryPoint`.
    /// - Range: any symbol name. Default inferred from the subsystem, see
    ///   `Linker::infer_entry_and_subsystem`.
    /// - e.g. `/ENTRY:mainCRTStartup` (the C runtime's startup, which calls `main`).
    ///   With `/ENTRY:main` the CRT is never initialized, so `printf` may crash.
    pub entry: Option<String>,

    /// `/SUBSYSTEM:name[,major[.minor]]`
    ///
    /// - Meaning: which Windows environment runs the program.
    ///   `CONSOLE` => the loader attaches/creates a console window;
    ///   `WINDOWS` => GUI app, no console; `NATIVE` => drivers; `EFI_*` => UEFI.
    /// - Action: written to the optional header field `Subsystem` (u16); also
    ///   decides the default entry point.
    /// - Range: CONSOLE, WINDOWS, NATIVE, POSIX, EFI_APPLICATION,
    ///   EFI_BOOT_SERVICE_DRIVER, EFI_ROM, EFI_RUNTIME_DRIVER, WINDOWSCE,
    ///   BOOT_APPLICATION. Default: CONSOLE if `main`/`wmain` is defined,
    ///   WINDOWS if `WinMain`/`wWinMain` (or `/DLL`).
    /// - e.g. `/SUBSYSTEM:CONSOLE`, `/SUBSYSTEM:WINDOWS,6.02`.
    pub subsystem: Option<Subsystem>,

    /// The optional `,major.minor` part of `/SUBSYSTEM`.
    ///
    /// - Meaning: the minimum Windows version the image requires.
    /// - Action: written to `MajorSubsystemVersion`/`MinorSubsystemVersion` (u16 each).
    ///   The loader refuses to run the image on older Windows.
    /// - Range: each part 0..=65535. Default 6.00 (= Windows Vista) for x64.
    /// - e.g. `,6.02` => (6, 2) = Windows 8; `,10.0` => Windows 10.
    pub subsystem_version: Option<(u16, u16)>,

    /// `/MACHINE:name`
    ///
    /// - Meaning: target CPU.
    /// - Action: written to the COFF header `Machine`; every input must match
    ///   (else LNK1112). Selects relocation semantics and 32/64-bit header format.
    /// - Range: X64 (supported), X86, ARM64, ARM (not yet). Default: taken from the
    ///   first object file.
    /// - e.g. `/MACHINE:X64`.
    pub machine: Option<Machine>,

    /// `/DLL`
    ///
    /// - Meaning: produce a dynamic-link library instead of an executable.
    /// - Action: sets `IMAGE_FILE_DLL`, default base 0x180000000, default entry
    ///   `_DllMainCRTStartup`, and writes an export table plus an import library
    ///   if anything is exported.
    /// - Range: flag. Default off. A `.def` file with `LIBRARY` also implies it.
    pub dll: bool,

    /// `/NOENTRY`
    ///
    /// - Meaning: the DLL has no entry point (a resource-only DLL, or one whose
    ///   code needs no per-process initialization).
    /// - Action: `AddressOfEntryPoint` = 0 and no entry symbol is required.
    /// - Range: flag, only meaningful with `/DLL`. Default off.
    pub no_entry: bool,

    /// `/EXPORT:entryname[=internal][,@ordinal[,NONAME]][,DATA][,PRIVATE]`
    ///
    /// - Meaning: make a function or variable callable from other modules by
    ///   name (and/or by number) through the DLL's export table.
    /// - Action: the internal symbol becomes a root (its object is linked in),
    ///   and gets an entry in `.edata`; see [`crate::exports`].
    /// - Range: any number of times. Also comes from `.def` files (`/DEF`) and
    ///   from `/EXPORT` directives that `__declspec(dllexport)` puts into objects.
    /// - e.g. `/EXPORT:add`, `/EXPORT:plus=add`, `/EXPORT:counter,DATA`.
    pub exports: Vec<crate::exports::ExportSpec>,

    /// `/DEF:filename`
    ///
    /// - Meaning: a module-definition file listing exports (`EXPORTS` section)
    ///   and optionally the DLL name (`LIBRARY`), base, stack and heap sizes.
    /// - Action: read once at startup, see [`crate::exports::parse_def`].
    /// - e.g. `/DEF:mylib.def` (rustc passes one for every `cdylib`/`proc-macro`).
    pub def_file: Option<PathBuf>,

    /// `/IMPLIB:filename`
    ///
    /// - Meaning: where to write the import library: the small `.lib` that
    ///   *other* programs link against to call this DLL's exports.
    /// - Action: written after the image, only if there is at least one export.
    /// - Range: any path. Default: the output path with extension `.lib`.
    /// - e.g. `/OUT:foo.dll` => `foo.lib`.
    pub implib: Option<PathBuf>,

    /// `/NOIMPLIB`: do not write an import library even if there are exports.
    pub no_implib: bool,

    /// `/MANIFEST[:EMBED[,ID=n]|:NO]`
    ///
    /// - Meaning: generate an application manifest, the XML Windows reads to
    ///   decide e.g. whether the program needs admin rights (UAC) and which
    ///   version of shared side-by-side DLLs (Common Controls) to load.
    /// - Action: `EMBED` => stored as resource type 24 (RT_MANIFEST) in `.rsrc`;
    ///   plain `/MANIFEST` => written next to the output as `<out>.manifest`.
    /// - Range: default `NO` (no manifest; link.exe does the same when the
    ///   option is absent). MSBuild passes `/MANIFEST /MANIFEST:EMBED`.
    pub manifest: ManifestMode,
    /// `ID=n` of `/MANIFEST:EMBED`: the resource name. Default 1 (EXE) / 2 (DLL).
    pub manifest_id: Option<u16>,
    /// `/MANIFESTUAC[:NO|:"level=... uiAccess=..."]`
    ///
    /// - Meaning: the UAC execution level written into the manifest.
    /// - Range: `None` with `:NO` (no `<trustInfo>`); otherwise (level,
    ///   uiAccess) as quoted XML attribute values. Default
    ///   (`'asInvoker'`, `'false'`) = run with the caller's rights.
    /// - e.g. `/MANIFESTUAC:"level='requireAdministrator' uiAccess='false'"`.
    pub manifest_uac: Option<(String, String)>,
    /// `/MANIFESTDEPENDENCY:attrs`: adds `<dependency>` with an
    /// `<assemblyIdentity attrs />`, e.g. Common Controls v6:
    /// `type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' ...`.
    /// Also comes from `#pragma comment(linker, "/manifestdependency:...")`.
    pub manifest_dependencies: Vec<String>,
    /// `/MANIFESTFILE:path`: side-by-side manifest path. Default `<out>.manifest`.
    pub manifest_file: Option<PathBuf>,
    /// `/MANIFESTINPUT:path`: manifests to merge in (not supported yet: warns).
    pub manifest_inputs: Vec<PathBuf>,

    /// `/BASE:address`
    ///
    /// - Meaning: preferred virtual address to load the image at.
    /// - Action: written to `ImageBase`. All absolute addresses (e.g. a pointer in
    ///   `.data`) are computed as if loaded there; if Windows loads it elsewhere
    ///   (ASLR) it patches them using the base relocation table `.reloc`.
    /// - Range: multiple of 64 KiB (0x10000). Default 0x1_4000_0000 (EXE) /
    ///   0x1_8000_0000 (DLL) on x64.
    /// - e.g. `/BASE:0x10000000`.
    pub image_base: Option<u64>,

    /// `/DYNAMICBASE[:NO]`
    ///
    /// - Meaning: opt in to ASLR (Address Space Layout Randomization): Windows
    ///   loads the image at a random address to make exploits harder.
    /// - Action: sets `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`; requires `.reloc`.
    /// - Range: on/off. Default on (off with `/FIXED`).
    pub dynamic_base: bool,

    /// `/HIGHENTROPYVA[:NO]`
    ///
    /// - Meaning: ASLR may use the full 64-bit address space (more randomness).
    /// - Action: sets `IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA` (only meaningful
    ///   with `/DYNAMICBASE` and `/LARGEADDRESSAWARE`).
    /// - Range: on/off. Default on for 64-bit images.
    pub high_entropy_va: bool,

    /// `/NXCOMPAT[:NO]`
    ///
    /// - Meaning: the program works with DEP (Data Execution Prevention):
    ///   data pages are not executable.
    /// - Action: sets `IMAGE_DLLCHARACTERISTICS_NX_COMPAT`.
    /// - Range: on/off. Default on.
    pub nx_compat: bool,

    /// `/LARGEADDRESSAWARE[:NO]`
    ///
    /// - Meaning: the program can handle addresses >= 2 GiB.
    /// - Action: sets `IMAGE_FILE_LARGE_ADDRESS_AWARE` in the COFF header.
    /// - Range: on/off. Default (`None`) = on for 64-bit targets.
    pub large_address_aware: Option<bool>,

    /// `/FIXED[:NO]`
    ///
    /// - Meaning: the image can only be loaded at `ImageBase`.
    /// - Action: no `.reloc` section, sets `IMAGE_FILE_RELOCS_STRIPPED`, disables
    ///   `/DYNAMICBASE`. Smaller file, but loading fails if the address is taken.
    /// - Range: on/off. Default off.
    pub fixed: bool,

    /// `/TSAWARE[:NO]`
    ///
    /// - Meaning: the app is aware of Terminal Server (Remote Desktop) sessions.
    /// - Action: sets `IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE` (EXE only).
    /// - Range: on/off. Default on for EXEs, ignored for DLLs.
    pub ts_aware: bool,

    /// `/STACK:reserve[,commit]`
    ///
    /// - Meaning: main thread stack size. *Reserve* = address space set aside;
    ///   *commit* = memory actually backed at start.
    /// - Action: written to `SizeOfStackReserve`/`SizeOfStackCommit` (u64 on x64).
    /// - Range: bytes, decimal or `0x` hex; commit <= reserve.
    ///   Default reserve 1 MiB (0x100000), commit 4 KiB (0x1000).
    /// - e.g. `/STACK:0x800000` => 8 MiB stack (deep recursion).
    pub stack: (u64, u64),

    /// `/HEAP:reserve[,commit]`
    ///
    /// - Meaning/Action: like `/STACK` but for the default process heap
    ///   (`SizeOfHeapReserve`/`SizeOfHeapCommit`).
    /// - Range: same as `/STACK`. Default 1 MiB / 4 KiB.
    pub heap: (u64, u64),

    /// `/LIBPATH:dir` (repeatable)
    ///
    /// - Meaning: extra directories to search for libraries.
    /// - Action: library lookup order = as given (current directory) =>
    ///   each `/LIBPATH` in order => each directory in the `LIB` environment variable.
    /// - Range: any directories. Default none.
    /// - e.g. `/LIBPATH:C:\mylibs` then `foo.lib` finds `C:\mylibs\foo.lib`.
    pub libpaths: Vec<PathBuf>,

    /// `/DEFAULTLIB:lib` (repeatable)
    ///
    /// - Meaning: a library to search *after* the explicitly given inputs, only
    ///   for still-undefined symbols. Usually comes from objects' `.drectve`
    ///   (see [`Directives`]), e.g. `cl /MT` requests `LIBCMT`.
    /// - Action: added once (duplicates ignored) unless excluded by `/NODEFAULTLIB`.
    /// - Range: library name with or without `.lib`.
    pub default_libs: Vec<String>,

    /// `/NODEFAULTLIB` (no value)
    ///
    /// - Meaning: ignore *all* default libraries.
    /// - Action: every `/DEFAULTLIB` (command line or `.drectve`) is skipped.
    ///   Needed to build programs without the C runtime.
    /// - Range: flag. Default off.
    pub no_default_libs_all: bool,

    /// `/NODEFAULTLIB:lib` (repeatable)
    ///
    /// - Meaning: ignore just this default library.
    /// - Action: matching is by file name, case-insensitive, `.lib` optional
    ///   (normalized with [`normalize_lib_name`]).
    /// - e.g. `/NODEFAULTLIB:libcmt` to use `msvcrt.lib` instead.
    pub no_default_libs: Vec<String>,

    /// `/INCLUDE:symbol` (repeatable)
    ///
    /// - Meaning: treat `symbol` as referenced even if no code uses it.
    /// - Action: the symbol becomes a root: its library member is loaded and it
    ///   must be defined (else LNK2001).
    /// - e.g. `/INCLUDE:_tls_used` forces the TLS directory to exist.
    pub includes: Vec<String>,

    /// `/DELAYLOAD:dll` (repeatable), lowercased
    ///
    /// - Meaning: load `dll` on the first call into it instead of at startup
    ///   (see [`crate::delayimp`]).
    /// - Action: its imports go to the delay import tables, and
    ///   `__delayLoadHelper2` (from `delayimp.lib`) becomes required.
    /// - e.g. `/DELAYLOAD:user32.dll delayimp.lib`.
    pub delay_loads: Vec<String>,

    /// `/ALTERNATENAME:from=to` (repeatable)
    ///
    /// - Meaning: "if nothing defines `from`, use `to` instead".
    /// - Action: sets an alias on `from`, followed only if `from` stays undefined.
    /// - e.g. the CRT uses `/ALTERNATENAME:__scrt_...=__scrt_..._default` hooks.
    pub alternate_names: Vec<(String, String)>,

    /// `/MERGE:from=to` (repeatable)
    ///
    /// - Meaning: put output section `from` into output section `to`.
    /// - Action: applied after the `$` suffix is stripped; chains are followed.
    ///   Built-in defaults (from link.exe/lld): `.idata`, `.didat`, `.edata`,
    ///   `.xdata`, `.00cfg` => `.rdata`; `.bss` => `.data`.
    /// - e.g. `/MERGE:.CRT=.rdata`.
    pub merges: Vec<(String, String)>,

    /// `/FORCE`
    ///
    /// - Meaning: write the image even if symbols are undefined or duplicated.
    /// - Action: those errors become warnings (undefined references resolve to 0).
    /// - Range: flag. Default off. Dangerous: the program may crash.
    pub force: bool,

    /// `/VERBOSE`: print which libraries are searched and which members are loaded.
    pub verbose: bool,

    /// `/TIME`: print how long each linker phase took (oxld-specific output format).
    pub time: bool,

    /// `/Brepro`
    ///
    /// - Meaning: make the output byte-for-byte reproducible.
    /// - Action: `TimeDateStamp` = 0 instead of the current time.
    pub brepro: bool,

    /// `/DEBUG[:FULL|:FASTLINK|:NONE]`
    ///
    /// - Meaning: produce debug info (a `.pdb` file).
    /// - Action: writes a PDB next to the image (see [`Config::pdb`]) and a
    ///   debug directory in the image pointing at it; also changes the `/OPT`
    ///   default (see [`Config::opt_ref`]), like link.exe.
    /// - Range: flag. Default off. `/DEBUG:NONE` turns it off again.
    pub debug: bool,

    /// `/PDB:filename`
    ///
    /// - Meaning: where to write the PDB.
    /// - Range: a path. Default: the output path with extension `.pdb`,
    ///   e.g. `app.exe` -> `app.pdb`. Only used with `/DEBUG`.
    pub pdb: Option<PathBuf>,

    /// `/PDBALTPATH:path`
    ///
    /// - Meaning: the PDB path recorded *in the image* (debuggers search for
    ///   it there), instead of the real absolute path. Hides build machine paths.
    /// - Range: a string; `%_PDB%` expands to the PDB file name (no directory)
    ///   and `%_EXT%` to the output's extension. e.g. `/PDBALTPATH:%_PDB%`
    ///   records just `app.pdb`.
    pub pdb_alt_path: Option<String>,

    /// `/OPT:REF` / `/OPT:NOREF` (explicit choice; `None` = not given)
    ///
    /// - Meaning: remove functions and data that nothing references.
    /// - Action: COMDAT sections (each inline function / `/Gy` function gets
    ///   one) are kept only if reachable through relocations from a root
    ///   (entry point, `/INCLUDE`, every non-COMDAT section).
    /// - Range: default is REF, unless `/DEBUG` is given (then NOREF).
    /// - e.g. an unused `std::vector<int>::push_back` instantiation is dropped.
    pub opt_ref: Option<bool>,

    /// `/OPT:ICF[=iterations]` / `/OPT:NOICF` (explicit choice; `None` = not given)
    ///
    /// - Meaning: identical COMDAT folding: keep one copy of functions and
    ///   read-only data that are byte-for-byte identical (see [`crate::icf`]).
    /// - Range: default is ICF, unless `/DEBUG` is given (then NOICF), like
    ///   link.exe. The iteration count is accepted and ignored (oxld always
    ///   iterates to a fixed point).
    /// - e.g. `Vec<u32>::len` and `Vec<i32>::len` share one function body.
    pub opt_icf: Option<bool>,

    /// `/OPT:LLDLTO=N` (lld-link spelling, accepted for compatibility)
    ///
    /// - Meaning: optimization level of link-time code generation for LLVM
    ///   bitcode inputs (see [`crate::lto`]).
    /// - Range: 0..=3. Default 2 (like lld-link).
    /// - e.g. `/OPT:LLDLTO=3`.
    pub lto_opt_level: u8,

    /// `/MLLVM:option` (lld-link spelling)
    ///
    /// - Meaning: an option for LLVM's code generator, used during LTO.
    /// - e.g. `/MLLVM:-enable-machine-outliner`.
    pub mllvm: Vec<String>,

    /// `/LTOLIBRARY:path` (oxld extension; also the `OXLD_LTO_LIBRARY`
    /// environment variable)
    ///
    /// - Meaning: which `LTO.dll` (LLVM's libLTO) compiles LLVM bitcode inputs.
    /// - Range: a path. Default: searched, see [`crate::lto::LibLto::load`].
    /// - e.g. `/LTOLIBRARY:C:\Program Files\LLVM\bin\LTO.dll`.
    pub lto_library: Option<PathBuf>,

    /// `/VERSION:major[.minor]`
    ///
    /// - Meaning: the image's own version, for the program's use.
    /// - Action: written to `MajorImageVersion`/`MinorImageVersion` (u16 each).
    /// - Range: 0..=65535 each. Default 0.0.
    /// - e.g. `/VERSION:3.7` => 3.7 (dumpbin shows `3.07`).
    pub version: (u16, u16),

    /// `/OSVERSION:major[.minor]`
    ///
    /// - Meaning: the oldest Windows the image is meant for (informational;
    ///   the loader checks the subsystem version instead).
    /// - Action: written to `MajorOperatingSystemVersion`/`Minor...`.
    /// - Range: 0..=65535 each. Default 6.0, like link.exe for x64.
    pub os_version: (u16, u16),

    /// `/DEPENDENTLOADFLAG:flags`
    ///
    /// - Meaning: default `LOAD_LIBRARY_SEARCH_*` flags the loader uses for
    ///   this image's static imports. e.g. 0x800 = only System32, which
    ///   blocks DLL planting next to the program.
    /// - Action: written to `DependentLoadFlags` of the load config
    ///   structure (`_load_config_used`), if the image has one.
    /// - Range: u16. Default: not set (the CRT's value, normally 0).
    pub dependent_load_flag: Option<u16>,

    /// `/CETCOMPAT[:NO]`
    ///
    /// - Meaning: the image works with CET shadow stacks (hardware-checked
    ///   return addresses), so Windows may enforce them.
    /// - Action: adds an "extended DLL characteristics" debug directory
    ///   entry with `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT`.
    /// - Range: flag. Default off.
    pub cet_compat: bool,

    /// `/MAP[:filename]`
    ///
    /// - Meaning: write a map file: the address and origin (object or
    ///   library member) of every section piece and symbol (see [`crate::map`]).
    /// - Action: written after the image.
    /// - Range: path. Default without a name: the output path with `.map`.
    /// - e.g. `/MAP` => `app.map` next to `app.exe`.
    pub map: Option<PathBuf>,

    /// `/MAPINFO:EXPORTS`
    ///
    /// - Meaning: also list the exports (ordinal and name) in the map file.
    pub map_exports: bool,

    /// `/GUARD:{CF|NO|LONGJMP|NOLONGJMP|EHCONT|NOEHCONT}[,...]`
    ///
    /// - Meaning: Control Flow Guard (CFG). Windows then checks every indirect
    ///   call (e.g. through a function pointer or a C++ vtable) against a table
    ///   of valid targets, so an attacker who overwrites a pointer cannot jump
    ///   into the middle of a function.
    /// - Action: builds the target tables (see [`crate::guard`]), points the
    ///   `__guard_*` symbols of the load config structure at them, and sets
    ///   `IMAGE_DLLCHARACTERISTICS_GUARD_CF`.
    /// - Range: comma-separated list. `CF` also enables `LONGJMP` (the
    ///   `setjmp` return addresses `longjmp` may jump to); `EHCONT` (valid
    ///   C++ exception continuation addresses) is separate. Default `NO`.
    /// - e.g. `cl /guard:cf app.c /link /GUARD:CF`.
    pub guard: Guard,

    /// `/RELEASE`
    ///
    /// - Meaning: mark a release build.
    /// - Action: writes the PE checksum into the optional header (required
    ///   for drivers; otherwise 0).
    pub release: bool,

    /// `/FUNCTIONPADMIN[:size]`
    ///
    /// - Meaning: reserve room before each function so it can be hot-patched
    ///   (redirected with a jump while the program runs).
    /// - Action: `size` bytes of `int3` (0xCC) before every function in its
    ///   own COMDAT (compiled with `/Gy`).
    /// - Range: bytes; without a size, 6 on x64 like link.exe. Default 0.
    pub function_pad_min: u32,

    /// Where warnings and messages go (see [`crate::DiagnosticHandler`]).
    pub(crate) diag: Diag,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            inputs: Vec::new(),
            out: None,
            entry: None,
            subsystem: None,
            subsystem_version: None,
            machine: None,
            dll: false,
            no_entry: false,
            exports: Vec::new(),
            def_file: None,
            implib: None,
            no_implib: false,
            manifest: ManifestMode::No,
            manifest_id: None,
            manifest_uac: Some(("'asInvoker'".into(), "'false'".into())),
            manifest_dependencies: Vec::new(),
            manifest_file: None,
            manifest_inputs: Vec::new(),
            image_base: None,
            dynamic_base: true,
            high_entropy_va: true,
            nx_compat: true,
            large_address_aware: None,
            fixed: false,
            ts_aware: true,
            stack: (0x10_0000, 0x1000),
            heap: (0x10_0000, 0x1000),
            libpaths: Vec::new(),
            default_libs: Vec::new(),
            no_default_libs_all: false,
            no_default_libs: Vec::new(),
            includes: Vec::new(),
            delay_loads: Vec::new(),
            alternate_names: Vec::new(),
            merges: Vec::new(),
            force: false,
            verbose: false,
            time: false,
            brepro: false,
            debug: false,
            pdb: None,
            pdb_alt_path: None,
            opt_ref: None,
            opt_icf: None,
            lto_opt_level: 2,
            mllvm: Vec::new(),
            lto_library: None,
            version: (0, 0),
            os_version: (6, 0),
            dependent_load_flag: None,
            cet_compat: false,
            guard: Guard::default(),
            map: None,
            map_exports: false,
            release: false,
            function_pad_min: 0,
            diag: Diag::default(),
        }
    }
}

/// Splits `/name:value` into `("name" lowercased, Some("value"))`.
///
/// e.g. `-OUT:C:\x\a.exe` => `("out", Some("C:\x\a.exe"))` (split at the *first* colon only);
/// `/nologo` => `("nologo", None)`. Returns `None` if `arg` is not an option.
pub fn split_option(arg: &str) -> Option<(String, Option<&str>)> {
    let body = arg.strip_prefix(['/', '-'])?;
    if body.is_empty() {
        return None;
    }
    Some(match body.split_once(':') {
        Some((name, value)) => (name.to_ascii_lowercase(), Some(value)),
        None => (body.to_ascii_lowercase(), None),
    })
}

/// Normalizes a library name for comparisons: lowercase, file name only, `.lib` appended.
///
/// e.g. `"LIBCMT"`, `"libcmt.lib"`, `"C:\\x\\LibCmt.Lib"` => `"libcmt.lib"`.
pub fn normalize_lib_name(name: &str) -> String {
    let file = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    if file.contains('.') {
        file
    } else {
        file + ".lib"
    }
}

/// Parses an integer in link.exe syntax: decimal or `0x` hex.
///
/// e.g. `"0x140000000"` => 0x140000000, `"1048576"` => 1048576.
pub fn parse_int(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Parses `reserve[,commit]`.
pub(crate) fn parse_size_pair(opt: &str, v: &str, default_commit: u64) -> Result<(u64, u64)> {
    let mut it = v.split(',');
    let reserve = it.next().and_then(parse_int);
    let commit = it.next().map(parse_int).unwrap_or(Some(default_commit));
    match (reserve, commit) {
        (Some(r), Some(c)) => Ok((r, c)),
        _ => bail!(
            "LINK",
            Lnk::InvalidNumber,
            "invalid number specified with option '/{opt}:{v}'"
        ),
    }
}

/// Parses `/SUBSYSTEM:name[,major[.minor]]`.
fn parse_subsystem(v: &str) -> Result<(Subsystem, Option<(u16, u16)>)> {
    let (name, ver) = match v.split_once(',') {
        Some((n, ver)) => (n, Some(ver)),
        None => (v, None),
    };
    let sub = match name.to_ascii_lowercase().as_str() {
        "console" => Subsystem::WindowsCui,
        "windows" => Subsystem::WindowsGui,
        "native" => Subsystem::Native,
        "posix" => Subsystem::Posix,
        "efi_application" => Subsystem::EfiApplication,
        "efi_boot_service_driver" => Subsystem::EfiBootServiceDriver,
        "efi_rom" => Subsystem::EfiRom,
        "efi_runtime_driver" => Subsystem::EfiRuntimeDriver,
        "windowsce" => Subsystem::WindowsCeGui,
        "boot_application" => Subsystem::BootApplication,
        _ => bail!(
            "LINK",
            Lnk::IncompatibleWithMachine,
            "'/SUBSYSTEM:{v}' not compatible with '/MACHINE:X64'"
        ),
    };
    let ver = match ver {
        None => None,
        Some(ver) => {
            let (maj, min) = ver.split_once('.').unwrap_or((ver, "0"));
            match (maj.parse(), min.parse()) {
                (Ok(a), Ok(b)) => Some((a, b)),
                _ => bail!(
                    "LINK",
                    Lnk::InvalidNumber,
                    "invalid subsystem version '{ver}'"
                ),
            }
        }
    };
    Ok((sub, ver))
}

/// Parses `major[.minor]` (decimal, each 0..=65535) for `/VERSION` and `/OSVERSION`.
///
/// e.g. `"3.7"` => (3, 7); `"10"` => (10, 0).
fn parse_version(opt: &str, v: &str) -> Result<(u16, u16)> {
    let bad = || {
        err!(
            "LINK",
            Lnk::OptionSyntax,
            "syntax error in option '{opt}:{v}'"
        )
    };
    let (major, minor) = v.split_once('.').unwrap_or((v, "0"));
    Ok((
        major.parse().map_err(|_| bad())?,
        minor.parse().map_err(|_| bad())?,
    ))
}

/// Parses a comma-separated list of warning numbers (`/IGNORE`, `/WX`).
///
/// e.g. `"4044,4099"` => [4044, 4099]; `"LNK4044"` is accepted too.
fn parse_codes(opt: &str, v: &str) -> Result<Vec<u32>> {
    v.split(',')
        .map(|c| {
            let c = c.trim();
            let digits = c
                .get(..3)
                .filter(|p| p.eq_ignore_ascii_case("lnk"))
                .map_or(c, |_| &c[3..]);
            digits.parse().map_err(|_| {
                err!(
                    "LINK",
                    Lnk::OptionSyntax,
                    "syntax error in option '{opt}:{v}'"
                )
            })
        })
        .collect()
}

/// Parses `a=b` (used by `/ALTERNATENAME` and `/MERGE`).
fn parse_pair(opt: &str, v: &str) -> Result<(String, String)> {
    match v.split_once('=') {
        Some((a, b)) if !a.is_empty() && !b.is_empty() => Ok((a.to_string(), b.to_string())),
        _ => bail!(
            "LINK",
            Lnk::OptionSyntax,
            "syntax error in option '{opt}:{v}'"
        ),
    }
}

/// Kind of application manifest to produce, see [`Config::manifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestMode {
    No,
    SideBySide,
    Embed,
}

/// Parses the value of `/MANIFEST:`: `EMBED[,ID=n]` or `NO`.
fn parse_manifest(v: &str) -> Result<(ManifestMode, Option<u16>)> {
    let bad = || {
        err!(
            "LINK",
            Lnk::OptionSyntax,
            "syntax error in option 'MANIFEST:{v}'"
        )
    };
    if v.eq_ignore_ascii_case("no") {
        return Ok((ManifestMode::No, None));
    }
    let (kind, rest) = v.split_once(',').unwrap_or((v, ""));
    if !kind.eq_ignore_ascii_case("embed") {
        return Err(bad());
    }
    if rest.is_empty() {
        return Ok((ManifestMode::Embed, None));
    }
    let id = rest
        .get(..3)
        .filter(|p| p.eq_ignore_ascii_case("id="))
        .and_then(|_| parse_int(&rest[3..]))
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(bad)?;
    Ok((ManifestMode::Embed, Some(id)))
}

/// Parses the value of `/MANIFESTUAC:` (`NO`, or `level=X uiAccess=Y` in any
/// order). Values are kept as XML attribute text: `asInvoker` gets quoted to
/// `'asInvoker'`; already quoted values are kept as written.
fn parse_manifest_uac(v: &str) -> Result<Option<(String, String)>> {
    if v.eq_ignore_ascii_case("no") {
        return Ok(None);
    }
    let quote = |s: &str| {
        if s.starts_with(['\'', '"']) {
            s.to_string()
        } else {
            format!("'{s}'")
        }
    };
    let (mut level, mut ui) = ("'asInvoker'".to_string(), "'false'".to_string());
    for part in v.split_whitespace() {
        let (k, val) = part.split_once('=').ok_or_else(|| {
            err!(
                "LINK",
                Lnk::OptionSyntax,
                "syntax error in option 'MANIFESTUAC:{v}'"
            )
        })?;
        match k.to_ascii_lowercase().as_str() {
            "level" => level = quote(val),
            "uiaccess" => ui = quote(val),
            _ => bail!(
                "LINK",
                Lnk::OptionSyntax,
                "syntax error in option 'MANIFESTUAC:{v}'"
            ),
        }
    }
    Ok(Some((level, ui)))
}

/// Parses a `[:NO]` suffix. e.g. `/DYNAMICBASE` => true, `/DYNAMICBASE:NO` => false.
fn yes_no(v: Option<&str>) -> bool {
    !v.is_some_and(|v| v.eq_ignore_ascii_case("no"))
}

impl Config {
    /// Parses the fully expanded command line (see [`crate::cmdline::expand_args`]).
    pub(crate) fn parse(args: &[String], diag: Diag) -> Result<Self> {
        let mut c = Self {
            diag,
            ..Self::default()
        };
        let mut wx = WarningsAsErrors::No;
        let mut ignore = Vec::new();
        for arg in args {
            let Some((name, value)) = split_option(arg) else {
                // link.exe treats a `.def` input like `/DEF:`.
                let p = PathBuf::from(arg);
                if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("def")) {
                    c.def_file = Some(p);
                } else {
                    c.inputs.push(p);
                }
                continue;
            };
            // Helper: the option requires a value.
            let req = || -> Result<&str> {
                match value {
                    Some(v) if !v.is_empty() => Ok(v),
                    _ => bail!("LINK", Lnk::OptionSyntax, "syntax error in option '{name}'"),
                }
            };
            match name.as_str() {
                "out" => c.out = Some(PathBuf::from(req()?)),
                "mllvm" => c.mllvm.push(req()?.to_string()),
                "version" => c.version = parse_version("/VERSION", req()?)?,
                "osversion" => c.os_version = parse_version("/OSVERSION", req()?)?,
                "dependentloadflag" => {
                    let v = req()?;
                    c.dependent_load_flag = Some(
                        parse_int(v)
                            .and_then(|n| u16::try_from(n).ok())
                            .ok_or_else(|| {
                                err!("LINK", Lnk::OptionSyntax, "syntax error in option 'DEPENDENTLOADFLAG:{v}'")
                            })?,
                    );
                }
                "cetcompat" => c.cet_compat = !value.is_some_and(|v| v.eq_ignore_ascii_case("no")),
                "guard" => c.guard.parse(req()?)?,
                // An empty path stands for "the output name with `.map`",
                // which is only known after parsing (see `lib.rs`).
                "map" => c.map = Some(PathBuf::from(value.unwrap_or_default())),
                "mapinfo" => {
                    let v = req()?;
                    if v.eq_ignore_ascii_case("exports") {
                        c.map_exports = true;
                    } else {
                        c.diag.warn(
                            "LINK",
                            Lnk::InvalidValueIgnored,
                            format_args!("invalid value '{v}', must be 'EXPORTS'; option ignored"),
                        );
                    }
                }
                "release" => c.release = true,
                "functionpadmin" => {
                    c.function_pad_min = match value {
                        None | Some("") => 6,
                        Some(v) => parse_int(v)
                            .and_then(|n| u32::try_from(n).ok())
                            .ok_or_else(|| {
                                err!("LINK", Lnk::OptionSyntax, "syntax error in option 'FUNCTIONPADMIN:{v}'")
                            })?,
                    }
                }
                // `/WX`, `/WX:NO`, `/WX:4044,4099`.
                "wx" => {
                    wx = match value {
                        None | Some("") => WarningsAsErrors::All,
                        Some(v) if v.eq_ignore_ascii_case("no") => WarningsAsErrors::No,
                        Some(v) => WarningsAsErrors::Only(parse_codes("/WX", v)?),
                    }
                }
                "ignore" => ignore.extend(parse_codes("/IGNORE", req()?)?),
                "ltolibrary" => c.lto_library = Some(PathBuf::from(req()?)),
                "entry" => c.entry = Some(req()?.to_string()),
                "subsystem" => {
                    let (s, v) = parse_subsystem(req()?)?;
                    c.subsystem = Some(s);
                    c.subsystem_version = v.or(c.subsystem_version);
                }
                "machine" => {
                    let v = req()?;
                    match v.to_ascii_lowercase().as_str() {
                        "x64" | "amd64" => c.machine = Some(Machine::Amd64),
                        "x86" | "i386" => c.machine = Some(Machine::I386),
                        "arm64" => c.machine = Some(Machine::Arm64),
                        "arm" => c.machine = Some(Machine::ArmNt),
                        // Like link.exe: a warning, and the machine comes from the inputs.
                        _ => c.diag.warn(
                            "LINK",
                            Lnk::InvalidValueIgnored,
                            format_args!("invalid value '{v}', must be 'ARM, ARM64, X64, or X86'; option ignored"),
                        ),
                    }
                }
                "dll" => c.dll = true,
                "noentry" => c.no_entry = true,
                "export" => c.exports.push(crate::exports::ExportSpec::parse(req()?)?),
                "def" => c.def_file = Some(PathBuf::from(req()?)),
                "implib" => c.implib = Some(PathBuf::from(req()?)),
                "pdb" => c.pdb = Some(PathBuf::from(req()?)),
                "pdbaltpath" => c.pdb_alt_path = Some(req()?.to_string()),
                "noimplib" => c.no_implib = true,
                "manifest" => match value {
                    None => {
                        if c.manifest == ManifestMode::No {
                            c.manifest = ManifestMode::SideBySide;
                        }
                    }
                    Some(v) => (c.manifest, c.manifest_id) = parse_manifest(v)?,
                },
                "manifestuac" => c.manifest_uac = parse_manifest_uac(value.unwrap_or(""))?,
                "manifestdependency" => c.manifest_dependencies.push(req()?.to_string()),
                "manifestfile" => c.manifest_file = Some(PathBuf::from(req()?)),
                "manifestinput" => c.manifest_inputs.push(PathBuf::from(req()?)),
                "base" => match parse_int(req()?) {
                    Some(b) => c.image_base = Some(b),
                    None => bail!("LINK", Lnk::InvalidNumber, "invalid number specified with option '/BASE'"),
                },
                "dynamicbase" => c.dynamic_base = yes_no(value),
                "highentropyva" => c.high_entropy_va = yes_no(value),
                "nxcompat" => c.nx_compat = yes_no(value),
                "largeaddressaware" => c.large_address_aware = Some(yes_no(value)),
                "fixed" => c.fixed = yes_no(value),
                "tsaware" => c.ts_aware = yes_no(value),
                "stack" => c.stack = parse_size_pair("STACK", req()?, 0x1000)?,
                "heap" => c.heap = parse_size_pair("HEAP", req()?, 0x1000)?,
                "libpath" => c.libpaths.push(PathBuf::from(req()?)),
                "defaultlib" => c.default_libs.push(req()?.to_string()),
                "nodefaultlib" => match value {
                    Some(v) => c.no_default_libs.push(normalize_lib_name(v)),
                    None => c.no_default_libs_all = true,
                },
                "include" => c.includes.push(req()?.to_string()),
                "delayload" => {
                    let dll = req()?.to_ascii_lowercase();
                    if c.delay_loads.is_empty() {
                        c.includes.push(crate::delayimp::HELPER.to_string());
                    }
                    if !c.delay_loads.contains(&dll) {
                        c.delay_loads.push(dll);
                    }
                }
                "alternatename" => c
                    .alternate_names
                    .push(parse_pair("/ALTERNATENAME", req()?)?),
                "merge" => c.merges.push(parse_pair("/MERGE", req()?)?),
                "force" => c.force = true,
                "verbose" => c.verbose = true,
                "time" | "time+" => c.time = true,
                "brepro" => c.brepro = true,
                // Accepted and intentionally ignored (no effect on a basic link yet).
                "nologo"
                // `/DELAY:UNLOAD|NOBIND`: oxld writes neither the unload
                // nor the bound IAT copy (NOBIND is the effective default).
                | "delay"
                | "incremental"
                | "errorreport"
                | "allowisolation"
                | "tlbid"
                | "ltcg"
                | "debugtype"
                | "natvis"
                | "profile"
                | "nocoffgrpinfo"
                | "emittoolversioninfo"
                | "pdbcompress"
                | "sourcelink"
                | "inferasanlibs"
                | "throwingnew"
                | "editandcontinue"
                | "pdbstripped" => {}
                "debug" => c.debug = value.is_none_or(|v| !v.eq_ignore_ascii_case("none")),
                // `/OPT:REF,ICF=2,LBR`: a comma-separated list. LBR (ARM branch
                // islands) is accepted and ignored (x64 only).
                "opt" => {
                    for o in req()?.split(',') {
                        let o = o.trim().to_ascii_lowercase();
                        match o.split('=').next().unwrap_or("") {
                            "ref" => c.opt_ref = Some(true),
                            "noref" => c.opt_ref = Some(false),
                            "icf" => c.opt_icf = Some(true),
                            "noicf" => c.opt_icf = Some(false),
                            "lbr" | "nolbr" => {}
                            "lldlto" => {
                                c.lto_opt_level = o
                                    .split_once('=')
                                    .and_then(|(_, n)| n.parse::<u8>().ok())
                                    .filter(|&n| n <= 3)
                                    .ok_or_else(|| {
                                        err!("LINK", Lnk::OptionSyntax, "syntax error in option '/OPT:{o}'")
                                    })?;
                            }
                            _ => c.diag.warn(
                                "LINK",
                                Lnk::UnrecognizedOption,
                                format!("unrecognized option '/OPT:{o}'; ignored"),
                            ),
                        }
                    }
                }
                _ => c.diag.warn(
                    "LINK",
                    Lnk::UnrecognizedOption,
                    format!("unrecognized option '{arg}'; ignored"),
                ),
            }
        }
        c.diag.set_policy(ignore, wx);
        Ok(c)
    }

    /// Whether `/OPT:REF` garbage collection runs (explicit choice, else `!debug`).
    pub fn gc_sections(&self) -> bool {
        self.opt_ref.unwrap_or(!self.debug)
    }

    /// Whether `/OPT:ICF` folding runs (explicit choice, else `!debug`).
    pub fn icf(&self) -> bool {
        self.opt_icf.unwrap_or(!self.debug)
    }

    /// Whether `lib` (any spelling) was excluded with `/NODEFAULTLIB`.
    pub fn is_default_lib_excluded(&self, lib: &str) -> bool {
        self.no_default_libs_all || self.no_default_libs.contains(&normalize_lib_name(lib))
    }
}

/// Effects of one object file's `.drectve` section.
///
/// Compilers embed linker options in objects. e.g. `cl /MT` puts
/// `/DEFAULTLIB:"LIBCMT" /DEFAULTLIB:"OLDNAMES"` into every `.obj`, which is why
/// you never have to type `libcmt.lib` yourself.
#[derive(Debug, Default)]
pub struct Directives {
    pub default_libs: Vec<String>,
    pub no_default_libs: Vec<String>,
    pub includes: Vec<String>,
    pub alternate_names: Vec<(String, String)>,
    pub merges: Vec<(String, String)>,
    /// `/FAILIFMISMATCH:key=value` — every object must agree on `value` for `key`.
    /// e.g. `_MSC_VER=1900`, `RuntimeLibrary=MT_StaticRelease` (prevents mixing /MT and /MD objects).
    pub fail_if_mismatch: Vec<(String, String)>,
    /// `/EXPORT:...` from `__declspec(dllexport)`. e.g. `/EXPORT:?f@@YAXXZ`.
    pub exports: Vec<crate::exports::ExportSpec>,
    /// `/MANIFESTDEPENDENCY:...` from `#pragma comment(linker, ...)`.
    pub manifest_dependencies: Vec<String>,
}

impl Directives {
    /// Parses the text of a `.drectve` section.
    ///
    /// e.g. `   /DEFAULTLIB:"LIBCMT" /DEFAULTLIB:"OLDNAMES" /FAILIFMISMATCH:"_MSC_VER=1900"`.
    pub(crate) fn parse(origin: &str, text: &str, diag: &Diag) -> Result<Self> {
        let mut d = Self::default();
        for arg in crate::cmdline::tokenize(text) {
            let Some((name, value)) = split_option(&arg) else {
                diag.warn(
                    origin,
                    Lnk::InvalidDirective,
                    format!("invalid directive '{arg}' encountered; ignored"),
                );
                continue;
            };
            let v = value.unwrap_or("");
            match name.as_str() {
                "defaultlib" => d.default_libs.push(v.to_string()),
                "nodefaultlib" => d.no_default_libs.push(v.to_string()),
                "include" => d.includes.push(v.to_string()),
                "alternatename" => d.alternate_names.push(parse_pair("/ALTERNATENAME", v)?),
                "merge" => d.merges.push(parse_pair("/MERGE", v)?),
                "failifmismatch" => d.fail_if_mismatch.push(parse_pair("/FAILIFMISMATCH", v)?),
                "manifestdependency" => d.manifest_dependencies.push(v.to_string()),
                "export" => d.exports.push(crate::exports::ExportSpec::parse(v)?),
                // TODO: /SECTION, /GUARDSYM.
                "section" | "guardsym" | "editandcontinue" | "throwingnew" | "disallowlib"
                | "entry" | "subsystem" | "stack" | "heap" | "release" | "incremental" | "opt"
                | "ignore" | "cetcompat" | "inferasanlibs" | "dependentloadflag" => {}
                _ => diag.warn(
                    origin,
                    Lnk::InvalidDirective,
                    format!("invalid directive '{arg}' encountered; ignored"),
                ),
            }
        }
        Ok(d)
    }
}

/// Which Control Flow Guard tables to build (`/GUARD`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Guard {
    /// `CF`: the table of valid indirect-call targets.
    pub cf: bool,
    /// `LONGJMP`: the table of valid `longjmp` targets (on with `CF`).
    pub longjmp: bool,
    /// `EHCONT`: the table of valid exception-handling continuations.
    pub ehcont: bool,
}

impl Guard {
    /// Whether any table is built (lld: `config->guardCF != GuardCFLevel::Off`).
    pub fn enabled(self) -> bool {
        self.cf || self.ehcont
    }

    /// Applies one `/GUARD:` value, e.g. `cf,nolongjmp`.
    fn parse(&mut self, value: &str) -> Result<()> {
        for v in value.split(',') {
            match v.to_ascii_lowercase().as_str() {
                "cf" => {
                    self.cf = true;
                    self.longjmp = true;
                }
                "no" => *self = Self::default(),
                "longjmp" => self.longjmp = true,
                "nolongjmp" => self.longjmp = false,
                "ehcont" => self.ehcont = true,
                "noehcont" | "ehcont:no" => self.ehcont = false,
                _ => bail!(
                    "LINK",
                    Lnk::OptionSyntax,
                    "syntax error in option 'GUARD:{value}'"
                ),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn delay_load_requires_the_helper_once() {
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
        assert_eq!(c.includes, ["__delayLoadHelper2"]);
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
}

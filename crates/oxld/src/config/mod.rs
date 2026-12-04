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

use crate::diag::Diag;

mod directives;
mod guard;
mod parse;
mod section;
#[cfg(test)]
mod tests;
mod values;

pub use directives::Directives;
pub use guard::Guard;
pub use section::SectionAttrs;
pub(crate) use values::parse_size_pair;
pub use values::{normalize_lib_name, parse_int};

/// `/STACK` and `/HEAP` when not given: (reserve, commit) = (1 MiB, 4 KiB).
pub const DEFAULT_STACK_HEAP: (u64, u64) = (0x10_0000, 0x1000);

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
    /// - `None`: not given ([`DEFAULT_STACK_HEAP`]); then an object's
    ///   `.drectve` may set it.
    pub stack: Option<(u64, u64)>,

    /// `/HEAP:reserve[,commit]`
    ///
    /// - Meaning/Action: like `/STACK` but for the default process heap
    ///   (`SizeOfHeapReserve`/`SizeOfHeapCommit`).
    /// - Range: same as `/STACK`. Default 1 MiB / 4 KiB.
    pub heap: Option<(u64, u64)>,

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

    /// `/WHOLEARCHIVE` (no value)
    ///
    /// - Meaning: load every member of every library given on the command
    ///   line, not only the members that define a needed symbol.
    /// - Action: like [`Self::whole_archive`] for each command-line library.
    ///   Default libraries (e.g. `LIBCMT.lib` from `.drectve`) are not
    ///   affected (as with link.exe).
    /// - Range: flag. Default off.
    pub whole_archive_all: bool,

    /// `/WHOLEARCHIVE:lib` (repeatable)
    ///
    /// - Meaning: load every member of this library, as if each were an
    ///   object file on the command line.
    /// - Why: normally a library member is loaded only when it defines a
    ///   symbol that is still undefined. A member nobody references by name
    ///   is dropped, even if it does something on its own, e.g. registers
    ///   itself from a static constructor (`.CRT$XCU`).
    /// - Action: the library is matched by file name, case-insensitive,
    ///   `.lib` optional (with [`normalize_lib_name`]); if no input has
    ///   that name, `lib` is added as an input (searched like one).
    /// - e.g. `/WHOLEARCHIVE:build\mylib.lib`, `/WHOLEARCHIVE:mylib`.
    pub whole_archive: Vec<PathBuf>,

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

    /// `/SECTION:name,attributes` (repeatable)
    ///
    /// - Meaning: change an output section's attributes, e.g. make it
    ///   shared between processes.
    /// - Action: applied in order, the command line's first, then those
    ///   from objects' `.drectve` (see [`SectionAttrs::parse`]). A name
    ///   that matches no section warns LNK4039.
    /// - e.g. `/SECTION:.shared,RWS`, `/SECTION:.text,!E` (not executable).
    pub sections: Vec<SectionAttrs>,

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

    /// `/SAFESEH[:NO]` (x86 only)
    ///
    /// - Meaning: Safe Structured Exception Handling. On x86, exception
    ///   handlers are found through records on the stack, so a buffer overflow
    ///   could replace one with an attacker's address; with SafeSEH, Windows
    ///   only calls handlers listed in a table in the image.
    /// - Action: builds that table from the objects' `.sxdata` sections (see
    ///   [`crate::safeseh`]) and points `___safe_se_handler_table` /
    ///   `___safe_se_handler_count` of the load config structure at it.
    /// - Range: `None` (default) = build the table if every object supports
    ///   it, else quietly build none; `Some(true)` = an object without SafeSEH
    ///   support is an error (LNK2026); `Some(false)` = no table.
    /// - e.g. `ml /safeseh` marks an assembly object as compatible.
    pub safeseh: Option<bool>,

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
            stack: None,
            heap: None,
            libpaths: Vec::new(),
            default_libs: Vec::new(),
            no_default_libs_all: false,
            whole_archive_all: false,
            whole_archive: Vec::new(),
            no_default_libs: Vec::new(),
            includes: Vec::new(),
            delay_loads: Vec::new(),
            alternate_names: Vec::new(),
            merges: Vec::new(),
            sections: Vec::new(),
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
            safeseh: None,
            map: None,
            map_exports: false,
            release: false,
            function_pad_min: 0,
            diag: Diag::default(),
        }
    }
}

/// Kind of application manifest to produce, see [`Config::manifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestMode {
    No,
    SideBySide,
    Embed,
}

impl Config {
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

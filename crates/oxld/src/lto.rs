// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Link-time optimization (LTO) of LLVM bitcode inputs.
//!
//! # What LTO is
//!
//! Normally a compiler turns each source file into machine code on its own,
//! so it cannot inline a function from `a.c` into `b.c`. With `clang-cl -flto`
//! (or `rustc -Clinker-plugin-lto`) the "object files" contain LLVM *bitcode*
//! (the compiler's intermediate representation) instead of machine code. The
//! linker gathers all bitcode of the program, and LLVM optimizes and compiles
//! it as one unit: whole-program inlining, dead code removal, and so on.
//!
//! # How oxld does it
//!
//! oxld does not contain LLVM. It loads LLVM's own `LTO.dll` (libLTO, which
//! ships with every LLVM and Visual Studio's clang-cl install) at run time and
//! drives it through its stable C API (`llvm-c/lto.h`):
//!
//! ```text
//! a.obj (bitcode) ─┐   symbols resolved like any object, but each
//! b.obj (bitcode) ─┼─► definition is "in bitcode" (SymKind::Bitcode)
//! c.obj (COFF)    ─┘
//!                      after resolution:
//! bitcode modules ───► LTO.dll merge + optimize + codegen ───► one COFF object
//!                      that object replaces the bitcode definitions, then the
//!                      link continues as usual (layout, write).
//! ```
//!
//! Symbols that code outside the bitcode needs (referenced by a COFF object,
//! the entry point, exports, `/INCLUDE`) are *preserved*; every other bitcode
//! definition may be internalized, i.e. inlined everywhere and removed.
//!
//! Bitcode is backward compatible only: `LTO.dll` must come from an LLVM at
//! least as new as the compiler that produced the bitcode. e.g. Visual
//! Studio's LLVM 22 cannot read bitcode from a rustc built on LLVM 23.
//!
//! MSVC's own `/GL` objects are not LLVM bitcode (their format is private to
//! MSVC's `c2.dll`) and cannot be linked by oxld.
//!
//! Design reference: LLVM lld's `lld/COFF/LTO.cpp` and `InputFiles.cpp`
//! (BitcodeFile). SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! (No code was copied verbatim; this note records the design reference.)
//!
//! The libLTO C API is declared after LLVM's `llvm-c/lto.h`, and driving it
//! (symbol attributes, the preserve set, PIC codegen) follows mold's Mach-O
//! port, which also loads libLTO at run time.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: llvm/include/llvm-c/lto.h)
//! SPDX-License-Identifier: MIT (mold: macho/lto.rs)

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::path::{Path, PathBuf};

use crate::diag::Diag;
use crate::error::Lnk;
use crate::error::Result;
use crate::{bail, err};

/// Whether `data` is LLVM bitcode: raw (`BC` 0xC0DE) or inside the bitcode
/// wrapper header (0x0B17C0DE, little endian), which Apple and some tools use.
pub fn is_bitcode(data: &[u8]) -> bool {
    data.starts_with(&[b'B', b'C', 0xC0, 0xDE]) || data.starts_with(&[0xDE, 0xC0, 0x17, 0x0B])
}

/// Whether `data` is an MSVC `/GL` (LTCG) object.
///
/// Such objects start with an `ANON_OBJECT_HEADER`: `Sig1 = 0`
/// (IMAGE_FILE_MACHINE_UNKNOWN), `Sig2 = 0xFFFF`, `Version >= 1`, then a
/// class GUID. (`Version = 0` is a short import object instead.)
pub fn is_msvc_ltcg_object(data: &[u8]) -> bool {
    data.len() >= 32 && data[0..4] == [0, 0, 0xFF, 0xFF] && data[4..6] != [0, 0]
}

// libLTO's C types. `lto_bool_t` is a one-byte `bool`/`unsigned char` on
// every platform LLVM supports.
type LtoModule = *mut c_void;
type LtoCodeGen = *mut c_void;
type LtoBool = u8;

/// Bits of `lto_module_get_symbol_attribute` (see `lto_symbol_attributes` in lto.h).
pub mod attr {
    pub const DEFINITION_MASK: u32 = 0x0000_0700;
    pub const DEFINITION_REGULAR: u32 = 0x0000_0100;
    pub const DEFINITION_TENTATIVE: u32 = 0x0000_0200;
    pub const DEFINITION_WEAK: u32 = 0x0000_0300;
    pub const DEFINITION_UNDEFINED: u32 = 0x0000_0400;
    pub const DEFINITION_WEAKUNDEF: u32 = 0x0000_0500;
    pub const SCOPE_MASK: u32 = 0x0000_3800;
    pub const SCOPE_INTERNAL: u32 = 0x0000_0800;
    pub const COMDAT: u32 = 0x0000_4000;
}

/// `lto_codegen_model`: `LTO_CODEGEN_PIC_MODEL_DYNAMIC` (= LLVM's `Reloc::PIC_`).
/// lld-link uses PIC on x64: code is RIP-relative there anyway.
const PIC_MODEL_DYNAMIC: c_uint = 1;

/// The functions oxld uses from `LTO.dll`, looked up once.
///
/// The library is never unloaded (see [`LibLto::load`]), so the function
/// pointers stay valid for the life of the process.
pub struct LibLto {
    /// Path the library was loaded from (for messages).
    pub path: PathBuf,
    get_version: unsafe extern "C" fn() -> *const c_char,
    get_error_message: unsafe extern "C" fn() -> *const c_char,
    module_create_from_memory_with_path:
        unsafe extern "C" fn(*const c_void, usize, *const c_char) -> LtoModule,
    module_get_target_triple: unsafe extern "C" fn(LtoModule) -> *const c_char,
    module_get_num_symbols: unsafe extern "C" fn(LtoModule) -> c_uint,
    module_get_symbol_name: unsafe extern "C" fn(LtoModule, c_uint) -> *const c_char,
    module_get_symbol_attribute: unsafe extern "C" fn(LtoModule, c_uint) -> u32,
    module_get_linkeropts: unsafe extern "C" fn(LtoModule) -> *const c_char,
    codegen_create: unsafe extern "C" fn() -> LtoCodeGen,
    codegen_add_module: unsafe extern "C" fn(LtoCodeGen, LtoModule) -> LtoBool,
    codegen_set_pic_model: unsafe extern "C" fn(LtoCodeGen, c_uint) -> LtoBool,
    codegen_add_must_preserve_symbol: unsafe extern "C" fn(LtoCodeGen, *const c_char),
    codegen_debug_options_array: unsafe extern "C" fn(LtoCodeGen, *const *const c_char, c_int),
    codegen_compile: unsafe extern "C" fn(LtoCodeGen, *mut usize) -> *const c_void,
    codegen_set_diagnostic_handler:
        unsafe extern "C" fn(LtoCodeGen, Option<DiagnosticCallback>, *mut c_void),
}

/// `lto_diagnostic_handler_t`: (severity, message, context).
type DiagnosticCallback = unsafe extern "C" fn(c_int, *const c_char, *mut c_void);

/// Forwards LLVM's warnings and notes during code generation to oxld's
/// [`Diag`] instead of letting LLVM print them. Errors are not forwarded:
/// libLTO keeps them for `lto_get_error_message`, which the failing call reports.
///
/// # Safety
/// `ctx` must point to a live `Diag`; `msg` must be null or NUL-terminated.
unsafe extern "C" fn forward_diagnostic(severity: c_int, msg: *const c_char, ctx: *mut c_void) {
    // `lto_codegen_diagnostic_severity_t`: ERROR = 0, WARNING = 1, REMARK = 3, NOTE = 2.
    const LTO_DS_ERROR: c_int = 0;
    const LTO_DS_WARNING: c_int = 1;
    if severity == LTO_DS_ERROR || ctx.is_null() {
        return;
    }
    // SAFETY: guaranteed by the caller (`LibLto::compile` passes its `&Diag`).
    let (diag, text) = unsafe { (&*ctx.cast::<Diag>(), c_str(msg)) };
    if severity == LTO_DS_WARNING {
        diag.warn_uncoded("LTO", text);
    } else {
        diag.message(format_args!("LTO: {text}"));
    }
}

// SAFETY: plain function pointers into a library that is never unloaded.
// oxld calls them from one thread at a time (libLTO's global state, such as
// its error message, is not thread-safe).
unsafe impl Send for LibLto {}
unsafe impl Sync for LibLto {}

/// One symbol of a bitcode module, as libLTO reports it.
#[derive(Debug, Clone, Copy)]
pub struct BitcodeSym {
    /// Linker-visible (mangled) name. e.g. `?add@@YAHHH@Z` or `main`.
    pub name: &'static str,
    /// `attr::*` bits.
    pub attr: u32,
}

impl BitcodeSym {
    pub fn definition(&self) -> u32 {
        self.attr & attr::DEFINITION_MASK
    }
    pub fn is_undefined(&self) -> bool {
        matches!(
            self.definition(),
            attr::DEFINITION_UNDEFINED | attr::DEFINITION_WEAKUNDEF
        )
    }
    /// A definition that may be replaced by another one of the same name
    /// (C++ inline functions, templates: COMDAT "any" in COFF).
    ///
    /// Symbols in a COMDAT count too, even when libLTO calls them regular:
    /// e.g. MSVC-ABI vftables (`??_7exception@std@@6B@`) are aliases into a
    /// COMDAT, reported as `ALIAS | COMDAT | DEFINITION_REGULAR`.
    pub fn is_weak_def(&self) -> bool {
        self.definition() == attr::DEFINITION_WEAK || self.attr & attr::COMDAT != 0
    }
    /// A definition other objects can see (not `static`).
    pub fn is_external_def(&self) -> bool {
        matches!(
            self.definition(),
            attr::DEFINITION_REGULAR | attr::DEFINITION_TENTATIVE | attr::DEFINITION_WEAK
        ) && self.attr & attr::SCOPE_MASK != attr::SCOPE_INTERNAL
    }
}

/// A parsed bitcode input file.
pub struct BitcodeModule {
    /// e.g. `a.obj` or `foo.lib(bar.o)`.
    pub name: String,
    /// libLTO's handle. Handed over to the code generator by [`LibLto::compile`].
    handle: LtoModule,
    pub syms: Vec<BitcodeSym>,
    /// Linker options embedded by the compiler, in `.drectve` syntax.
    /// e.g. `/DEFAULTLIB:libcmt.lib /DEFAULTLIB:oldnames.lib`.
    pub linker_opts: String,
}

// SAFETY: the handle is only used by the thread that owns the `Linker`.
unsafe impl Send for BitcodeModule {}
unsafe impl Sync for BitcodeModule {}

/// Copies a C string returned by libLTO, which stays valid only until the next call.
///
/// # Safety
/// `p` must be null or point to a NUL-terminated string.
unsafe fn c_str(p: *const c_char) -> String {
    if p.is_null() {
        String::new()
    } else {
        // SAFETY: guaranteed by the caller.
        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
    }
}

impl LibLto {
    /// Finds and loads `LTO.dll`, trying in order:
    ///
    /// 1. `/LTOLIBRARY:path`
    /// 2. the `OXLD_LTO_LIBRARY` environment variable
    /// 3. next to `oxld.exe`
    /// 4. Visual Studio's clang (`%VCINSTALLDIR%Tools\Llvm\x64\bin`, set by `vcvars64.bat`)
    /// 5. a standard LLVM install (`%ProgramFiles%\LLVM\bin`)
    /// 6. the system search path (`PATH`)
    ///
    /// The library is leaked: unloading LLVM while its static destructors and
    /// threads may still run is not safe, and the linker exits soon anyway.
    pub fn load(explicit: Option<&Path>) -> Result<&'static LibLto> {
        let name = if cfg!(windows) {
            "LTO.dll"
        } else if cfg!(target_os = "macos") {
            "libLTO.dylib"
        } else {
            "libLTO.so"
        };
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(p) = explicit {
            candidates.push(p.to_path_buf());
        } else if let Some(p) = std::env::var_os("OXLD_LTO_LIBRARY") {
            candidates.push(PathBuf::from(p));
        } else {
            if let Some(dir) = std::env::current_exe()
                .ok()
                .and_then(|e| e.parent().map(Path::to_path_buf))
            {
                candidates.push(dir.join(name));
            }
            if let Some(vc) = std::env::var_os("VCINSTALLDIR") {
                candidates.push(Path::new(&vc).join(r"Tools\Llvm\x64\bin").join(name));
            }
            if let Some(pf) = std::env::var_os("ProgramFiles") {
                candidates.push(Path::new(&pf).join(r"LLVM\bin").join(name));
            }
            candidates.push(PathBuf::from(name)); // system search path
        }

        let mut last_err = String::new();
        for path in candidates {
            // A bare name goes through the system search; a path must exist.
            if path.components().count() > 1 && !path.is_file() {
                continue;
            }
            // SAFETY: loading LLVM runs its static initializers, which is what
            // the library is designed for.
            match unsafe { libloading::Library::new(&path) } {
                Ok(lib) => {
                    let lib: &'static libloading::Library = Box::leak(Box::new(lib));
                    return Self::bind(lib, path).map(|l| &*Box::leak(Box::new(l)));
                }
                Err(e) => last_err = format!(": {e}"),
            }
        }
        bail!(
            "LINK",
            Lnk::CannotOpenFile,
            "LLVM bitcode input needs LLVM's {name} for link-time code generation, \
             but it was not found{last_err}; pass /LTOLIBRARY:<path> or set OXLD_LTO_LIBRARY"
        )
    }

    fn bind(lib: &'static libloading::Library, path: PathBuf) -> Result<LibLto> {
        macro_rules! sym {
            ($name:literal) => {{
                // SAFETY: the declared signature matches the prototype in llvm-c/lto.h.
                let s = unsafe { lib.get(concat!($name, "\0").as_bytes()) }.map_err(|e| {
                    err!(
                        "LINK",
                        Lnk::CannotOpenFile,
                        "{} is not a usable libLTO ({}: {e})",
                        path.display(),
                        $name
                    )
                })?;
                *s
            }};
        }
        Ok(LibLto {
            get_version: sym!("lto_get_version"),
            get_error_message: sym!("lto_get_error_message"),
            module_create_from_memory_with_path: sym!("lto_module_create_from_memory_with_path"),
            module_get_target_triple: sym!("lto_module_get_target_triple"),
            module_get_num_symbols: sym!("lto_module_get_num_symbols"),
            module_get_symbol_name: sym!("lto_module_get_symbol_name"),
            module_get_symbol_attribute: sym!("lto_module_get_symbol_attribute"),
            module_get_linkeropts: sym!("lto_module_get_linkeropts"),
            codegen_create: sym!("lto_codegen_create"),
            codegen_add_module: sym!("lto_codegen_add_module"),
            codegen_set_pic_model: sym!("lto_codegen_set_pic_model"),
            codegen_add_must_preserve_symbol: sym!("lto_codegen_add_must_preserve_symbol"),
            codegen_debug_options_array: sym!("lto_codegen_debug_options_array"),
            codegen_compile: sym!("lto_codegen_compile"),
            codegen_set_diagnostic_handler: sym!("lto_codegen_set_diagnostic_handler"),
            path,
        })
    }

    /// libLTO's version string. e.g. `LLVM version 22.1.3`.
    pub fn version(&self) -> String {
        // SAFETY: returns a static string.
        unsafe { c_str((self.get_version)()) }
    }

    fn last_error(&self) -> String {
        // SAFETY: returns a string owned by libLTO, copied right away.
        unsafe { c_str((self.get_error_message)()) }
    }

    /// Parses a bitcode file and reads its symbol table.
    ///
    /// `data` must stay valid for the rest of the process: libLTO reads
    /// function bodies lazily from it (inputs are leaked memory maps).
    pub fn parse(&self, name: String, data: &'static [u8]) -> Result<BitcodeModule> {
        let cpath = CString::new(name.replace('\0', "")).unwrap_or_default();
        // SAFETY: `data` outlives the module (see above); `cpath` is NUL-terminated.
        let handle = unsafe {
            (self.module_create_from_memory_with_path)(
                data.as_ptr().cast(),
                data.len(),
                cpath.as_ptr(),
            )
        };
        if handle.is_null() {
            bail!(
                name,
                Lnk::InvalidOrCorruptFile,
                "invalid or corrupt file: cannot read LLVM bitcode with {} ({}): {}\n  \
                 (bitcode must come from an LLVM no newer than the LTO library)",
                self.path.display(),
                self.version(),
                self.last_error()
            );
        }
        // SAFETY: `handle` is a valid module; strings are copied before the next call.
        unsafe {
            let n = (self.module_get_num_symbols)(handle);
            let mut syms = Vec::with_capacity(n as usize);
            for i in 0..n {
                let sym_name = c_str((self.module_get_symbol_name)(handle, i));
                let attr = (self.module_get_symbol_attribute)(handle, i);
                syms.push(BitcodeSym {
                    name: crate::symtab::leak(sym_name),
                    attr,
                });
            }
            Ok(BitcodeModule {
                name,
                handle,
                syms,
                linker_opts: c_str((self.module_get_linkeropts)(handle)),
            })
        }
    }

    /// The module's target triple. e.g. `x86_64-pc-windows-msvc`.
    pub fn triple(&self, m: &BitcodeModule) -> String {
        // SAFETY: `m.handle` is a valid module.
        unsafe { c_str((self.module_get_target_triple)(m.handle)) }
    }

    /// Merges, optimizes and compiles all modules into one COFF object.
    ///
    /// - `preserve`: symbols that must stay visible to the rest of the link
    ///   (everything else may be internalized and optimized away).
    /// - `opt_level`: 0..=3, like `clang -O<n>`.
    /// - `mllvm`: extra LLVM options (`/MLLVM:`).
    ///
    /// The returned bytes are leaked, like every other input of the link.
    pub fn compile(
        &self,
        modules: Vec<BitcodeModule>,
        preserve: &[&str],
        opt_level: u8,
        mllvm: &[String],
        diag: &Diag,
    ) -> Result<&'static [u8]> {
        let fail = |what: &str| {
            err!(
                "LINK",
                Lnk::CodeGenerationFailed,
                "code generation failed ({what}): {}",
                self.last_error()
            )
        };
        // SAFETY: every handle comes from this library; strings are NUL-terminated
        // and outlive the calls that receive them.
        unsafe {
            let cg = (self.codegen_create)();
            if cg.is_null() {
                return Err(fail("creating the code generator"));
            }
            // `diag` outlives the generator's use of it: the handler is only
            // called during the calls below, all made before this function returns.
            let ctx = std::ptr::from_ref(diag).cast_mut().cast::<c_void>();
            (self.codegen_set_diagnostic_handler)(cg, Some(forward_diagnostic), ctx);
            // The global LLVM context of `lto_codegen_create` is the one
            // `lto_module_create_from_memory_with_path` uses, as the API requires.
            for m in modules {
                if (self.codegen_add_module)(cg, m.handle) != 0 {
                    return Err(err!(
                        m.name,
                        Lnk::CodeGenerationFailed,
                        "code generation failed (adding the module): {}",
                        self.last_error()
                    ));
                }
            }
            if (self.codegen_set_pic_model)(cg, PIC_MODEL_DYNAMIC) != 0 {
                return Err(fail("setting the relocation model"));
            }
            for name in preserve {
                let c = CString::new(*name).unwrap_or_default();
                (self.codegen_add_must_preserve_symbol)(cg, c.as_ptr());
            }
            // One section per function/variable, like lld-link: lets /OPT:REF
            // and /OPT:ICF still work on the generated code.
            let mut opts = vec![
                format!("-O{opt_level}"),
                "-function-sections".to_string(),
                "-data-sections".to_string(),
            ];
            opts.extend(mllvm.iter().cloned());
            let copts: Vec<CString> = opts
                .iter()
                .map(|o| CString::new(o.as_str()).unwrap_or_default())
                .collect();
            let ptrs: Vec<*const c_char> = copts.iter().map(|c| c.as_ptr()).collect();
            // `ptrs.len()` is a handful of options: fits in c_int.
            (self.codegen_debug_options_array)(cg, ptrs.as_ptr(), ptrs.len() as c_int);

            let mut len = 0usize;
            let p = (self.codegen_compile)(cg, &mut len);
            if p.is_null() {
                return Err(fail("compiling"));
            }
            // The buffer belongs to the code generator: copy it out. The
            // generator itself is leaked (disposing would free LLVM's merged
            // module, which only costs time at exit).
            let bytes = std::slice::from_raw_parts(p.cast::<u8>(), len).to_vec();
            // The generator is leaked: make sure it never calls back into `diag` later.
            (self.codegen_set_diagnostic_handler)(cg, None, std::ptr::null_mut());
            Ok(Box::leak(bytes.into_boxed_slice()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_bitcode_and_msvc_gl_objects() {
        assert!(is_bitcode(b"BC\xC0\xDE\x35\x14\x00\x00"));
        assert!(is_bitcode(&[0xDE, 0xC0, 0x17, 0x0B, 0, 0, 0, 0]));
        assert!(!is_bitcode(&[0x64, 0x86, 0, 0])); // x64 COFF header

        // ANON_OBJECT_HEADER: Sig1 = 0, Sig2 = 0xFFFF, Version = 1 (/GL)...
        let mut gl = vec![0u8; 64];
        gl[2..4].copy_from_slice(&[0xFF, 0xFF]);
        gl[4] = 1;
        assert!(is_msvc_ltcg_object(&gl));
        // ...but Version = 0 is a short import object.
        gl[4] = 0;
        assert!(!is_msvc_ltcg_object(&gl));
    }
}

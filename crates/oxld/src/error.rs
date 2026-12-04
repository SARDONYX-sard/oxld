//! Error type and diagnostics.
//!
//! link.exe prints diagnostics like:
//!
//! ```text
//! hello.obj : error LNK2019: unresolved external symbol foo referenced in function main
//! LINK : warning LNK4044: unrecognized option '/bogus'; ignored
//! ```
//!
//! We follow the same `<origin> : <severity> LNK<code>: <message>` shape so that
//! IDEs/MSBuild that parse link.exe output keep working.

use std::fmt;

#[derive(Debug)]
pub struct Error {
    /// e.g. `"hello.obj"` or `"LINK"` (when there is no specific file).
    pub origin: String,
    /// link.exe's message number, e.g. [`Lnk::UnresolvedExternalReferenced`].
    pub code: Lnk,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let severity = if self.code.is_fatal() {
            "fatal error"
        } else {
            "error"
        };
        write!(
            f,
            "{} : {severity} {}: {}",
            self.origin, self.code, self.message
        )
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Builds an [`Error`].
///
/// e.g. `err!("hello.obj", Lnk::InvalidOrCorruptFile, "invalid or corrupt file")`.
#[macro_export]
macro_rules! err {
    ($origin:expr, $code:expr, $($arg:tt)*) => {
        $crate::error::Error { origin: ($origin).to_string(), code: $code, message: format!($($arg)*) }
    };
}

/// `return Err(err!(...))`.
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => { return Err($crate::err!($($arg)*)) };
}

/// link.exe's message numbers, in one place.
///
/// Every number oxld reports is a variant here, with link.exe's own wording
/// (from Microsoft's "Linker tools errors and warnings" reference, checked
/// against what link.exe prints), so a number is never used for a message
/// link.exe means differently, and the compiler rejects a number given twice.
/// Ranges: LNK1xxx fatal errors, LNK2xxx errors, LNK4xxx warnings.
///
/// e.g. `Lnk::UnresolvedExternalReferenced` is LNK2019.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
#[non_exhaustive]
pub enum Lnk {
    // --- Fatal errors (the link stops) ---------------------------------------
    /// "cannot open file 'filename'" (a library, response file or tool such
    /// as `LTO.dll`).
    CannotOpenFile = 1104,
    /// "invalid or corrupt file".
    InvalidOrCorruptFile = 1107,
    /// "module machine type 'type1' conflicts with target machine type 'type2'".
    MachineConflict = 1112,
    /// "syntax error in option 'option'".
    OptionSyntax = 1117,
    /// "syntax error in 'keyword' statement" (`.def` file).
    DefSyntax = 1118,
    /// "invalid ordinal number 'number'" (exports).
    InvalidOrdinal = 1119,
    /// "number unresolved externals".
    UnresolvedExternals = 1120,
    /// "failure during conversion to COFF: file invalid or corrupt"
    /// (resources: duplicates, `.rsrc` objects mixed with `.res` files).
    CoffConversionFailed = 1123,
    /// "invalid argument 'arg' specified with /SECTION".
    InvalidSectionArgument = 1137,
    /// "invalid number specified with option 'option'".
    InvalidNumber = 1147,
    /// "one or more multiply defined symbols found".
    MultiplyDefined = 1169,
    /// "cannot open input file 'filename'".
    CannotOpenInputFile = 1181,
    /// "cannot delay-load 'dll name' due to import of data symbol 'symbol name'".
    DelayLoadData = 1194,
    /// "error writing to program database 'filename'".
    PdbWrite = 1201,
    /// "warning treated as error; no output file generated" (`/WX`; printed
    /// as "error", not "fatal error").
    WarningAsError = 1218,
    /// "'option' not compatible with 'machine' target machine".
    IncompatibleWithMachine = 1246,
    /// "image size exceeds maximum allowable size" (also tables that cannot
    /// fit in the image's format, such as too many sections).
    ImageTooLarge = 1248,
    /// "code generation failed": link-time code generation (LTO) could not
    /// compile its input, including MSVC `/GL` objects, which oxld cannot read.
    CodeGenerationFailed = 1257,
    /// "Unable to generate SAFESEH image" (after LNK2026 with `/SAFESEH`).
    SafeSehImageFailed = 1281,
    /// "Unexpected PDB error" (here: debug info oxld cannot read).
    PdbUnexpected = 1318,
    /// "entry point must be defined" (also printed when there is nothing to
    /// link at all).
    EntryPointMustBeDefined = 1561,

    // --- Errors ----------------------------------------------------------------
    /// "unresolved external symbol 'symbol'" (no referencing function known).
    UnresolvedExternal = 2001,
    /// "'symbol' already defined in 'object'".
    AlreadyDefined = 2005,
    /// "'symbol' relocation to 'symbol' invalid without /LARGEADDRESSAWARE:NO".
    Addr32InvalidWithoutLargeAddressAwareNo = 2017,
    /// "unresolved external symbol 'symbol' referenced in function 'function'".
    UnresolvedExternalReferenced = 2019,
    /// "module unsafe for SAFESEH image." (an object without SafeSEH support).
    ModuleUnsafeForSafeSeh = 2026,
    /// "mismatch detected for 'name'" (`/FAILIFMISMATCH`).
    MismatchDetected = 2038,

    // --- Warnings ----------------------------------------------------------------
    /// "'symbol' already defined in 'object'; second definition ignored" (`/FORCE`).
    AlreadyDefinedIgnored = 4006,
    /// "invalid value 'value', must be 'values'; option ignored".
    InvalidValueIgnored = 4012,
    /// "'keyword' statement not supported for the target platform; ignored" (`.def`).
    StatementNotSupported = 4017,
    /// "no subsystem specified; CONSOLE assumed".
    NoSubsystem = 4031,
    /// "unrecognized option 'option'; ignored".
    UnrecognizedOption = 4044,
    /// "image being generated due to /FORCE option; image may not run".
    ForcedImage = 4088,
    /// "PDB 'filename' was not found with 'object/library'; linking object as
    /// if no debug info".
    PdbNotFound = 4099,
    /// "export 'exportname' specified multiple times; using first specification".
    ExportSpecifiedMultipleTimes = 4197,
    /// "/DELAYLOAD:dll ignored; no imports found from dll".
    DelayloadNoImports = 4199,
    /// "'filename' is missing debugging information for referencing module;
    /// linking object as if no debug info".
    PdbMissingDebugInfo = 4204,
    /// "section 'name' specified with /SECTION option does not exist".
    SectionNotFound = 4039,
    /// "the SHARED (S) attribute specified for section 'name' is
    /// ineffective without the WRITE (W) attribute".
    SharedWithoutWrite = 4223,
    /// "invalid directive 'directive' encountered; ignored".
    InvalidDirective = 4229,
    /// "directive '/ENTRY:x' not compatible with switch '/ENTRY:y'; ignored".
    DirectiveNotCompatible = 4258,
}

impl Lnk {
    /// The number, e.g. 2019 for LNK2019.
    pub fn number(self) -> u32 {
        self as u32
    }

    /// Whether link.exe calls it a "fatal error": the LNK1xxx range, except
    /// LNK1218 (`/WX`), which it prints as a plain "error".
    pub fn is_fatal(self) -> bool {
        (1000..2000).contains(&self.number()) && self != Lnk::WarningAsError
    }
}

impl fmt::Display for Lnk {
    /// e.g. `LNK2019`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LNK{}", self.number())
    }
}

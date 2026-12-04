//! Linker directives: options embedded in object files (`.drectve`).

use oxld_coff::consts::Subsystem;

use crate::diag::Diag;
use crate::error::Lnk;
use crate::error::Result;

use super::SectionAttrs;
use super::values::{parse_pair, parse_size_pair, parse_subsystem, split_option};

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
    /// `/GUARDSYM:symbol,flags`: Control Flow Guard flags for a function.
    pub guard_syms: Vec<GuardSym>,
    /// `/ENTRY:symbol`, e.g. from
    /// `#pragma comment(linker, "/ENTRY:mainCRTStartup")`.
    pub entry: Option<String>,
    /// `/SUBSYSTEM:name[,version]`, e.g. a GUI program's
    /// `#pragma comment(linker, "/SUBSYSTEM:WINDOWS")`.
    pub subsystem: Option<(Subsystem, Option<(u16, u16)>)>,
    /// `/STACK:reserve[,commit]`.
    pub stack: Option<(u64, u64)>,
    /// `/HEAP:reserve[,commit]`.
    pub heap: Option<(u64, u64)>,
    /// `/SECTION:name,attributes`, e.g. `/SECTION:.shared,RWS`.
    pub sections: Vec<SectionAttrs>,
}

/// One `/GUARDSYM:symbol,flags` directive. e.g. the CRT's `longjmp` object
/// says `/GUARDSYM:longjmp,S`: even if its address is taken, `longjmp` must
/// not be a valid indirect call target (`S` = suppressed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardSym {
    pub symbol: String,
    /// `S`: `IMAGE_GUARD_FLAG_FID_SUPPRESSED`.
    pub suppressed: bool,
}

impl GuardSym {
    /// e.g. `__except_handler4,S`. Unknown flag letters are ignored.
    fn parse(value: &str) -> Option<Self> {
        let (symbol, flags) = value.rsplit_once(',')?;
        (!symbol.is_empty()).then(|| Self {
            symbol: symbol.to_string(),
            suppressed: flags.contains(['S', 's']),
        })
    }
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
                "guardsym" => match GuardSym::parse(v) {
                    Some(g) => d.guard_syms.push(g),
                    None => diag.warn(
                        origin,
                        Lnk::InvalidDirective,
                        format!("invalid directive '{arg}' encountered; ignored"),
                    ),
                },
                "entry" if !v.is_empty() => d.entry = Some(v.to_string()),
                "subsystem" => d.subsystem = Some(parse_subsystem(v)?),
                "stack" => d.stack = Some(parse_size_pair("STACK", v, 0x1000)?),
                "heap" => d.heap = Some(parse_size_pair("HEAP", v, 0x1000)?),
                "section" => d.sections.push(SectionAttrs::parse(v)?),
                "editandcontinue" | "throwingnew" | "disallowlib" | "release" | "incremental"
                | "opt" | "ignore" | "cetcompat" | "inferasanlibs" | "dependentloadflag" => {}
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

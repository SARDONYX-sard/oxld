// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Linker directives: options embedded in object files (`.drectve`).

use crate::diag::Diag;
use crate::error::Lnk;
use crate::error::Result;

use super::values::{parse_pair, split_option};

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

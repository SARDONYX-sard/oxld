// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Parsers for option values (numbers, versions, pairs, subsystem, manifest).

use oxld_coff::consts::Subsystem;

use crate::error::Lnk;
use crate::error::Result;
use crate::{bail, err};

use super::ManifestMode;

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
pub(super) fn parse_subsystem(v: &str) -> Result<(Subsystem, Option<(u16, u16)>)> {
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
pub(super) fn parse_version(opt: &str, v: &str) -> Result<(u16, u16)> {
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
pub(super) fn parse_codes(opt: &str, v: &str) -> Result<Vec<u32>> {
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
pub(super) fn parse_pair(opt: &str, v: &str) -> Result<(String, String)> {
    match v.split_once('=') {
        Some((a, b)) if !a.is_empty() && !b.is_empty() => Ok((a.to_string(), b.to_string())),
        _ => bail!(
            "LINK",
            Lnk::OptionSyntax,
            "syntax error in option '{opt}:{v}'"
        ),
    }
}

/// Parses the value of `/MANIFEST:`: `EMBED[,ID=n]` or `NO`.
pub(super) fn parse_manifest(v: &str) -> Result<(ManifestMode, Option<u16>)> {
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
pub(super) fn parse_manifest_uac(v: &str) -> Result<Option<(String, String)>> {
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
pub(super) fn yes_no(v: Option<&str>) -> bool {
    !v.is_some_and(|v| v.eq_ignore_ascii_case("no"))
}

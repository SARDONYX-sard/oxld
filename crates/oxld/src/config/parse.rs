//! The command line parser: fills a [`Config`] from link.exe options.

use std::path::PathBuf;

use oxld_coff::consts::Machine;

use crate::diag::{Diag, WarningsAsErrors};
use crate::error::Lnk;
use crate::error::Result;
use crate::{bail, err};

use super::values::{
    normalize_lib_name, parse_codes, parse_int, parse_manifest, parse_manifest_uac, parse_pair,
    parse_size_pair, parse_subsystem, parse_version, split_option, yes_no,
};
use super::{Config, ManifestMode, SectionAttrs};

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
                "safeseh" => c.safeseh = Some(yes_no(value)),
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
                "stack" => c.stack = Some(parse_size_pair("STACK", req()?, 0x1000)?),
                "heap" => c.heap = Some(parse_size_pair("HEAP", req()?, 0x1000)?),
                "libpath" => c.libpaths.push(PathBuf::from(req()?)),
                "defaultlib" => c.default_libs.push(req()?.to_string()),
                "nodefaultlib" => match value {
                    Some(v) => c.no_default_libs.push(normalize_lib_name(v)),
                    None => c.no_default_libs_all = true,
                },
                "wholearchive" => match value {
                    Some(v) => c.whole_archive.push(PathBuf::from(v)),
                    None => c.whole_archive_all = true,
                },
                "include" => c.includes.push(req()?.to_string()),
                "delayload" => {
                    // The linker also pulls in the helper (`crate::delayimp::helper`).
                    let dll = req()?.to_ascii_lowercase();
                    if !c.delay_loads.contains(&dll) {
                        c.delay_loads.push(dll);
                    }
                }
                "alternatename" => c
                    .alternate_names
                    .push(parse_pair("/ALTERNATENAME", req()?)?),
                "merge" => c.merges.push(parse_pair("/MERGE", req()?)?),
                "section" => c.sections.push(SectionAttrs::parse(req()?)?),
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
}

// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `/GUARD`: which Control Flow Guard tables to build.

use crate::bail;
use crate::error::Lnk;
use crate::error::Result;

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
    pub(super) fn parse(&mut self, value: &str) -> Result<()> {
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

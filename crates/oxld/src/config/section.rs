//! `/SECTION:name,attributes`: change an output section's attributes.
//!
//! e.g. a DLL that shares a variable between every process that loads it:
//!
//! ```c
//! #pragma data_seg(".shared")
//! int counter = 0;
//! #pragma data_seg()
//! #pragma comment(linker, "/SECTION:.shared,RWS")
//! ```
//!
//! The compiler only makes `.shared` read/write data; `S` asks the loader to
//! map one copy of it into every process.

use oxld_coff::consts::{
    IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_SHARED,
    IMAGE_SCN_MEM_WRITE,
};

use crate::error::Lnk;
use crate::error::Result;
use crate::{bail, err};

/// The access bits that a positive `R`, `W` or `E` replaces as a group.
const ACCESS: u32 = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE;

/// One `/SECTION` option: which bits to clear, then which to set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionAttrs {
    /// Output section name, case-sensitive, e.g. `.shared`.
    pub name: String,
    pub clear: u32,
    pub set: u32,
}

impl SectionAttrs {
    /// Parses `name,attributes`, with link.exe's rules (found by testing it):
    ///
    /// - Letters: `R` read, `W` write, `E` execute, `S` shared,
    ///   `D` discardable; case-insensitive. `K` (not cached) and `P` (not
    ///   paged) are accepted and ignored. Anything else, also `ALIGN=n`,
    ///   is LNK1137.
    /// - `!` toggles negation for the letters after it: `!R!W` clears R and
    ///   sets W.
    /// - If any of `R`, `W`, `E` is set (not negated), it replaces all
    ///   three; otherwise they are kept. e.g. on a read/write section `S`
    ///   gives RWS, `E` gives E only, `!W` gives R.
    /// - No comma at all is LNK1117; an empty list (`.shared,`) changes
    ///   nothing.
    pub fn parse(v: &str) -> Result<Self> {
        let Some((name, letters)) = v.split_once(',') else {
            bail!(
                "LINK",
                Lnk::OptionSyntax,
                "syntax error in option 'SECTION:{v}'"
            );
        };
        let invalid = || {
            err!(
                "LINK",
                Lnk::InvalidSectionArgument,
                "invalid argument '{v}' specified with /SECTION"
            )
        };
        if name.is_empty() {
            return Err(invalid());
        }
        let (mut clear, mut set) = (0, 0);
        let mut negate = false;
        for c in letters.chars() {
            let bit = match c.to_ascii_uppercase() {
                '!' => {
                    negate = !negate;
                    continue;
                }
                'R' => IMAGE_SCN_MEM_READ,
                'W' => IMAGE_SCN_MEM_WRITE,
                'E' => IMAGE_SCN_MEM_EXECUTE,
                'S' => IMAGE_SCN_MEM_SHARED,
                'D' => IMAGE_SCN_MEM_DISCARDABLE,
                'K' | 'P' => continue,
                _ => return Err(invalid()),
            };
            // A later letter overrides an earlier one: `W!W` = no W.
            if negate {
                clear |= bit;
                set &= !bit;
            } else {
                set |= bit;
                clear &= !bit;
            }
        }
        if set & ACCESS != 0 {
            clear |= ACCESS & !set;
        }
        Ok(Self {
            name: name.to_string(),
            clear,
            set,
        })
    }

    /// The characteristics after this option.
    pub fn apply(&self, characteristics: u32) -> u32 {
        (characteristics & !self.clear) | self.set
    }

    /// Whether this option sets `S` (for LNK4223 when the result has no `W`).
    pub fn sets_shared(&self) -> bool {
        self.set & IMAGE_SCN_MEM_SHARED != 0
    }
}

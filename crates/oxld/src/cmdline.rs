// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Command-line tokenization: response files and the `LINK` / `_LINK_` environment variables.
//!
//! link.exe builds its final argument list like this:
//!
//! ```text
//! %LINK%  <actual command line>  %_LINK_%
//! ```
//!
//! and any argument `@file` is replaced by the arguments read from `file`
//! (a *response file*), recursively. Build systems use response files because
//! Windows command lines are limited to 32767 characters.
//!
//! e.g. `link @objs.rsp /OUT:app.exe` with `objs.rsp` containing
//! `a.obj "dir with space\b.obj"` => `["a.obj", "dir with space\\b.obj", "/OUT:app.exe"]`.

use crate::bail;
use crate::error::Lnk;
use crate::error::Result;

/// Expands `LINK`/`_LINK_` and `@response` files.
pub fn expand_args(args: impl IntoIterator<Item = String>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    if let Ok(v) = std::env::var("LINK") {
        expand_into(tokenize(&v), &mut out, 0)?;
    }
    expand_into(args.into_iter().collect(), &mut out, 0)?;
    if let Ok(v) = std::env::var("_LINK_") {
        expand_into(tokenize(&v), &mut out, 0)?;
    }
    Ok(out)
}

fn expand_into(args: Vec<String>, out: &mut Vec<String>, depth: u32) -> Result<()> {
    for arg in args {
        let Some(path) = arg.strip_prefix('@') else {
            out.push(arg);
            continue;
        };
        if depth > 32 {
            bail!(
                "LINK",
                Lnk::CannotOpenFile,
                "response file nesting too deep: '{path}'"
            );
        }
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => bail!(
                "LINK",
                Lnk::CannotOpenFile,
                "cannot open file '{path}': {e}"
            ),
        };
        expand_into(tokenize(&decode_text(&bytes)), out, depth + 1)?;
    }
    Ok(())
}

/// Decodes a response file. MSBuild writes UTF-16LE with a BOM; others write
/// UTF-8 (optionally with BOM) or the ANSI code page (approximated as UTF-8 here).
pub fn decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xff, 0xfe]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

/// Splits a string into arguments using the Windows (`CommandLineToArgvW`) rules.
///
/// - Whitespace separates arguments, except inside double quotes.
/// - `2n` backslashes + `"` => `n` backslashes, quote toggles quoting.
/// - `2n+1` backslashes + `"` => `n` backslashes + a literal `"`.
/// - Backslashes not followed by `"` are literal (so `C:\dir\a.obj` is fine).
///
/// e.g. `/OUT:"my app.exe" a.obj` => `["/OUT:my app.exe", "a.obj"]`.
pub fn tokenize(s: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_arg = false;
    let mut in_quotes = false;
    let mut chars = s.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let mut n = 1;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    n += 1;
                }
                if chars.peek() == Some(&'"') {
                    cur.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        chars.next();
                        cur.push('"');
                    }
                } else {
                    cur.extend(std::iter::repeat_n('\\', n));
                }
                in_arg = true;
            }
            '"' => {
                // `""` inside quotes is a literal quote (CRT behavior).
                if in_quotes && chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
                in_arg = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if in_arg {
                    args.push(std::mem::take(&mut cur));
                    in_arg = false;
                }
            }
            c => {
                cur.push(c);
                in_arg = true;
            }
        }
    }
    if in_arg {
        args.push(cur);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::tokenize;

    #[test]
    fn tokenize_windows_rules() {
        assert_eq!(
            tokenize(r#"a.obj  /OUT:"my app.exe""#),
            ["a.obj", "/OUT:my app.exe"]
        );
        assert_eq!(tokenize(r#"C:\dir\a.obj"#), [r"C:\dir\a.obj"]);
        assert_eq!(tokenize(r#""a\"b" c\\"d e""#), [r#"a"b"#, r"c\d e"]);
        assert_eq!(tokenize("  \n "), Vec::<String>::new());
        assert_eq!(tokenize(r#""""#), [""]);
    }
}

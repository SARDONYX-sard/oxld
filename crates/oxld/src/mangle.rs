// SPDX-FileCopyrightText: (C) 2026 SARDONYX
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! x86 C name decoration, as it matters to exports.
//!
//! On x86 the compiler turns a C function name into a symbol name that also
//! says how the function is called:
//!
//! ```text
//! int        f(int a, int b)   =>  _f       cdecl (the default): `_` prefix
//! int __stdcall   f(int, int)  =>  _f@8     stdcall (Win32 API): + bytes of arguments
//! int __fastcall  f(int, int)  =>  @f@8     fastcall
//! int __vectorcall f(int, int) =>  f@@8     vectorcall
//! int        f(int, int) (C++) =>  ?f@@YAHHH@Z
//! ```
//!
//! A user writes the plain name `f` in `/EXPORT:f` or a `.def` file; the
//! linker finds the symbol (`_f@8`), but exports the name `f`, which is what
//! `GetProcAddress(h, "f")` asks for. Only a name written decorated (e.g.
//! `_f@8` in `.def`, or `/EXPORT:_f@8` from `__declspec(dllexport)` on a
//! stdcall function) is exported as is.
//!
//! x64 has a single calling convention and no decoration (except C++).
//!
//! Follows lld's `isDecorated`, `undecorate` and `SymbolTable::findMangle`, and
//! LLVM's import library writer (`getNameType`, `replace`), checked against
//! link.exe.
//! SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception (LLVM Project: lld/COFF/Driver.cpp, lld/COFF/SymbolTable.cpp, llvm/lib/Object/COFFImportFile.cpp)

use oxld_coff::import::ImportNameType;

/// Whether `name` is already a symbol name, not a plain C name:
/// e.g. `_f@8`, `@f@8`, `?f@@YAXXZ` (but not `_f`, which may be a C name
/// starting with `_`).
pub(crate) fn is_decorated(name: &str) -> bool {
    name.starts_with('?') || name.contains('@')
}

/// The symbol for a plain C name: `f` => `_f`; a decorated name stays.
pub(crate) fn decorate(name: &str) -> String {
    if is_decorated(name) {
        name.to_string()
    } else {
        format!("_{name}")
    }
}

/// The name in the export table for a (decorated) export name.
///
/// e.g. `_f` => `f`; but `_f@8` (a stdcall name the user wrote decorated)
/// and `@f@8` stay as they are, like link.exe.
pub(crate) fn undecorate(name: &str) -> &str {
    if name.starts_with('_') && name.contains('@') {
        return name;
    }
    name.strip_prefix('_').unwrap_or(name)
}

/// The cdecl name a decorated symbol could stand in for, and its priority
/// when several match (lower wins, in lld's search order):
///
/// - `_f@8` (stdcall) => `_f`, 0
/// - `@f@8` (fastcall) => `_f`, 1
/// - `f@@8` (vectorcall) => `_f`, 2
/// - `?f@@Y...` (C++ function) => `_f`, 3
///
/// e.g. `.def` lists `f`, objects define only `_f@8`: the export uses `_f@8`.
pub(crate) fn plain_name(sym: &str) -> Option<(String, u8)> {
    if let Some(rest) = sym.strip_prefix('?') {
        let (name, tail) = rest.split_once("@@")?;
        return tail.starts_with('Y').then(|| (format!("_{name}"), 3));
    }
    if let Some(rest) = sym.strip_prefix('@') {
        let (name, _) = rest.split_once('@')?;
        return Some((format!("_{name}"), 1));
    }
    if sym.starts_with('_')
        && let Some((name, _)) = sym.split_once('@')
    {
        return Some((name.to_string(), 0));
    }
    let (name, _) = sym.split_once("@@")?;
    Some((format!("_{name}"), 2))
}

/// The import library symbol for an export: the real symbol with the
/// internal name replaced by the export name.
///
/// e.g. `.def` line `plus = add`, where `add` is stdcall:
/// `replace("_add@8", "_add", "_plus")` => `_plus@8`. For fastcall the `_`
/// is not in the symbol: `replace("@add@8", "_add", "_plus")` => `@plus@8`.
pub(crate) fn replace(sym: &str, from: &str, to: &str) -> Option<String> {
    let (from, to) = match sym.find(from) {
        Some(_) => (from, to),
        None => (from.strip_prefix('_')?, to.strip_prefix('_')?),
    };
    let pos = sym.find(from)?;
    // `pos + from.len() <= sym.len()`: `from` was found at `pos`.
    Some(format!("{}{to}{}", &sym[..pos], &sym[pos + from.len()..]))
}

/// How an importer derives the export name from the import library symbol,
/// as link.exe chooses it:
///
/// - `_f@8` exported as `_f@8`: [`ImportNameType::Name`] (as is);
/// - `_f` exported as `f`: [`ImportNameType::NoPrefix`] (drop `_`/`@`/`?`);
/// - `_f@8` exported as `f`: [`ImportNameType::Undecorate`] (also drop `@...`).
pub(crate) fn import_name_type(symbol: &str, export: &str) -> ImportNameType {
    if symbol == export {
        ImportNameType::Name
    } else if symbol.strip_prefix(['_', '@', '?']) == Some(export) {
        ImportNameType::NoPrefix
    } else {
        ImportNameType::Undecorate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoration_rules() {
        assert_eq!(decorate("f"), "_f");
        assert_eq!(decorate("_f@8"), "_f@8");
        assert_eq!(decorate("?f@@YAXXZ"), "?f@@YAXXZ");

        assert_eq!(undecorate("_f"), "f");
        assert_eq!(undecorate("_f@8"), "_f@8");
        assert_eq!(undecorate("@f@8"), "@f@8");

        assert_eq!(plain_name("_f@8"), Some(("_f".into(), 0)));
        assert_eq!(plain_name("@f@8"), Some(("_f".into(), 1)));
        assert_eq!(plain_name("f@@8"), Some(("_f".into(), 2)));
        assert_eq!(plain_name("?f@@YAHH@Z"), Some(("_f".into(), 3)));
        assert_eq!(plain_name("?f@C@@QAEXXZ"), None, "a member function");
        assert_eq!(plain_name("_f"), None);

        assert_eq!(replace("_add@8", "_add", "_plus").unwrap(), "_plus@8");
        assert_eq!(replace("@add@8", "_add", "_plus").unwrap(), "@plus@8");
        assert_eq!(replace("_x", "_y", "_z"), None);

        assert_eq!(import_name_type("_f@8", "_f@8"), ImportNameType::Name);
        assert_eq!(import_name_type("_f", "f"), ImportNameType::NoPrefix);
        assert_eq!(import_name_type("_f@8", "f"), ImportNameType::Undecorate);
        assert_eq!(import_name_type("@f@4", "f"), ImportNameType::Undecorate);
    }
}

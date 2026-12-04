# Command-line options

oxld takes link.exe's command line. This page lists the options it handles.

> [!NOTE]
> The code is the source of truth. If this page and the code disagree, the
> code wins:
>
> - [crates/oxld/src/config/parse.rs](../../crates/oxld/src/config/parse.rs):
>   every command-line option, in one `match` (`Config::parse`).
> - [crates/oxld/src/config/mod.rs](../../crates/oxld/src/config/mod.rs):
>   what each option means, its range and default (the `Config` fields'
>   doc comments).
> - [crates/oxld/src/config/directives.rs](../../crates/oxld/src/config/directives.rs):
>   options embedded in objects (`.drectve`).
> - [crates/oxld/src/config/guard.rs](../../crates/oxld/src/config/guard.rs):
>   `/GUARD` values.

## Syntax

- Options are case-insensitive and may start with `/` or `-`
  (`/OUT:a.exe`, `-out:a.exe`).
- Any other argument is an input file: objects, libraries, `.res` and `.def`
  files (a `.def` input works like `/DEF:`).
- `@file` response files (UTF-8 or UTF-16) and the `LINK` / `_LINK_`
  environment variables are expanded like link.exe does.
- Unknown options print warning `LNK4044` and are ignored, like link.exe.

## Output

- `/OUT:file`: output name. Default: the first input's name with `.exe`
  (`.dll` with `/DLL`).
- `/DLL`: build a DLL.
- `/ENTRY:symbol`, `/NOENTRY`: entry point; by default inferred from `main`,
  `wmain`, `WinMain`, `wWinMain` or `/DLL`, like link.exe.
- `/SUBSYSTEM:name[,major.minor]`: e.g. `CONSOLE`, `WINDOWS`.
- `/MACHINE:{X64|X86|ARM64|ARM}`: default from the inputs. Only X64 and X86
  are implemented.

## Exports and imports

- `/EXPORT:entry[=internal][,@ordinal[,NONAME]][,DATA|PRIVATE]`
- `/DEF:file`: module-definition file.
- `/IMPLIB:file`, `/NOIMPLIB`: import library for the exports.
- `/DELAYLOAD:dll`: load `dll` on first call (`delayimp.lib` provides the
  helper). `/DELAY:{UNLOAD|NOBIND}` is accepted and ignored.

## Manifest

- `/MANIFEST[:{EMBED[,ID=n]|NO}]`
- `/MANIFESTUAC[:{NO|fragment}]`
- `/MANIFESTDEPENDENCY:dependency`
- `/MANIFESTFILE:file`
- `/MANIFESTINPUT:file`: not supported yet; warns.

## Image header

- `/BASE:address`, `/FIXED[:NO]`, `/DYNAMICBASE[:NO]`, `/HIGHENTROPYVA[:NO]`
- `/NXCOMPAT[:NO]`, `/LARGEADDRESSAWARE[:NO]`, `/TSAWARE[:NO]`
- `/STACK:reserve[,commit]`, `/HEAP:reserve[,commit]`
- `/VERSION:major[.minor]`, `/OSVERSION:major[.minor]`
- `/RELEASE`: write the checksum.
- `/CETCOMPAT[:NO]`, `/DEPENDENTLOADFLAG:n`, `/FUNCTIONPADMIN[:n]`

## Libraries and symbols

- `/LIBPATH:dir`: library search directory. Libraries are searched in the
  current directory, `/LIBPATH:` directories, then the `LIB` environment
  variable.
- `/DEFAULTLIB:lib`, `/NODEFAULTLIB[:lib]`
- `/WHOLEARCHIVE[:lib]`: load every member of `lib` (or of every
  command-line library), not only the members that define a needed symbol.
- `/INCLUDE:symbol`: treat `symbol` as referenced.
- `/ALTERNATENAME:from=to`: use `to` if `from` is not defined.
- `/MERGE:from=to`: merge output section `from` into `to`.
- `/FORCE`: write the output despite unresolved or duplicate symbols.

## Optimization

- `/OPT:{REF|NOREF|ICF[=n]|NOICF|LBR|NOLBR}`, comma-separated. `REF` and
  `ICF` are on by default without `/DEBUG`, like link.exe. `LBR` is ignored.

## Security

- `/GUARD:{CF|NO|LONGJMP|NOLONGJMP|EHCONT|NOEHCONT}`: Control Flow Guard.
- `/SAFESEH[:NO]`: x86 SafeSEH handler table.

## Link-time optimization

See [the readme](../../readme.md#link-time-optimization).

- `/OPT:LLDLTO=n`: LLVM optimization level, 0 to 3 (default 2).
- `/MLLVM:option`: an LLVM option.
- `/LTOLIBRARY:path`: the `LTO.dll` to use.

## Debug information

- `/DEBUG[:NONE]`, `/PDB:file`, `/PDBALTPATH:path`
- `/MAP[:file]`, `/MAPINFO:EXPORTS`

## Diagnostics

- `/VERBOSE`: print how each symbol was resolved.
- `/TIME`: print how long each phase took.
- `/WX[:NO|:nnnn,...]`: treat warnings (or only these) as errors.
- `/IGNORE:nnnn,...`: hide these warnings.

## Reproducible output

- `/Brepro`: write 0 as the header's `TimeDateStamp` instead of the
  current time.

## Accepted and ignored

These are accepted without a warning but have no effect:

`/NOLOGO` `/DELAY` `/INCREMENTAL` `/ERRORREPORT` `/ALLOWISOLATION` `/TLBID`
`/LTCG` `/DEBUGTYPE` `/NATVIS` `/PROFILE` `/NOCOFFGRPINFO`
`/EMITTOOLVERSIONINFO` `/PDBCOMPRESS` `/SOURCELINK` `/INFERASANLIBS`
`/THROWINGNEW` `/EDITANDCONTINUE` `/PDBSTRIPPED`

## In objects (`.drectve`)

Compilers embed some options in objects, e.g. `cl /MT` adds
`/DEFAULTLIB:LIBCMT`. oxld applies these:

- `/DEFAULTLIB` `/NODEFAULTLIB` `/INCLUDE` `/ALTERNATENAME` `/MERGE`
  `/EXPORT` `/MANIFESTDEPENDENCY`
- `/FAILIFMISMATCH:key=value`: error `LNK2038` if two objects disagree, e.g.
  on `_ITERATOR_DEBUG_LEVEL`.
- `/GUARDSYM:symbol[,flags]`: Control Flow Guard flags for a symbol.

These are accepted and ignored: `/SECTION` `/EDITANDCONTINUE`
`/THROWINGNEW` `/DISALLOWLIB` `/ENTRY` `/SUBSYSTEM` `/STACK` `/HEAP`
`/RELEASE` `/INCREMENTAL` `/OPT` `/IGNORE` `/CETCOMPAT` `/INFERASANLIBS`
`/DEPENDENTLOADFLAG`. Others warn `LNK4229`.

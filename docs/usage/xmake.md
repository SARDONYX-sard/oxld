# Using oxld with xmake

xmake builds MSVC projects by calling `link.exe` directly, so oxld can take
its place for executables and DLLs.

## Setup

Run xmake from a Visual Studio developer prompt (or after `vcvars64.bat`), and
point the linker and the shared library linker at oxld:

```console
xmake f -p windows -a x64 --ld=link@C:\path\to\oxld.exe --sh=link@C:\path\to\oxld.exe
xmake
```

- `link@` tells xmake to treat the program as `link.exe` and pass it
  link.exe-style flags. With a bare path xmake does not recognize `oxld.exe`
  and falls back to another toolchain (e.g. zig).
- The developer prompt sets `LIB`, where oxld finds the CRT and Windows SDK
  libraries. xmake does not pass its own MSVC environment to a linker given
  with `--ld`, so outside the prompt the link fails with
  `LNK1104: cannot open file 'MSVCRT'`.
- Leave the archiver (`--ar`) alone: static libraries are still made by
  `link.exe -lib`, which oxld does not implement.

The same can be written in `xmake.lua`, per target or for the whole project:

```lua
set_toolset("ld", "link@C:/path/to/oxld.exe")
set_toolset("sh", "link@C:/path/to/oxld.exe")
```

To go back to `link.exe`, reconfigure without the options: `xmake f -c`.

## `/WHOLEARCHIVE`

A common reason to pass extra link flags is a static library whose objects
register themselves from static constructors: nobody references them by name,
so the linker would leave them out. oxld supports `/WHOLEARCHIVE` like
link.exe, e.g. in a rule:

```lua
rule("link_archive_all", function()
    on_config(function(target)
        if target:is_plat("windows") then
            target:add("ldflags", "/WHOLEARCHIVE:" .. path.absolute(target:targetfile()), { force = true })
        end
    end)
end)
```

`/WHOLEARCHIVE:lib` loads every member of `lib` (matched by file name,
case-insensitive, `.lib` optional) and adds `lib` as an input if it is not
one. `/WHOLEARCHIVE` without a value applies to every library on the command
line, but not to default libraries such as `LIBCMT.lib`.

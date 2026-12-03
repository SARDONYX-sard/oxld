# Third-party notices

oxld is an original implementation. Parts of its design were informed by the
following open-source projects. Files whose logic is based on one of them say
so in a header comment with the corresponding SPDX identifier.

| Project | Used as | License (SPDX) |
| --- | --- | --- |
| [LLVM lld (COFF port)](https://github.com/llvm/llvm-project/tree/main/lld/COFF) | Reference for link.exe-compatible behavior: symbol resolution, import tables, section merging defaults, `.pdata` sorting, linker-defined symbols | `Apache-2.0 WITH LLVM-exception` |
| [LLVM `llvm/BinaryFormat/COFF.h`](https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/BinaryFormat/COFF.h) | Cross-check of COFF/PE constant values | `Apache-2.0 WITH LLVM-exception` |
| [mold](https://github.com/rui314/mold) | Overall linker architecture (pipeline, parallel output writing) | `MIT` |

The PE/COFF file format itself is specified by Microsoft:
<https://learn.microsoft.com/windows/win32/debug/pe-format>.

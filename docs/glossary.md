# Glossary

Linker terms used in oxld's code and documentation, explained for Rust
programmers who have not worked on a linker before.

## Image and addresses

### Image

The output file: an `.exe` or `.dll` (PE format). The Windows loader maps it
into memory section by section; the in-memory layout is what most addresses
below refer to.

### Section

A named block of the image with one kind of content and one set of
permissions, e.g. `.text` (code, executable), `.rdata` (read-only data),
`.data` (writable data). Object files have many small sections, such as
`.text$mn` or `.CRT$XCU`; the linker merges them into a few big ones by
dropping the part after `$`. See [Sections](#sections) for the common ones.

### RVA (relative virtual address)

The name, word by word:

- _virtual address_ (VA): an address in the process's virtual memory, i.e.
  an ordinary pointer value such as `0x7ff6_0000_1010`.
- _relative_: counted from the start of the image instead of from 0.

```text
VA (the real address) = ImageBase + RVA
```

`ImageBase` is where the image starts in memory. The image may be loaded at
a different address on each run (ASLR), so the file stores RVAs. They stay
valid wherever the image ends up. For example, `main` at RVA `0x1010` with
the image loaded at `0x7ff6_0000_0000` runs at `0x7ff6_0000_1010`. Most
tables in a PE file (imports, exports, the CFG tables) hold RVAs.

Rust analogy: an index into a slice instead of a raw pointer into it.

### RIP-relative addressing

An x64 instruction encoding that addresses memory relative to the
instruction itself. `rip` is the instruction pointer register:

```text
lea rax, [rip + disp32]   ; rax = address of the next instruction + disp32
```

Both an RVA and a RIP-relative operand avoid absolute addresses, but they
differ in who uses them and what they count from:

- An RVA is a value in the file's tables. It counts from the image start,
  and the Windows loader reads it.
- A RIP-relative operand is part of an instruction. It counts from the next
  instruction, and the CPU adds it at run time.

The linker computes the displacement from RVAs (a `REL32` relocation):

```text
disp32 = RVA(target) - (RVA(instruction) + instruction length)
```

Code and target are in the same image, so their distance is the same at
any load address, and no base relocation is needed.

32-bit x86 has relative `call`/`jmp` (`E8`/`E9` + rel32), but no
RIP-relative data access. It uses absolute addresses plus base relocations
instead (see below). ELF systems use a different trick: `call` the next
instruction, `pop` the return address to learn the current position, then
`lea` from there.

### Base relocation

The places that store a full address (a VA) instead of an RVA:

- absolute operands in 32-bit x86 code, e.g. `mov eax, [0x00403000]`
  (`DIR32` relocation);
- pointers stored in data, on x64 too, e.g. a vtable entry or a `static`
  holding a function pointer (`ADDR64` relocation). Data is not an
  instruction, so it cannot be RIP-relative.

The linker writes these addresses as if the image were loaded at its
preferred `ImageBase`, and lists their locations in the `.reloc` section. If
Windows loads the image elsewhere, it adds the difference to each listed
location. oxld builds the list in `writer::build_base_relocs`.

## Sections

The sections of a typical x64 image, with Rust examples of what ends up in
them.

### Code and data

- `.text`: machine code (executable, read-only).
- `.rdata`: read-only data, e.g. the bytes of a string literal or a `const`
  lookup table. The linker also merges several of its own tables into it:
  imports (`.idata`), exports (`.edata`), unwind info (`.xdata`) and the CFG
  tables.
- `.data`: writable data with a non-zero initial value, e.g.
  `static mut COUNT: i32 = 5;`. The file holds the initial bytes
  (`05 00 00 00`), and the program may overwrite them.
- `.bss`: writable data that starts as all zeros, e.g.
  `static mut BUF: [u8; 4096] = [0; 4096];`. The file holds only its size;
  the loader provides zero-filled memory. link.exe and oxld place it at the
  end of `.data`.

### Linker-generated tables

- `.idata`: imports (the IAT and the names of the imported functions).
- `.edata`: exports of a DLL (names, ordinals and RVAs of its functions).
- `.reloc`: base relocations (see [Base relocation](#base-relocation)).
- `.rsrc`: resources such as icons, version info and the manifest.
- `.tls`: initial values of thread-local variables (Rust's `thread_local!`
  can use it).
- `.CRT$XCA` to `.CRT$XCZ`: pointers to C++ global constructors. Pieces are
  sorted by the full name, so the `.CRT$XCU` entries land between the start
  marker in `.CRT$XCA` and the end marker in `.CRT$XCZ`, and the C runtime
  calls everything in between at startup.
- `.00cfg`: pointers to the Control Flow Guard check functions.

### Unwind info: `.pdata` and `.xdata`

When an exception is thrown (a C++ `throw`, a Rust panic that unwinds, or a
Windows SEH exception), the OS walks back through the callers. To do that it
must know how each function set up its stack frame. On Windows x64 that
information is in `.pdata` and `.xdata`; ELF (Linux) uses `.eh_frame`
instead.

Take this function:

```text
RVA 0x1000:  48 83 EC 28    sub rsp, 0x28    ; prolog: reserve 0x28 bytes of stack
             ...body...
             48 83 C4 28    add rsp, 0x28
             C3             ret
RVA 0x1020:  (next function)
```

`.pdata` is an array of 12-byte entries (`RUNTIME_FUNCTION`), one per
function:

```text
00 10 00 00 | 20 10 00 00 | 00 20 00 00
start RVA     end RVA       RVA of its unwind info in .xdata
0x1000        0x1020        0x2000
```

The entries must be sorted by start address, because the OS binary-searches
them to find the function that contains an instruction. oxld sorts them in
`sort_exception_table`.

`.xdata` holds the unwind info (`UNWIND_INFO`), a record of what the prolog
did:

```text
01  04  01  00 | 04  42
│   │   │   │    │   └ operation 0x2 = small stack allocation (UWOP_ALLOC_SMALL),
│   │   │   │    │     size (4 + 1) * 8 = 0x28
│   │   │   │    └ the operation ends at prolog offset 4
│   │   │   └ no frame register (such as rbp)
│   │   └ 1 operation
│   └ the prolog is 4 bytes long
└ version 1, no flags
```

To unwind, the OS finds the function in `.pdata`, reads its `.xdata`, and
undoes the prolog operations in reverse (here: add 0x28 to `rsp`). That
yields the caller's `rsp` and return address, and the walk goes on from
there.

A function with C++ `try`/`catch` also has, at the end of its `.xdata`, the
RVA of a handler function (`__CxxFrameHandler4`) and tables that say which
code range each `catch` covers.

ELF's `.eh_frame` describes the same thing with DWARF call frame
information, a general bytecode that can describe the frame at every
instruction. The Windows format is simpler: it only records the prolog's
operations, so that they can be replayed backwards.

## Symbols

### Symbol

A name with an address: a function or a global variable. An object file
_defines_ some symbols and _references_ (uses) others. Linking connects each
reference to its definition.

### Relocation

An entry in an object file meaning "patch the bytes at this offset with the
address of that symbol". The compiler emits one wherever it does not know an
address yet. For example, `call foo` is emitted as `e8 00 00 00 00` plus a
relocation; the linker fills in the distance to `foo` once `foo` has been
placed.

### COMDAT

A section that may appear in several object files, of which the linker keeps
only one copy. C++ needs this: an `inline` function or a template
instantiation such as `std::vector<int>::push_back` is compiled into every
`.obj` that uses it, but the program should contain it once. It works like
deduplication by name:

```rust
// Conceptually, for each COMDAT name:
let kept = copies.first(); // the others are discarded
```

The _selection_ field of a COMDAT says how duplicates are handled:

- `ANY`: keep any one copy.
- `NODUPLICATES`: a second copy is an error.
- `ASSOCIATIVE`: keep this section exactly when another section is kept,
  e.g. the unwind info of an inline function.

`cl /Gy` puts every function into its own COMDAT, so that `/OPT:REF` can drop
unused functions one by one.

### Weak external / alternate name

A reference with a fallback: "use `foo` if somebody defines it, otherwise
`foo_default`".

## Imports (calling a DLL)

### IAT (import address table)

An array of function pointers in the image, one per imported function. It is
empty in the file; the Windows loader fills it in at startup, once it knows
where each DLL was loaded:

```rust
static mut IAT: [fn(u32); N] = [/* written by the loader */];
```

Code calls DLL functions through it: `call [IAT + 3*8]`, i.e.
`(IAT[3])(code)`.

### Thunk

A tiny forwarding function, usually a single instruction:

```rust
fn ExitProcess(code: u32) { IAT[3](code) } // machine code: jmp [IAT[3]]
```

The compiler emits `call ExitProcess` when it does not know that the function
lives in a DLL (it was not declared `__declspec(dllimport)`). The linker then
supplies this thunk as the call target.

### Delay loading (`/DELAYLOAD`)

Loading a DLL only when one of its functions is first called, instead of at
startup. The IAT slot first holds the address of a **load thunk**. On the
first call it loads the DLL, writes the real address into the slot and jumps
there; later calls go straight to the function. This is similar to Rust's
`OnceLock`.

## Optimizations

### `/OPT:REF`

Removes functions and data that nothing references (like dead-code
elimination, at the level of COMDAT sections).

### `/OPT:ICF` (identical COMDAT folding)

Keeps one copy of functions whose machine code is byte-for-byte identical.
Several names then share one address.

### LTO (link-time optimization)

The compiler emits LLVM bitcode instead of machine code, and code generation
runs at link time over the whole program, so it can inline across `.obj`
files. oxld hands the bitcode to `LTO.dll` (see `crates/oxld/src/lto.rs`).

## Security

### Control Flow Guard (CFG, `/GUARD:CF`)

Protects _indirect calls_: calls through a function pointer or a C++ vtable,
like calling an `fn` pointer or a `dyn Trait` method in Rust. An attacker who
overwrites such a pointer could otherwise jump anywhere.

1. The linker writes a table of every valid call target: the RVA of each
   function whose address is taken (see `crates/oxld/src/guard.rs`).
2. At load time, Windows turns the table into a bitmap with 2 bits per 16
   bytes of address space.
3. Code compiled with `/guard:cf` checks the bitmap before each indirect
   call. A target that is not in it ends the process with `0xC0000409`.

```rust
if !valid_targets.contains(&(f as usize)) { fast_fail(); }
f(7);
```

A function missing from the table makes a correct program crash, so the
linker must include every target, e.g. the delay-load thunks.

### CET (Control-flow Enforcement Technology)

The hardware counterpart, in Intel CPUs since Tiger Lake (11th gen) and AMD
CPUs since Zen 3:

- _Indirect Branch Tracking_ (IBT): an indirect call must land on an
  `endbr64` instruction, which the compiler puts at the start of each function
  that may be called indirectly. It has the same goal as CFG, but the CPU does
  the check. Windows protects user-mode programs with CFG rather than IBT.
- _Shadow stack_: the CPU keeps a second, protected copy of return
  addresses, so `ret` cannot be redirected. CFG does not cover returns.
  `/CETCOMPAT` marks an image as compatible with it.

## Map file (`/MAP`)

A text listing of where every section piece and symbol ended up, for humans
(e.g. "which function contains crash address X?"). In each symbol line:

- `0001:00000010`: output section 1, offset `0x10`.
- `f`: the symbol is a function.
- `i`: roughly, an inline function or one merged by `/OPT:ICF`. link.exe does
  not document this flag, and oxld approximates it. It is informational only.
- `LIBCMT:exe_main.obj`: object `exe_main.obj` from library `LIBCMT.lib`.

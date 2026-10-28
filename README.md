# GhiStabs 🐉🗡️
[![GitHub Release](https://img.shields.io/github/v/release/unusual-thoughts/ghistabs?sort=date&color=blue)](https://github.com/unusual-thoughts/ghistabs/releases)
[![Ghidra 12.1.3](https://img.shields.io/badge/Ghidra-12.1.3-green?logo=redragon)](https://github.com/unusual-thoughts/ghistabs/releases)
[![Ghidra 12.0.4](https://img.shields.io/badge/Ghidra-12.0.4-orange?logo=redragon)](https://github.com/unusual-thoughts/ghistabs/releases)
[![Ghidra 11.4.3](https://img.shields.io/badge/Ghidra-11.4.3-orange?logo=redragon)](https://github.com/unusual-thoughts/ghistabs/releases)
[![Ghidra 10.4](https://img.shields.io/badge/Ghidra-10.4-red?logo=redragon)](https://github.com/unusual-thoughts/ghistabs/releases)

A toolkit for [**STABS**](https://sourceware.org/gdb/onlinedocs/stabs.pdf) debug info, built on
Ghidra, which ships no stabs support of its own. Load a binary carrying stabs (in `.stab` / `.stabstr` sections or in the symbol table) and the
**Stabs Importer** analyzer picks it up during auto-analysis.

A staged pipeline decodes the raw records, parses each declaration, and joins the per-CU fragments into one program-wide model. Everything the compiler recorded lands in the program: data types, function signatures, parameters and locals, C++ classes and vtables, constants, source maps, and more. A further pass can export the original source files back out.

## Background
**STABS** (also called **DBX**, after the original BSD debugger it was written for) is an ancient
text-based predecessor to DWARF, named for the *Symbol TAble Strings* it places the debug info in.

It was the default debug symbol format `-g` gave you for the prehistoric a.out binary format,
as well as ELF targets until they moved to DWARF-2 in gcc **3.1** (2002), while Cygwin and MinGW
targets kept it until **4.3.0** (2008). So stabs found in the wild are often old MinGW .exe's,
whose records Ghidra leaves sitting in the section unparsed.

Stabs was never standardized, each UNIX vendor having their own dialect, and gcc itself emitted it
differently across two decades of releases, so there is quite a bit of interpreting to do.
`ghistabs` parses the grammar in full and resolves the fragments into one whole-program type
graph across compilation units - then reconciles that against what Ghidra independently worked out
about the binary: demangled names, discovered layouts, symbols, calling conventions, decompiled
bodies.

## Supported configurations

|                       | Supported                                                                                                                                                                                             |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Ghidra**            | **10.4 - 12.1.3**                                                                                                                                                                                     |
| **Binary containers** | **PE/COFF**, **ELF** and **a.out**                                                                                                                                                                    |
| **Instruction sets**  | `i386` / `x86-64` / 32-bit `sparc`                                                                                                                                                                    |
| **Compiler**          | **gcc**, on both Unix and Cygwin/MinGW targets, up to gcc **12** (`-gstabs` was deprecated in 12 and removed outright in 13). Stabs produced by other compilers are out of scope but may mostly work. |
| **Languages**         | **C** and **C++** from at least gcc **2.5.8** (1994). Both the old GNU v2 and Itanium (introduced in GCC 3.0) ABIs                                                                                    |
| **Formats**           | `-gstabs` and `-gstabs+` alike                                                                                                                                                                        |
| **Also**              | object files and linked images alike, and images whose  symbol table has been stripped, provided the stabs themselves survive.                                                                        |

## Outputs
Every stage of the pipeline can be exported as JSON: the records decoded from the section bytes,
the parsed symbol declarations from each `name:descriptor` string, the whole-program type graph
those merge into, and the Ghidra data types, functions, etc it materializes. `ghistabs` also runs
as a **standalone headless CLI**, requiring only a Ghidra install and no GUI or project workflow.

It can also **recreate quasi-original C/C++ source code**: one file per original source file with
line-aligned `#include`s, typedefs and full struct/union/enum/class bodies, globals and statics
under their declared types and with their initializers, and decompiled function bodies whose
signatures, parameter names, local names and types are the ones the compiler recorded.

## What it gives you

- **The full type graph.** Structs, unions, enums, typedefs, pointers, references, arrays and
  function pointers, deduplicated across the whole program. Types are categorized by source file
  (with common parent directory stripped), and by C++ namespace, with standard library types under `/std/…`
- **Real function signatures.** Return types and full parameters, applied to every function
  the compiler described
- **Named, typed locals and parameters.** Both stack slots and register variables
  recover their source names and types, replacing default decompiler names like `local_1c` or `uVar3`.
- **Proper C++ classes.** Class namespaces with their methods inside them, taking a properly typed `this`.
  Class structures contain their base classes and vtable pointers at their true offsets.
  vtables are built and applied at their symbol location, and vtable struct types with full
  method signatures.
- **Data laid out and named.** Globals and statics defined at their addresses with their real
  types; C strings defined where pointers lead; static class members reconnected to the symbols
  they were emitted as.
- **Constants.** Compile-time constants become equates, so a bare `0x1F4`
  in the listing can be displayed as `Timeout::DEFAULT_MS`, and are additionally collected into
  enum datatypes (grouped by namespace and width) you can apply to fields and parameters.
- **Source map.** Lexical scopes are annotated, and line number mappings are imported into Ghidra.
  Source file to header import transforms too.

On a C++ binary the mangled symbols already carry a lot on their own: `_ZN3app4Conn4sendEPKcj`
demangles to `app::Conn::send(char const*, unsigned int)` - namespace, class, method and parameter
types, with no debug info at all. What the mangling never encodes is the return type, parameter
names, the type of a data symbol, and anything about layout: field names and offsets, enum values,
typedefs, and which methods are virtual and in what slot order. That is the gap this fills, and
Ghidra's own demangler output is reconciled against the imported types, so its synthesized
placeholder structs are replaced by the real definitions rather than competing with them.

## Install

Grab a prebuilt zips on the [releases page](https://github.com/unusual-thoughts/ghistabs/releases)
for one of the supported Ghidra versions. Or build your own, which lands in `dist/`. Then either

- **Ghidra GUI:** `File > Install Extensions… > +`, pick the zip, restart Ghidra; or
- **Gradle:** `./gradlew :installExtension` (builds and unpacks straight into your Ghidra user
  extensions dir, e.g. `~/.config/ghidra/ghidra_12.1.2_DEV/Extensions`; set `GHIDRA_USER_DIR`
  to override), then restart Ghidra.

The ghistabs zip carries the C++ analyzers and the Class Hierarchy window with it, so it is the only
one to install. The ghicpp zip (`ghicpp/dist/`) is those alone, for binaries without stabs.

## Building

Requires a Ghidra install and a JDK toolchain >=21 from Ghidra 11, or >=17 for 10.x. The
API differences between releases are absorbed by ghidrakt's `src/main/kotlin-pre*` /
`kotlin-since*` compat source sets, selected by the version of the install you build against: the
other projects reach its shims through `import ghidrakt.compat.*`;
releases are cut for Ghidra 10.4, 11.4.3, 12.0.4 and 12.1.3.

Three Gradle projects, each depending on the one below it:

- `ghistabs` (the root): the stabs import, render, exporters and CLI, an extension;
- `ghicpp/`: the C++ class recovery, the gcc/MinGW fix-ups and the Class Hierarchy window, an
  extension the ghistabs zip bundles;
- [`ghidrakt/`](ghidrakt/README.md): the Ghidra and Kotlin extensions and the diagnostics both build on, a library.

```bash
export GHIDRA_INSTALL_DIR=/opt/ghidra   # or pass -PGHIDRA_INSTALL_DIR=...
./gradlew buildExtension                # zips under dist/ and ghicpp/dist/
./gradlew :installExtension             # build + install ghistabs into the Ghidra user dir
./gradlew buildCli                      # standalone headless CLI at build/libs/ghistabs
./gradlew test                          # unit tests (see TESTING.md for the other tiers)
./gradlew ghidraJavadocZip              # javadoc of every Ghidra module, see below
```

Ghidra's own API javadoc (`docs/GhidraAPI_javadoc.zip`) covers only the modules whose build applies
`gradle/javadoc.gradle`, less what they exclude: none of MicrosoftCodeAnalyzer, PDB or the demanglers,
nor Base's `ghidra.app.plugin.core`. `ghidraJavadoc` builds it from every `*-src.zip` of the install
instead, into `build/ghidra-javadoc/api`, follows the system's dark mode, and marks what the official
javadoc leaves out: a banner naming the module on the page, and dotted orange links to it.

## Using it in Ghidra

### The Stabs Importer analyzer

Runs automatically during auto-analysis on any program carrying stabs - `.stab` / `.stabstr`
blocks on PE and ELF, `.symtab` / `.strtab` on a.out - at `LOW_PRIORITY`, after Ghidra's
demangler, whose output it builds on. It imports **once per program**: a `Stabs Imported` flag is stored in the program info, so
re-analysis won't redo the work. Also available as one-time analysis
(`Analysis > One Shot`).

Options (`Analysis > Auto Analyze… > Stabs Importer`):

| Option                                   | Default      | Effect                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ---------------------------------------- | ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Reconstruct C++ classes**              | on           | Class namespaces, this-typed member methods, `<Class>_vftable` structs at `_ZTV`. Off leaves plain structs - member calls lose `this`/args and virtual calls stay unresolved.                                                                                                                                                                                                                                                                                              |
| **Apply scope plate comments**           | on           | Plate comments at lexical scopes where `N_LBRAC`/`N_RBRAC` info exists.                                                                                                                                                                                                                                                                                                                                                                                                    |
| **Shorten templated names via typedefs** | off          | Rewrite template *arguments* onto their shorter typedef aliases (`vector<basic_string<char, …>, …>` → `vector<string>`), recursively. Renames the parent datatype itself, and its class namespace to match so methods keep a typed `this`, so is less faithful to the compiled/mangled type names. A type that is itself a typedef's target is left alone.                                                                                                                 |
| **Fold source-file spellings**           | on           | Collapse gcc's two spellings of one physical header (full include path vs bare `#include "x.h"`) onto one rendered output file, by unique basename.                                                                                                                                                                                                                                                                                                                        |
| **Overlay `.stab` section structs**      | on           | Decode every `.stab` entry into a `StabRecord` struct with references into `.stabstr` and back to the code/data it describes.                                                                                                                                                                                                                                                                                                                                              |
| **Virtual function pointer model**       | `SPLIT_BASE` | Where a polymorphic class's `{vfptr}` comes from. `SPLIT_BASE` gives every polymorphic class its own, typed to its own vftable, embedding the primary base as that base's fields without the vptr, so virtual calls resolve to named slots. `INHERITED` keeps one on the root of each hierarchy, shared through the base subobject - derived slots then sit past the end of the root's vftable and virtual calls render as `vfptr[N].field`. See [gcc 2.x C++](#gcc-2x-c). |
| **Minimum log level**                    | `INFO`       | Floor for diagnostics: warnings and errors go to the analysis log, the rest to the application log. Bookmarks and counters are emitted regardless.                                                                                                                                                                                                                                                                                                                         |
| **Source roots**                         | none         | `;`-separated local checkouts of the sources this binary was built from; each recorded source directory found under a root becomes a directory transform, so paths resolve to real files. The **Browse** button picks directories only, multi-selects, and appends to the list. Read at import time - adding a root later needs a re-import.                                                                                                                               |

Diagnostics land in three places: the logs (filtered by the log level: warnings and errors in the
analysis **MessageLog**, which Ghidra shows when analysis ends, the rest in the application log),
an **`Analysis` bookmark** at every addressed diagnostic, and a summary of counters at the
end of the import.

### `Tools > Stabs`

- **Re-import** - clears the `Stabs Imported` flag and re-runs auto-analysis, so the importer
  runs again over the current program. Use it after changing analyzer options. Enabled only
  when the program actually has `.stab`/`.stabstr` blocks.

### `Window > Class Hierarchy`

A read-only tree of the program's C++ classes, each under its namespace.

![Class Hierarchy window on hello_elf_gcc34](src/main/help/help/topics/Stabs/images/ClassHierarchy.png)

Each class expands into its direct bases, spelled as the base clause would (`virtual Base`,
`private Impl`), and then its members: its vtables, its typeinfo, and its functions and labels.
Overloads carry their parameter types, and constructors and destructors their variants
(`[complete]`, `[base]`, `[deleting]`). The icons' colours say what kind of class each one is
(abstract, virtual base, nested, found without stabs), and what is known of each member (access,
virtual or static, const). The tree can also be inverted, so that each class expands into the
classes derived from it.

Where the information comes from:

- **Classes and bases from the stabs.** These are exactly as gcc stated them, with virtuality and
  access, gcc 2.x included. The import records them in the program, so programs imported before
  this window existed need a **Re-import**.
- **Classes found by the vtable sweep.** A class with no stabs, such as one from libstdc++ or a
  binary with no stabs at all, takes its bases from its Itanium typeinfo where there is one.
- **Members.** These are the class namespace's symbols. Access, virtuality and cv-qualifiers come
  from the stabs' method lists. Without stabs, virtuality is read off the vtable slots and
  const/volatile off the mangled name.
- **Constructor and destructor variants.** These come from the Itanium mangled names.
- **Abstract classes.** A class is abstract when one of its vtable slots holds
  `__cxa_pure_virtual`.

Vtables follow Ghidra's RTTI-script naming, so a class with several vftables has
`vftable_for_<Base>` labels and `<Class>_vftable_for_<Base>` structs. The window's controls are
described in its Ghidra help page.

### `File > Export Program…`

Two formats write the reconstructed sources, one file per source file, and they answer different
questions. Requires the importer to have run first.

- **Stabs Source Skeleton** (`.skeleton`) contains everything the debug info places in each file,
  at its original line - typedefs, type bodies, globals, function signatures, every parameter and
  local, plus `// L n @ 0xADDR` address annotations. Nothing is dropped, so misattributions stay
  visible: a declaration gcc's `N_SOL` records filed under the wrong source file is kept and
  tagged `stale N_SOL?` rather than quietly removed. Anonymous aggregates, which have no source
  line to sit on, are appended as a trailing block. Output stays fully source-aligned.

- **Stabs Decompilation** (`.decomp`) is the *readable* view, and declarations give way to code.
  Within each function's line span, Ghidra's decompiled statements are laid out K&R-indented, each
  tagged `/* ⇐ L NN */` with the source line its instructions came from - and everything the
  decompilation already shows is cleared out: address annotations, brace delimiters and local
  declarations are dropped outright, stale fragments sharing a line with real content are purged,
  and anything else stranded on those lines (a type gcc mis-filed here) is demoted to a
  `// stray:` comment carrying its original line's provenance, never code. Real file-scope globals
  keep their line. `#include` lines are reconstructed and trailing blank lines trimmed.
  `--elide-sjlj` (default) additionally strips gcc's SjLj exception scaffolding; `--no-elide-sjlj`
  keeps it. Both are no-ops on DWARF-EH (ELF) binaries. `--no-line-numbers` drops the `⇐` tags,
  leaving declarations' trailing `// L NN` tags as they are.

So a line that carried three speculative declarations in the skeleton typically carries one
statement of decompilation in `decomp`, with the rest either gone or demoted to comments. Read the
skeleton when you want to see what the stabs *claimed*; read `decomp` when you want the code.

### Supporting analyzers

Independent of stabs, enabled by default, each re-runnable and available as one-shot analysis. Ghidra runs them in
the order of their priority, earliest first; the Stabs Importer itself runs at `LOW_PRIORITY`.

| Analyzer | Priority | Runs on | What it does |
|---|---|---|---|
| **Itanium RTTI symbols** | `FORMAT_ANALYSIS` + 1 | gcc 3+ | Puts back the `_ZTS`/`_ZTI`/`_ZTV` labels a stripped binary lost, from the RTTI it kept. Runs early, so everything keyed off those symbols sees them. |
| **ARM EHABI landing pads** | `DISASSEMBLY` + 1 | ARM, EHABI (`.ARM.exidx`) | Disassembles the exception landing pads of each function, which only unwinding reaches. 32-bit ARM keeps them in `.ARM.exidx` and `.ARM.extab` instead of `.eh_frame`, so Ghidra's `GCC Exception Handlers` analyzer finds none. Reads each function's LSDA with Ghidra's DWARF EH decoders, and disassembles each pad in the function's ARM or Thumb mode. |
| **In-Function Gap Disassembler** | `FUNCTION_ANALYSIS` + 1 | any | Disassembles undefined bytes *inside* a function's extent: hot/cold split holes and exception landing pads reachable only by unwinding. Only where every byte of the gap decodes cleanly. |
| **GCC SJLJ exception tables** | `LOW_PRIORITY` − 2 | MinGW gcc, SJLJ | Lays the LSDA (`.gcc_except_table` entry) of every function with SJLJ exceptions: header, call-site, action and type tables, typed and commented, labelled `lsda`. Ghidra's `GCC Exception Handlers` finds LSDAs through `.eh_frame`, which an SJLJ binary lacks. The tables are found through the prologue that fills the unwind context, so stripped binaries are covered too. |
| **Filler Byte Condenser** | `LOW_PRIORITY` − 1 | any | Collapses GAS `.p2align` padding in code (NOP idioms and the jump-over-fill form) into `Alignment` data, so it isn't mistaken for undescribed data. |
| **GCC SJLJ unwind context** | `LOW_PRIORITY` + 1 | MinGW gcc, SJLJ | Types each function's unwind context as a local `fc` of type `SjLj_Function_Context`, and the `_Unwind_SjLj_*`, personality and `__cxa_*` calls, so the decompiler shows `fc.call_site = 2` instead of raw stack slots. Each `fc.call_site` store gets a comment saying what its LSDA entry does if the call throws. With stabs, the importer runs it after applying its symbols. |
| **Init and term function arrays** | `LOW_PRIORITY` + 1 | any | Lays the arrays of functions the C runtime calls before `main` and at exit as arrays of pointers: ELF's `.init_array`, `.preinit_array`, `.ctors`, `.fini_array` and `.dtors`, MinGW's `__CTOR_LIST__` and `__DTOR_LIST__` (found by their `-1` headers when stripped), and MSVC's `__xi`, `__xc`, `__xp` and `__xt` arrays (found by the bounds passed to `_initterm` or `_initterm_e` when stripped, which needs those named: imported, or named by Function ID in a static CRT). Defines each function they point at, and names it `INIT_<address>` or `TERM_<address>` when it only has a default name. Laid as arrays, the tables are no vtables to *Vftables from pointer tables*. |
| **C++ method calling convention** | `LOW_PRIORITY` + 1 | any C++ | Makes each class method's convention take `this`: a `__fastcall` that takes nothing in `EDX` becomes the `__thiscall` it is, and a method *Decompiler Parameter ID* committed in custom storage gets its automatic `this` back. The class passes, which run later, do the same to every function they place in a class, virtual functions included. |
| **Non-returning functions (reachability)** | `LOW_PRIORITY` + 1 | any | Marks a function non-returning when every path ends in a call to a non-returning function, such as a project `error()` that calls `exit`. Runs after the importer, which creates most of these functions on a stripped binary. |
| **Struct-return ABI (x86 gcc)** | `LOW_PRIORITY` + 2 | x86:LE:32 gcc | gcc returns a class in memory whenever it is non-trivial for calls, whatever its size, which `x86gcc.cspec` can't express. Reads the callee's stack purge (`RET 0x4` vs bare `RET`) and, where it disagrees with the cspec, moves the function to a derived convention (`__thiscall_memret`, `__cdecl_regret`, …). |
| **GCC C++ vftables** | `LOW_PRIORITY` + 2 | gcc (Itanium `_ZTV…`, gcc 2.x `_vt…`) | Lays a `<Class>_vftable` at every vtable symbol, each slot typed off the function it points at, under the class namespace with the labels Ghidra's RTTI scripts use (`vftable`, `vftable_for_<Base>`, …). With stabs, the importer runs it after its class pass and it leaves those classes alone. |
| **Itanium typeinfo** | `LOW_PRIORITY` + 2 | gcc 3+ | Lays the `__class_type_info`, `__si_class_type_info` or `__vmi_class_type_info` struct its vtable pointer names at every `_ZTI…`, a vmi one's base array sized to its base count. It also fills in the empty structs Ghidra makes for the `this` of the `__cxxabiv1` typeinfo classes' own methods. |
| **MSVC RTTI classes** | `LOW_PRIORITY` + 2 | MSVC / clang-cl PE | Off the RTTI that Ghidra's `Windows x86 PE RTTI Analyzer` laid, each class's bases and vftables go to the class pass the Itanium one shares: it records the bases for the Class Hierarchy window, moves each virtual function into the class that introduced it, and finds constructors and destructors by the vftables they store through `this`, and a destructor that stores none by the deleting destructor that calls it. It names them (`Foo`, `~Foo`, `` `scalar_deleting_destructor' ``) and gives each function it places, virtual functions included, a method's convention as *C++ method calling convention* does. Each class gets a struct where `RecoverClassesFromRTTIScript` files one, of its size (exact from `operator new`, else at least what its bases, vptrs and constructor stores reach), filled as the script fills it: each non-virtual base at its offset, a `vfptr` at each vptr typed to its `<Class>_vftable` or `<Class>_vftable_for_<Base>` struct, a `vbptr` where a constructor stores a vbtable, the virtual bases after, and the fields its constructors store in `<Class>_data`. A struct something else filled, or a second analysis finds filled, is left alone. A base holding a vptr is split around it (`vfptr`, then the base's `<Base>_fields_<from>_<to>`) under its **Virtual function pointer model** option, `SPLIT_BASE` by default as for the importer; `INHERITED` keeps the base whole with its own `vfptr`, typed to the base's vftable. Unlike the importer, which only knows the primary vptr, this splits every base holding one, secondary and virtual ones too. Its **Arrays from fill loops** option, on by default, types a field a constructor fills in a loop counted down from a constant (x86 `rep stos`), or with `memset` of a constant size, as an array. Its **Constructors inlined after new** option, on by default, reads a constructor the compiler inlined after `operator new(size)`: the vptrs stored at the start of what it returns, in order, are bases before the class they build, the last one stored is that class, of the `new` size, and the fields stored and members built there are theirs. Its **Classes of stack objects** option, on by default, gives a class to each object a function builds on its stack with a constructor that stores no vtable. It finds those objects where the exception handling code destroys them: MSVC unwind funclets, gcc cleanup pads and SJLJ receivers. |
| **Itanium RTTI classes** | `LOW_PRIORITY` + 3 | gcc 3+, no stabs | What *MSVC RTTI classes* does, off the Itanium RTTI: classes from the `typeinfo` labels, their bases from the typeinfo, their vtables from *GCC C++ vftables*' `vtable` labels. Its structs are filled alike, each virtual base at the offset the vtable gives, and it has the same **Virtual function pointer model**, **Arrays from fill loops** and **Constructors inlined after new** options. With *Itanium RTTI symbols*, this covers stripped binaries; one with stabs gets its classes from them. |
| **Deferred stack pops (x86)** | `LOW_PRIORITY` + 3 | x86 gcc | Finds where two paths meet with `ESP` apart because gcc left a call's arguments pushed, and pops the dead bytes at that call through a call-site override (`__cdecl_pop16`, …), kept only if the decompiler then makes fewer stores through pointers. Also gives MinGW `_Name@N` import stubs their `N`-byte purge. |
| **Itanium virtual bases** | `LOW_PRIORITY` + 3 | gcc 3+ | Places the virtual bases a class struct lacks, at the offset its `_ZTV` gives, as its typeinfo names them. When nothing defines a virtual base, places the first base of it that something does. The RTTI class passes place virtual bases the same way, MSVC's off the vbtable. With stabs, the importer runs it once its labels are demangled. |
| **Vftables from pointer tables** | `LOW_PRIORITY` + 4 | any C++, off by default | For a program whose RTTI no class analyzer reads, absent or in an unknown format. Finds vtables by their shape: a run of words pointing at functions, beginning at one that code takes the address of (not a call, jump, read or write through it), ending at the next such word, a symbol, data laid other than one plain word, or past two nulls (gcc leaves an abstract class's destructor slots null). Each becomes the `vftable` of a class `Klass_<address>`, laid as a `<Class>_vftable`, and goes through the class pass: slots made functions and moved in, constructors and destructors found by their stores, the class sized and filled. A class's base is the class whose vtable a structor's call on `this` stores, or which introduced the slots its table shares with others, the one with the shortest table, unless it overrides a slot the class inherits from further up. Bases at an offset are not inferred. Its **Classes of member objects** option, on by default, gives a class to each member a constructor builds at `this` + k with a function that stores no vptr (the first called there in a constructor, the last in a destructor). It has no vtable, so it is named `NPKlass_<address>` after its first constructor's address, not a table's, as its struct's description says. It is sized off its constructor's stores and laid in the holding class at k, as is a class with a vtable built there. It also has the **Virtual function pointer model**, **Arrays from fill loops** and **Constructors inlined after new** options. Its classes are evidence for *Method classes from this*, which runs after it. Run it once most of the program is disassembled and its references marked, and again after: a rerun finds tables the code it made refers to, and cuts a table it seeded where code now refers into it; a one-time rerun is followed by one of *Method classes from this*, when it is enabled, with its own options. |
| **Method classes from this** | `LOW_PRIORITY` + 5 | any C++ | Moves each unnamed global function whose first argument comes in where `this` does into the class of the objects its callers pass it. The evidence is the classes the class record holds: a method of one calling on its own `this` or on the member object or base its class's struct lays at an offset into it, or any function calling on an object it built with one of their constructors. A method is also called on its derived classes' objects, so where callers pass several classes it goes to the one they all lead to through the bases they share their address with (non-virtual, at offset 0), and nowhere where none does. A guess is not evidence for another. Under MinGW gcc before 4.7, which passes `this` on the stack, a `__cdecl` counts too (`this` second when it returns a class in memory), so a free function taking an object first can't be told from a method. Runs after the class passes, *Vftables from pointer tables* included, and leaves an Analysis bookmark on each guess. A rerun over an unchanged program moves nothing more, so a run right after another, with no change by an analyzer, a user or an option between, returns at once. |

#### Runtime functions worth labelling

The class analyzers (*MSVC RTTI classes*, *Itanium RTTI classes* and *Vftables from pointer tables*), and the
Class Hierarchy window, know a few runtime functions by name. An import or a symbol names them already. In a
stripped program with the runtime linked in, they are unnamed `FUN_…`, so label them before running the
analyzers, or rerun the analyzers once they are labelled. A call through a thunk counts as a call to the
function.

| Function | Names it goes by | Used by | Unlabelled |
|---|---|---|---|
| `operator new` | `operator_new`, `operator new`, `??2@YAPAXI@Z`, `_Znwj`, `__builtin_new`, … | The class pass, which every class analyzer runs: a constructor called on what `new(size)` returned sizes its class at least `size`. | Classes are sized only off the furthest field their constructors store, and short of any trailing field they leave unset. |
| `operator delete` | `operator_delete`, `operator delete`, `??3@YAXPAX@Z`, `_ZdlPv`, `__builtin_delete`, … | The class pass: a vtable slot that frees `this` with it is a deleting destructor, and the destructor it calls is found from it. | Each deleting destructor is named a plain destructor, and the destructor it calls is not found. |
| The pure virtual stub | `_purecall` (MSVC), `__cxa_pure_virtual` and `__cxa_deleted_virtual` (Itanium), `__pure_virtual` (gcc 2.x) | The class analyzers leave a slot holding it out: it is not a virtual method of the class, nor a slot two tables share. The Class Hierarchy window shows a class abstract by it, and the slots' override chains skip it. | The stub is taken for a virtual method, and moved into the base the classes holding it share, if they have one. *Vftables from pointer tables* takes the tables holding it in the same slot for a base's and its derived classes', and infers wrong bases off it. No class shows abstract. |
| `memset` | `memset`, `_memset` | The **Arrays from fill loops** option: a constructor's `memset(this + k, c, n)`, with `n` constant, lays an array at k. | Only inline fills (`REP STOSD`, or a store loop) are seen. |

The Gap Disassembler, Filler Byte Condenser and SJLJ exception tables run before the importer, mostly so its data-coverage report doesn't flag
compiler scaffolding as missing.

Ghidra's `RecoverClassesFromRTTIScript` skips any vtable that already has a struct under `/ClassDataTypes`, so after
*GCC C++ vftables* it recovers nothing for those classes and retypes their methods' `this` to an empty placeholder: run it
on a program analysed with that analyzer off and no stabs import. The script also refuses to run at all once `/ClassDataTypes`
exists, and *MSVC RTTI classes*, *Itanium RTTI classes* and *Itanium typeinfo* all file structs there: turn them off too.

## Headless CLI

`./gradlew buildCli` emits a self-contained launcher at `build/libs/ghistabs` that boots
Ghidra, loads a binary and runs full auto-analysis plus the stabs import - no GUI, no Ghidra
project. (`./gradlew runCli -Pargs="…"` runs the same entry point in-process.)

Six subcommands share that pipeline and differ in how far down it they go:

```bash
build/libs/ghistabs skeleton myprogram.exe -d out/skeletons
build/libs/ghistabs decomp   myprogram.exe -d out/decomps --shorten-typedefs
build/libs/ghistabs dump     myprogram.exe --harvest h.json --registry r.json
build/libs/ghistabs harvest  myprogram.exe --harvest h.json
build/libs/ghistabs parse    myprogram.exe --symbols s.json
build/libs/ghistabs decode   myprogram.exe --records r.json
```

`dump` is the import on its own: it writes the JSON/degradation dumps and stops - no
decompiler, no rendered files, so no `-d`. Use it to inspect what the stabs yielded without
paying for the render. It needs at least one dump option to be worth running, and says so
before Ghidra boots.

Auto-analysis is most of a run. `--save-db FILE` keeps the program as the analysis left it, just
before the stabs import, and `dump`, `skeleton` and `decomp` take that `.gzf` in place of the
binary and go straight to the import:

```bash
build/libs/ghistabs dump   myprogram.exe --save-db myprogram.gzf
build/libs/ghistabs decomp myprogram.gzf -d out/decomps
```

The snapshot holds what this build's analyzers did, so re-save it after changing one.
`--save-db-full FILE` saves the program as the command leaves it instead, stabs import included,
for opening in Ghidra. Given back to the CLI it is imported again, with the same result.

`harvest`, `parse` and `decode` stop earlier still, and **skip auto-analysis entirely**.
They are three stages of the same pipeline:

| Command   | Requires    | Stops at                                                                               |
| --------- | ----------- | -------------------------------------------------------------------------------------- |
| `decode`  | `--records` | binary record decoding.                                                                |
| `parse`   | `--symbols` | parsed Stabs symbol declarations with global IDs and source/function context resolved. |
| `harvest` | `--harvest` | harvested type graph, with function, global etc. symbols per compilation unit.         |

Common options - logging and dumps, the only two things every command does the same way. Every
command takes them after its own name, and `ghistabs --help` lists them as well as each
`ghistabs <command> --help`:

| Option                                                   | Default | Effect                                                                                             |
| -------------------------------------------------------- | ------- | -------------------------------------------------------------------------------------------------- |
| `-v`, `--log-level`                                      | `INFO`  | `DEBUG`/`INFO`/`WARN`/`ERROR`; the log streams live to stderr.                                     |
| `--log FILE`                                             |         | Also write the import log to a file.                                                               |
| `--log-ghidra`                                           | off     | Include Ghidra's own log messages in the stream.                                                   |
| `--records`, `--symbols`, `--harvest`, `--registry` FILE |         | Dump the parsed stab records / symbol declarations / harvest / materialized type registry as JSON. |
| `--degradation-log FILE`                                 |         | Grouped report of every type that materialized to something weaker than the stabs described.       |

`--registry` and `--degradation-log` are products of materialization, so only `dump`, `skeleton` and `decomp` write them.

`--class-hierarchy FILE` (on `dump`, `skeleton` and `decomp`) writes the classes the `Window > Class Hierarchy`
tree shows as JSON: each class's namespace path and id, origin, vtable/typeinfo addresses, struct, abstractness,
bases (by namespace id) and members.

Import options, on the commands that actually import (`dump`, `skeleton`, `decomp`):

| Option                    | Default      | Effect                                                                                                                                                                                        |
| ------------------------- | ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--classes`               | on           | See "Reconstruct C++ classes" above                                                                                                                                                           |
| `--shorten-typedefs`      | off          | See "Shorten templated names via typedefs" above                                                                                                                                              |
| `--fold-sources`          | on           | See "Fold source-file spellings" above                                                                                                                                                        |
| `--vfptr-model MODEL`     | `SPLIT_BASE` | `SPLIT_BASE` or `INHERITED`; see "Virtual function pointer model" above                                                                                                                       |
| `--source-root DIR`       |              | Local checkout of sources the binary was built from, to correlate against (repeatable).                                                                                                       |
| `--disable-analyzer NAME` |              | Turn off every analyzer whose name contains `NAME` (repeatable). Render the same binary with and without one to A/B what it changes.                                                          |
| `--save-db FILE`          |              | Save the program as auto-analysis left it, before the stabs import, as a Ghidra packed database (`.gzf`). Pass that file in place of the binary to skip the analysis.                         |
| `--save-db-full FILE`     |              | Save the program once the command is done with it, import and render included, as a `.gzf` to open in Ghidra. Passed back in place of the binary, it is imported again, with the same result. |

Render options (`skeleton` and `decomp` only):

| Option               | Default  | Effect                                                                                              |
| -------------------- | -------- | --------------------------------------------------------------------------------------------------- |
| `-d`, `--target-dir` | required | Output directory; one file per source, named from the source path.                                  |
| `--var-storage`      | off      | Annotate locals and parameters with their storage.                                                  |
| `--line-aligned`     | off      | Source line n at output line n, blank rows and all, instead of collapsing runs.                     |
| `--elide-sjlj`       | on       | `decomp` only; see above.                                                                           |
| `--line-numbers`     | on       | `decomp` only. `--no-line-numbers` drops the `/* ⇐ L NN */` tags in front of decompiled statements. |

## Bibliography
### Stabs format
There is no standard: stabs is a semi-documented convention, and the two manuals disagree with each other and with what gcc emits.

- *STABS Debug Format*, Menapace, Kingdon & MacKenzie (Cygnus Support): Not official documentation of GNU's conventions,
  but is distributed with binutils
  [PDF](https://sourceware.org/gdb/onlinedocs/stabs.pdf)
- *Stabs Interface*, Sun Microsystems (Sun Studio 11) -
  [PDF](https://web.archive.org/web/20061115071332/http://dsc.sun.com/sunstudio/documentation/ss11/stabs.pdf) - Sun's conventions for STABS
- *AIX Version 7.1: Files Reference*, IBM, §"dbx Stabstrings" (pp. 854–865) -
  [PDF](https://www.ibm.com/docs/en/ssw_aix_71/pdf/filesreference_pdf.pdf) [HTML](https://www.ibm.com/docs/en/aix/7.3.0?topic=formats-xcoff-object-file-format#XCOFF__jtsci131jbau) - IBM's XCOFF/xlC dialect as a formal grammar
- [Stabs](https://en.wikipedia.org/wiki/Stabs) on Wikipedia

### Implementations
Settles what a real binary actually contains when the manuals disagree.

- [`gcc/dbxout.c`](https://gcc.gnu.org/git/?p=gcc.git;a=history;f=gcc/dbxout.c;hb=refs/tags/releases/gcc-12.3.0) -
  the code that emits stabs. Deleted in gcc 13
- [`gdb/stabsread.c`](https://sourceware.org/git/?p=binutils-gdb.git;a=history;f=gdb/stabsread.c;hb=refs/tags/gdb-12.1-release) -
  the parsing side. Also since removed from gdb.
- [`include/aout/stab.def`](https://sourceware.org/git/?p=binutils-gdb.git;a=blob;f=include/aout/stab.def) -
  record-type definition table, still in binutils.
- [gcc 3.1 release notes](https://gcc.gnu.org/gcc-3.1/changes.html) - mentions "The default debugging
  format for most ELF platforms … has changed from stabs to DWARF2."

### Prior art
- [astrelsky/Ghidra-Cpp-Class-Analyzer](https://github.com/astrelsky/Ghidra-Cpp-Class-Analyzer) -
  its *ClassTypeInfo Tree* is the model for `Window > Class Hierarchy`.
- [RidgeX/ghidra-gcc2-stabs](https://github.com/RidgeX/ghidra-gcc2-stabs) - a Ghidra script
  parsing GCC 2.x stabs.
- [chaoticgd/ccc](https://github.com/chaoticgd/ccc) - library and tools for debugging symbols in
  PS2 games, focused on STABS in `.mdebug` sections.
- [uyjulian/stab_debuginfo_utils](https://github.com/uyjulian/stab_debuginfo_utils) - STAB
  parsing and gdb export scripts

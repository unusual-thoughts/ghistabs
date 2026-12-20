# Hello fixtures

`hello.cc` built by every compiler that still emits stabs, plus stripped, no-RTTI and MSVC-ABI builds of it;
`locals.cc` built with each kind of exception handling gcc has (SJLJ, DWARF, ARM EHABI) and under the MSVC ABI.
The C++ tests run on these; the stabs tests in the root project read them here too (`TestBinaries.HELLOS`).

| Fixture                                                | Compiler                                                           | Built in                                                                                                                                                                                                                                                                           | Test                                        |
|--------------------------------------------------------|--------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------|
| `hello_elf_gcc272`                                     | gcc 2.7.2.3, i386, static                                          | `debian/eol:slink`, its `g++272`, `libg++272-dev` and `libc6-dev` debs unpacked with `dpkg-deb -x` (slink's dpkg fails in a container), `-static -fhandle-exceptions`                                                                                                              | —                                           |
| `hello_elf_gcc295`                                     | gcc 2.95.2, i386                                                   | `debian/eol:potato` (`g++`)                                                                                                                                                                                                                                                        | —                                           |
| `hello_elf_gcc32`                                      | gcc 3.2.3, i386                                                    | chroot of sarge's `libc6`, `libc6-dev`, `binutils` and `dash` plus Debian's `gcc-3.2`/`g++-3.2` 3.2.3-9 debs (snapshot.debian.org; sarge dropped 3.2), `g++-3.2` run from `/out`                                                                                                   | —                                           |
| `hello_elf_gcc33`, `_gcc34`                            | gcc 3.3.5 / 3.4.4, i386                                            | `docker run --platform linux/386 debian/eol:sarge` (`g++`, `g++-3.4`)                                                                                                                                                                                                              | —                                           |
| `hello_elf_gcc41` … `_gcc8`                            | gcc 4.1.2 / 4.3.2 / 4.4.5 / 4.7.2 / 4.9.2 / 6.3.0 / 8.3.0, i386    | `debian/eol:` etch / lenny / squeeze / wheezy / jessie / stretch / buster                                                                                                                                                                                                          | —                                           |
| `hello_elf_gcc10`, `_gcc12`                            | gcc 10.2.1 / 12.2.0, i386 PIE                                      | `debian/eol:bullseye` (security via its snapshot.debian.org line), `debian:bookworm`                                                                                                                                                                                               | —                                           |
| `hello_elf_gcc12_stripped`                             | gcc 12.2.0, i386 PIE, no stabs, no symbols                         | `hello_elf_gcc12` through `strip --strip-all -R .stab -R .stabstr -R .comment`                                                                                                                                                                                                     | `ItaniumClassStructsIntegrationTest`        |
| `hello_elf64_gcc13_nortti`                             | gcc 13.3.0, x86-64 PIE, no RTTI, no stabs, symbols                 | Ubuntu 24.04 `g++ -O0 -fno-rtti hello.cc`: the build `hello_elf64_gcc13_nortti_stripped` was stripped from, byte for byte                                                                                                                                                          | `HelloScorecardIntegrationTest`             |
| `hello_elf64_gcc13_nortti_stripped`                    | gcc 13.3.0, x86-64 PIE, no RTTI, no symbols                        | Ubuntu 24.04 `g++ -O0 -fno-rtti hello.cc`, then `strip --strip-all -R .comment`                                                                                                                                                                                                    | `GenericVftableFixtureIntegrationTest`      |
| `hello_gcc345.exe`, `hello_gcc421.exe`                 | MinGW gcc 3.4.5 / 4.2.1, PE32                                      | `debian/eol:etch` / `lenny`, package `mingw32`, `-static`; 4.2.1 then `objcopy --remove-section='.debug_*'`                                                                                                                                                                        | —                                           |
| `hello_gcc421_stripped.exe`                            | MinGW gcc 4.2.1, PE32, no stabs, no symbols                        | `hello_gcc421.exe` through `strip --strip-all -R .stab -R .stabstr -R .comment`                                                                                                                                                                                                    | `MingwClassStructsIntegrationTest`          |
| `hello_gcc323_fullstabs.exe`                           | MinGW gcc 3.2.3, PE32, SJLJ                                        | the MinGW-3.1.0-1 bundle rebuilt from its own sources in a sarge i386 chroot, every target library with stabs: `build_mingw323.sh`, then `mingw32-g++ -gstabs+ -O0 -static`                                                                                                        | —                                           |
| `hello_msvc.exe`                                       | MSVC 19.44 (Visual Studio 2022 17.14), x86, `/Od`, `/MD`, stripped | `cl /c /Od /MD /EHsc /GR /Brepro`, then `link /subsystem:console /Brepro`, both run under Wine; the toolchain is the one [msvc-wine](https://github.com/mstorsjo/msvc-wine)'s `vsdownload.py --major 17` fetches, its CRT, SDK and libraries those `xwin splat --arch x86` fetched | `MsvcClassStructsIntegrationTest`           |
| `hello_msvc_clang.exe`                                 | clang 18, i686-pc-windows-msvc, `-O0`, `/MD`, stripped             | `clang-cl --target=i686-pc-windows-msvc /c /Od /MD /EHsc /GR -Wno-c++11-narrowing -Wno-deprecated-register` with `-imsvc` the CRT and SDK headers `xwin splat --arch x86` fetched, then `lld-link /subsystem:console /brepro` against its libraries                                | `MsvcClassStructsIntegrationTest`           |
| `hello_elf_gcc41_dwarf2`                               | gcc 4.1.2, i386, DWARF 2                                           | the Hello fixtures workflow: `debian/eol:etch` (`g++`), `-gdwarf-2 -O0`                                                                                                                                                                                                            | —                                           |
| `hello_gcc421_dwarf2.exe`                              | MinGW gcc 4.2.1, PE32, DWARF 2                                     | the Hello fixtures workflow: `debian/eol:lenny`, package `mingw32`, `-gdwarf-2 -O0 -static`, libgcc's DWARF kept                                                                                                                                                                   | —                                           |
| `hello_elf_gcc12_dwarf4`, `_dwarf5`                    | gcc 12.2.0, i386 PIE, DWARF 4 / 5                                  | the Hello fixtures workflow: `debian:bookworm` (`g++`), `-gdwarf-4` / `-gdwarf-5 -O0`                                                                                                                                                                                              | —                                           |
| `hello_elf64_gcc13_dwarf4`, `_dwarf5`                  | gcc 13.3.0, x86-64 PIE, DWARF 4 / 5                                | the Hello fixtures workflow: Ubuntu 24.04 `g++ -gdwarf-4` / `-gdwarf-5 -O0`                                                                                                                                                                                                        | `DwarfClassesIntegrationTest` (5)           |
| `hello_elf64_clang18_dwarf4`, `_dwarf5`                | clang 18.1.3, x86-64 PIE, DWARF 4 / 5                              | the Hello fixtures workflow: Ubuntu 24.04 `clang++-18 -gdwarf-4` / `-gdwarf-5 -O0 -Wno-c++11-narrowing -Wno-register`                                                                                                                                                              | `DwarfClassesIntegrationTest` (5)           |
| `crypto_elf_gcc12`, `xml_elf_gcc12`, `box2d_elf_gcc12` | gcc 12.2.0, i386 PIE, stabs                                        | the Library fixtures workflow: `debian:bookworm` (`g++`), `-gstabs+ -O0`, the library rebuilt from source with the same flags                                                                                                                                                      | `DwarfScorecardIntegrationTest` (the truth) |
| `crypto_elf_gcc12_dwarf5`, `xml_…`, `box2d_…`          | gcc 12.2.0, i386 PIE, DWARF 5                                      | the Library fixtures workflow: `debian:bookworm` (`g++`), `-gdwarf-5 -O0`, likewise                                                                                                                                                                                                | `DwarfScorecardIntegrationTest`             |
| `crypto_elf64_gcc13_dwarf5`, `xml_…`, `box2d_…`        | gcc 13.3.0, x86-64 PIE, DWARF 5                                    | the Library fixtures workflow: Ubuntu 24.04 `g++ -gdwarf-5 -O0`, likewise                                                                                                                                                                                                          | `DwarfScorecardIntegrationTest`             |
| `crypto_elf64_clang18_dwarf5`, `xml_…`, `box2d_…`      | clang 18.1.3, x86-64 PIE, DWARF 5                                  | the Library fixtures workflow: Ubuntu 24.04 `clang++-18 -gdwarf-5 -O0`, likewise                                                                                                                                                                                                   | `DwarfScorecardIntegrationTest`             |
| `locals_elf_gcc12_stripped`                            | gcc 12.2.0, i386 PIE, no symbols                                   | `docker run --platform linux/386 debian:bookworm`, `g++ -O0 locals.cc`, then `strip --strip-all -R .comment`                                                                                                                                                                       | `LocalsGcc12IntegrationTest`                |
| `locals_elf64_gcc13_stripped`                          | gcc 13.3.0, x86-64 PIE, no symbols                                 | Ubuntu 24.04 `g++ -O0 locals.cc`, then `strip --strip-all -R .comment`                                                                                                                                                                                                             | `LocalsGcc13IntegrationTest`                |
| `locals_gcc421_stripped.exe`                           | MinGW gcc 4.2.1, PE32, SJLJ, no symbols                            | `debian/eol:lenny`, package `mingw32`, `i586-mingw32msvc-g++ -O0 -static locals.cc`, then `strip --strip-all -R .comment`                                                                                                                                                          | `LocalsMingwIntegrationTest`                |
| `locals_msvc.exe`                                      | MSVC 19.44 (Visual Studio 2022 17.14), x86, `/Od`, `/MD`, stripped | the `MSVC fixtures` workflow on a `windows-2022` runner: `cl /c /Od /MD /EHsc /GR /Brepro`, then `link /subsystem:console /Brepro`                                                                                                                                                 | `LocalsMsvcIntegrationTest`                 |
| `locals_msvc_clang.exe`                                | clang 18, i686-pc-windows-msvc, `-O0`, `/MD`, stripped             | as `hello_msvc_clang.exe`, with the CRT and SDK `xwin --sdk-version 10.0.22621 splat --arch x86` fetched (the 10.0.26100 SDK has no x86 libraries)                                                                                                                                 | `LocalsMsvcClangIntegrationTest`            |
| `locals_elf_aarch64_gcc13_stripped`                    | gcc 13.3.0, AArch64 PIE, no symbols                                | Ubuntu 24.04 `aarch64-linux-gnu-g++ -O0 locals.cc`, then `aarch64-linux-gnu-strip --strip-all -R .comment`                                                                                                                                                                         | `LocalsAarch64IntegrationTest`              |
| `locals_elf_arm_gcc13_stripped`                        | gcc 13.3.0, 32-bit ARM (Thumb-2, EHABI) PIE, no symbols            | Ubuntu 24.04 `arm-linux-gnueabihf-g++ -O0 locals.cc`, then `arm-linux-gnueabihf-strip --strip-all -R .comment`                                                                                                                                                                     | `LocalsArmIntegrationTest`                  |

`build_fixture.sh` holds the gcc and MinGW recipes for any source here, and the Feature fixtures workflow
(`.github/workflows/fixtures-cc.yml`) runs it, one job per toolchain, with cl and clang-cl on a Windows runner. Its
inputs are the source, the toolchains (the named recipes in this table, or versions: `gcc-4.2`, `gcc-3.4@sarge`,
`mingw-4.6`, `clang-cl-17`, `cl-14.38`, which `.github/scripts/plan_fixtures.py` resolves to a Debian i386 release, an
LLVM or an MSVC toolset), and `opt`, `rtti`, `stabs`, `fullstabs` (MinGW 3.2.3's libraries rebuilt with
stabs) and `dwarf` (a DWARF version, built with `-gdwarf-N` instead of stabs, suffix `_dwarfN`); every gcc, MinGW and
clang build comes with a stripped twin, `<fixture>_stripped`. `clang18` is Ubuntu 24.04's clang 18 for x86-64 ELF,
which emits no stabs. `debian/eol:sarge` has no i386
image, so sarge's toolchains start from `debian/eol:woody` and dist-upgrade it to sarge. The summary says which builds
match the committed fixtures. Run it by hand, or call it from another workflow, as `fixtures-hello.yml` does for
`hello.cc`. `factory.cc` (a factory whose branches build two classes, one constructor inlined) builds at `-O2` in
`fixtures-factory.yml`; its fixtures aren't committed yet. `crypto.cc`, `xml.cc` and `box2d.cc` are programs over
Crypto++ 8.9.0,
TinyXML-2 10.0.0 and Box2D 2.4.1, whose headers say where to fetch the library and how to build it: `build_fixture.sh`
builds it with the program's own compiler and flags, so the library's classes have their debug info too, and
`fixtures-libs.yml` runs them with gcc 12's stabs and with DWARF 5.

The `hello_*` set is one source, `hello.cc`, built with `g++ -gstabs+ -O0 hello.cc -o <fixture>` across every
gcc generation that still emits stabs, all i386 so only the compiler varies. It packs most stab forms into one
screen: typedefs, enums, bitfields, unions, multi-dim arrays, function/data/method pointers, access specifiers,
static/const/virtual/pure members, single + multiple + virtual inheritance, templates with nested types, a
union class (constructor, const methods, a private member),
by-value struct return, varargs, register/static locals, nested scopes and a throw/catch. `Quals` adds
const, volatile and const volatile fields, pointers and method overloads, a reference and a `mutable`
member, static members and methods, default arguments, overloads, conversion, subscript and assignment
operators, a friend, a nested struct and typedef, an anonymous union holding an anonymous struct, an enum
bitfield and an empty base; `Secret` has private and protected bases, `Builtins` every builtin type, and
`extras` a local class, a function returning a function pointer and an `extern "C"` function, next to a global
constructor. Namespaces, a member template, an explicit specialisation and `mutable`/`explicit` sit behind
`MODERN`, off for gcc 2.7, which has none of them. `Rect`, `Label` and `Core`/`Up`/`Down`/`Both` are the
MSVC ABI's layouts: `Label`'s second vptr splits its bases, `Down` overrides its virtual base's `f` and so
gets a vtordisp, and adds no virtual of its own, so its only vftable is `Core`'s. Every build prints the same
line and exits 9. The try/catch lives in its own function because gcc 2.7.2.3 ICEs (`unrecognizable insn`) on EH inside
`main` next to a `register` local.

gcc 3.1 to 3.3 open every CU with an N_BINCL of the main file, spelled as given on the command line (`hello.cc`):
`c-lex.c` calls the `start_source_file` debug hook for the primary file before parsing. gcc 3.4 dropped that call, so
`hello_elf_gcc32` and `_gcc33` have it and no other build does.

`hello_gcc323_fullstabs.exe` is the one PE build whose runtime carries stabs too, not just `hello.cc`. It is built with
the MinGW-3.1.0-1 bundle, i.e. gcc-3.2.3-20030504-1 (MinGW-patched), binutils 2.13.90-20030111-1, mingw-runtime 3.1 and
w32api 2.4, the toolchain behind real-world MinGW 3.2.3 binaries.
`build_mingw323.sh` rebuilds that bundle from the sources on mingw.org's SourceForge `OldFiles` as a Linux cross,
following
MinGW's own `gcc-3.2.3-build.sh`, with `-gstabs+` added to libgcc (`LIBGCC2_DEBUG_CFLAGS`, so the SJLJ unwinder in
`unwind-sjlj.c` is described), libsupc++/libstdc++ and the runtime. Optimisation is left at what MinGW shipped, so the
code
is MinGW's: against the bundle's own libraries every function in libgcc (135), libsupc++ (220), libstdc++ (1874, all but
`stl-inst.o`'s, which embed an `__FILE__` string), libmingwex (453), libmoldname and `crt2.o` comes out
instruction-for-instruction
identical, modulo `(%a,%b,1)` operand order and anonymous-namespace hash suffixes.
Getting there took three things the bundle's scripts don't say:

- mingw-runtime 3.1 was compiled `-O2 -mcpu=i686`: `isascii`'s `push/mov/xor/test/pop/sete` schedule is gcc 3.2.3
  `-mcpu=i686` and nothing else (3.3.1 is `push/xor/mov`, plain 3.2.3 is `sete; and $0xff`).
- libstdc++ was configured natively; a cross configure turns off `HAVE_MODFF`, `HAVE_EXPF`, `HAVE___BUILTIN_*` etc. and
  adds libmath stubs, so the script turns the binary release's installed `bits/c++config.h` back into the `config.h` it
  was generated from. (The installed header's `_GLIBCPP_USE_C99 (__MINGW32_MAJOR_VERSION >= 3)` is a
  hand edit after the build, with a `c++config.h.$$$` backup beside it.)
- the gcc tree must be called `gcc`, because anonymous-namespace symbols embed the source path.

Header paths in the stabs read `/mingw/include/c++/3.2.3/...` where a native install's read
`c:/mingw/include/c++/3.2.3/...`.
msvcrt.dll itself is imported, so the C library proper has no source to describe. `_chkstk` comes from `cygwin.asm` run
through
the assembler, which leaves an `SO /tmp/cc….s` with line records. No DWARF; under wine it prints the same line as
`hello_gcc345.exe` and exits 9.

`hello_msvc.exe` and `hello_msvc_clang.exe` are `hello.cc` under the MSVC ABI, compiled by cl and by clang-cl, linked
against the real CRT (`vcruntime140.dll` and the UCRT, imported). The headers need C++11, which both default to. The two
lay the classes alike and place the functions differently.

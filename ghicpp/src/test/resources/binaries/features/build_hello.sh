#!/bin/sh
# Builds the hello fixtures of one toolchain from hello.cc, the way README.md says each was built.
# Runs inside the toolchain's image (fixtures-hello.yml picks it) as root, with hello.cc in the
# current directory; the fixtures land in /out, which is the directory their stabs record.
#   build_hello.sh <toolchain>
# Kept to plain sh: potato's ash runs it too.
set -e
tc=$1
mkdir -p /out
cp hello.cc /out/
cd /out

# The apt of every Debian image here, archived or not. Old releases' Release files have expired,
# and their keys with them.
apt_install() {
  apt-get -o Acquire::Check-Valid-Until=false update
  DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Check-Valid-Until=false install -y --force-yes "$@"
}

stabs() { $1 -gstabs+ -O0 hello.cc -o "$2"; }
strip_all() { $1 --strip-all -R .stab -R .stabstr -R .comment -o "$3" "$2"; }

case $tc in
  gcc295)  apt_install g++;                stabs g++ hello_elf_gcc295 ;;
  gcc41)   apt_install g++;                stabs g++ hello_elf_gcc41 ;;
  gcc43)   apt_install g++;                stabs g++ hello_elf_gcc43 ;;
  gcc44)   apt_install g++;                stabs g++ hello_elf_gcc44 ;;
  gcc47)   apt_install g++;                stabs g++ hello_elf_gcc47 ;;
  gcc49)   apt_install g++;                stabs g++ hello_elf_gcc49 ;;
  gcc6)    apt_install g++;                stabs g++ hello_elf_gcc6 ;;
  gcc8)    apt_install g++;                stabs g++ hello_elf_gcc8 ;;
  gcc10)   apt_install g++;                stabs g++ hello_elf_gcc10 ;;
  gcc12)
    apt_install g++ binutils
    stabs g++ hello_elf_gcc12
    strip_all strip hello_elf_gcc12 hello_elf_gcc12_stripped
    ;;
  gcc13-nortti)
    apt_install g++ binutils
    g++ -O0 -fno-rtti hello.cc -o hello_elf64_gcc13_nortti
    strip --strip-all -R .comment -o hello_elf64_gcc13_nortti_stripped hello_elf64_gcc13_nortti
    ;;
  mingw345)
    apt_install mingw32
    i586-mingw32msvc-g++ -gstabs+ -O0 -static hello.cc -o hello_gcc345.exe
    ;;
  mingw421)
    apt_install mingw32
    i586-mingw32msvc-g++ -gstabs+ -O0 -static hello.cc -o hello_gcc421.exe
    # lenny's objcopy takes no wildcards: name each .debug_* section (libgcc's DWARF) itself
    i586-mingw32msvc-objcopy $(i586-mingw32msvc-objdump -h hello_gcc421.exe |
      awk '$2 ~ /^\.debug_/ { printf " --remove-section=%s", $2 }') hello_gcc421.exe
    strip_all i586-mingw32msvc-strip hello_gcc421.exe hello_gcc421_stripped.exe
    ;;
  *) echo "unknown toolchain: $tc" >&2; exit 2 ;;
esac

rm hello.cc
# Which compiler this was, for the run's summary.
case $tc in
  mingw*) i586-mingw32msvc-g++ --version | head -1 ;;
  *) g++ --version | head -1 ;;
esac > /out/compiler.txt
ls -l /out

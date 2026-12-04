#!/bin/sh
# Builds one feature fixture source with one toolchain, the way README.md says the hello fixtures were built.
#   build_fixture.sh <toolchain> <source.cc>
# Runs as root inside the toolchain's image, or for sarge's toolchains inside a debootstrapped sarge i386
# chroot (fixtures-cc.yml sets either up), with the source in the current directory. The fixtures, named
# after the source (hello.cc gives hello_elf_gcc12, hello_gcc421.exe, ...), land in /out, which is the
# directory their stabs record. Toolchains that come as loose .debs (gcc272, gcc32) find them in /debs.
# Kept to plain sh: potato's and slink's shells run it too.
set -e
tc=$1
source=$2
s=${source%.*}
src=$(pwd)
mkdir -p /out
cp "$source" /out/
cd /out

# The apt of every Debian image here, archived or not. Old releases' Release files have expired,
# and their keys with them.
apt_install() {
  apt-get -o Acquire::Check-Valid-Until=false update
  DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Check-Valid-Until=false install -y --force-yes "$@"
}

stabs() { $1 -gstabs+ -O0 "$source" -o "$2"; }
strip_all() { $1 --strip-all -R .stab -R .stabstr -R .comment -o "$3" "$2"; }

case $tc in
  gcc272)
    # slink's dpkg fails in a container: unpack gcc 2.7.2.3, its cpp and g++272, libg++272-dev (static:
    # no runtime needed), libc6-dev and binutils
    for d in /debs/*.deb; do dpkg-deb -x "$d" /; done
    g++272 -gstabs+ -O0 -static -fhandle-exceptions "$source" -o ${s}_elf_gcc272
    ;;
  gcc32)
    # sarge dropped gcc 3.2: its 3.2.3-9 debs come from snapshot.debian.org
    apt_install libc6-dev binutils libstdc++5
    dpkg -i --force-depends /debs/*.deb
    stabs g++-3.2 ${s}_elf_gcc32
    ;;
  gcc33)   apt_install g++;      stabs g++ ${s}_elf_gcc33 ;;
  gcc34)   apt_install g++-3.4;  stabs g++-3.4 ${s}_elf_gcc34 ;;
  gcc295)  apt_install g++;      stabs g++ ${s}_elf_gcc295 ;;
  gcc41)   apt_install g++;      stabs g++ ${s}_elf_gcc41 ;;
  gcc43)   apt_install g++;      stabs g++ ${s}_elf_gcc43 ;;
  gcc44)   apt_install g++;      stabs g++ ${s}_elf_gcc44 ;;
  gcc47)   apt_install g++;      stabs g++ ${s}_elf_gcc47 ;;
  gcc49)   apt_install g++;      stabs g++ ${s}_elf_gcc49 ;;
  gcc6)    apt_install g++;      stabs g++ ${s}_elf_gcc6 ;;
  gcc8)    apt_install g++;      stabs g++ ${s}_elf_gcc8 ;;
  gcc10)   apt_install g++;      stabs g++ ${s}_elf_gcc10 ;;
  gcc12)
    apt_install g++ binutils
    stabs g++ ${s}_elf_gcc12
    strip_all strip ${s}_elf_gcc12 ${s}_elf_gcc12_stripped
    ;;
  gcc13-nortti)
    apt_install g++ binutils
    g++ -O0 -fno-rtti "$source" -o ${s}_elf64_gcc13_nortti
    strip --strip-all -R .comment -o ${s}_elf64_gcc13_nortti_stripped ${s}_elf64_gcc13_nortti
    ;;
  mingw345)
    apt_install mingw32
    i586-mingw32msvc-g++ -gstabs+ -O0 -static "$source" -o ${s}_gcc345.exe
    ;;
  mingw421)
    apt_install mingw32
    i586-mingw32msvc-g++ -gstabs+ -O0 -static "$source" -o ${s}_gcc421.exe
    # then fixtures-cc.yml drops its DWARF and strips it with the runner's binutils
    ;;
  mingw323)
    # rebuilds the MinGW-3.1.0-1 toolchain in /build from its sources in /build/src2
    sh "$src/build_mingw323.sh"
    cd /out
    /mingw/bin/mingw32-g++ -gstabs+ -O0 -static "$source" -o ${s}_gcc323_fullstabs.exe
    ;;
  *) echo "unknown toolchain: $tc" >&2; exit 2 ;;
esac

rm "$source"
# Which compiler this was, for the run's summary.
case $tc in
  gcc272) g++272 --version ;;
  gcc32) g++-3.2 --version | head -1 ;;
  gcc34) g++-3.4 --version | head -1 ;;
  mingw323) /mingw/bin/mingw32-g++ --version | head -1 ;;
  mingw*) i586-mingw32msvc-g++ --version | head -1 ;;
  *) g++ --version | head -1 ;;
esac > /out/compiler.txt
ls -l /out

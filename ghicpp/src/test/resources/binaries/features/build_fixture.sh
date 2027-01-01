#!/bin/sh
# Builds one feature fixture source with one toolchain, the way README.md says the hello fixtures were built.
#   build_fixture.sh <toolchain> <source.cc>
# <toolchain> is a named recipe (gcc41, mingw421, ...) or one of the generic kinds plan_fixtures.py resolves a
# version to, which take the rest from the environment:
#   gcc, mingw   PKG (the package to install), GXX (the compiler), TAG (the fixture's version: 42 for 4.2) and,
#                for a sarge release, UPGRADE=sarge
#   clang-cl     TAG, the LLVM major (default 18; a TAG also goes into the fixture's name)
# Options, from the environment (fixtures-cc.yml passes its inputs):
#   OPT=1|2      -O1/-O2 (/O1, /O2) instead of -O0; the fixtures get an _O1/_O2 suffix
#   RTTI=0       -fno-rtti; the fixtures get a _nortti suffix
#   STABS=0      no -gstabs+
#   DWARF=N      -gdwarf-N instead of -gstabs+; the fixtures get a _dwarfN suffix
#   FULLSTABS=1  mingw323 only: its runtime, libgcc and libstdc++ rebuilt with stabs; suffix _fullstabs
# A program over a library rebuilt from source says how in its header, $P standing for /build/<name>:
#   // project: <name> <tarball url>   unpacked to /build/<name> (unless it is there already)
#   // build: <command>                 run there with CXX and CXXFLAGS the program's own compiler and flags
#   // cflags: <flags> and // libs: <flags or archives>, to compile and to link the program with
# Every ELF build also gets a stripped twin, <fixture>_stripped (fixtures-cc.yml strips the MinGW builds).
#
# Runs as root inside the toolchain's image, with the source in the current directory. The fixtures,
# named after the source (hello.cc gives hello_elf_gcc12, hello_gcc421.exe, ...), land in /out, which is
# the directory their stabs record. Toolchains that come as loose .debs (gcc272, gcc32) find them in
# /debs; mingw323 finds its sources in /build/src2.
# Kept to plain sh: slink's, potato's and woody's shells run it too.
set -e
tc=$1
source=$2
s=${source%.*}
src=$(pwd)
OPT=${OPT:-0}
RTTI=${RTTI:-1}
STABS=${STABS:-1}
FULLSTABS=${FULLSTABS:-0}
DWARF=${DWARF:-}
header() { sed -n "s|^// $1: ||p" "$source"; }
project=$(header project)
P=/build/${project%% *}
mkdir -p /out
cp "$source" /out/
cd /out

flags="-O$OPT"
suffix=
[ "$OPT" = 0 ] || suffix=_O$OPT
if [ -n "$DWARF" ]; then flags="-gdwarf-$DWARF $flags"; suffix=${suffix}_dwarf$DWARF
elif [ "$STABS" = 1 ]; then flags="-gstabs+ $flags"
fi
if [ "$RTTI" = 0 ]; then flags="$flags -fno-rtti"; suffix=${suffix}_nortti; fi

# The apt of every Debian image here, archived or not. Old releases' Release files have expired,
# and their keys with them.
apt_install() {
  apt-get -o Acquire::Check-Valid-Until=false update
  DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Check-Valid-Until=false install -y --force-yes "$@"
}

# debian/eol:sarge has no i386 image, woody has: upgrade it to sarge, the way woody was upgraded.
woody_to_sarge() {
  echo "deb http://archive.debian.org/debian sarge main" > /etc/apt/sources.list
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --force-yes apt
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confnew dist-upgrade -y --force-yes
  echo "Debian $(cat /etc/debian_version)"
}

# cc <compiler> <fixture> [extra flags]: the fixture, then for ELF its stripped twin
cc() {
  c=$1; out=$2; shift 2
  if [ -n "$project" ] && [ ! -e "$P/.built" ]; then
    if [ ! -d "$P" ]; then
      apt_install ca-certificates curl make
      mkdir -p "$P"
      curl -fsSL "${project#* }" | tar xz -C "$P" --strip-components=1
    fi
    build=$(header build)
    (cd "$P" && export CXX=$c CXXFLAGS="$flags" && eval "$build")
    touch "$P/.built"
  fi
  $c $flags $(eval echo "$(header cflags)") "$@" "$source" -o "$out" $(eval echo "$(header libs)")
  case $out in
    *.exe) ;;
    *) ${STRIP:-strip} --strip-all -R .stab -R .stabstr -R .comment -o "${out}_stripped" "$out" ;;
  esac
}

case $tc in
  gcc272)
    # slink's dpkg fails in a container: unpack gcc 2.7.2.3, its cpp and g++272, libg++272-dev (static:
    # no runtime needed), libc6-dev and binutils
    for d in /debs/*.deb; do dpkg-deb -x "$d" /; done
    cc g++272 ${s}_elf_gcc272$suffix -static -fhandle-exceptions
    ;;
  gcc32)
    # sarge dropped gcc 3.2: its 3.2.3-9 debs come from snapshot.debian.org
    woody_to_sarge
    apt_install libc6-dev binutils libstdc++5
    dpkg -i --force-depends /debs/*.deb
    cc g++-3.2 ${s}_elf_gcc32$suffix
    ;;
  gcc33)   woody_to_sarge; apt_install g++;      cc g++ ${s}_elf_gcc33$suffix ;;
  gcc34)   woody_to_sarge; apt_install g++-3.4;  cc g++-3.4 ${s}_elf_gcc34$suffix ;;
  gcc295)  apt_install g++;  cc g++ ${s}_elf_gcc295$suffix ;;
  gcc41)   apt_install g++;  cc g++ ${s}_elf_gcc41$suffix ;;
  gcc43)   apt_install g++;  cc g++ ${s}_elf_gcc43$suffix ;;
  gcc44)   apt_install g++;  cc g++ ${s}_elf_gcc44$suffix ;;
  gcc47)   apt_install g++;  cc g++ ${s}_elf_gcc47$suffix ;;
  gcc49)   apt_install g++;  cc g++ ${s}_elf_gcc49$suffix ;;
  gcc6)    apt_install g++;  cc g++ ${s}_elf_gcc6$suffix ;;
  gcc8)    apt_install g++;  cc g++ ${s}_elf_gcc8$suffix ;;
  gcc10)   apt_install g++;  cc g++ ${s}_elf_gcc10$suffix ;;
  gcc12)   apt_install g++;  cc g++ ${s}_elf_gcc12$suffix ;;
  gcc13)   apt_install g++;  cc g++ ${s}_elf64_gcc13$suffix ;;
  clang18)
    # clang emits no stabs: without DWARF it builds with no debug info
    apt_install clang-18
    [ -n "$DWARF" ] || flags=$(echo "$flags" | sed 's/-gstabs+ //')
    cc clang++-18 ${s}_elf64_clang18$suffix -Wno-c++11-narrowing -Wno-register
    ;;
  gcc13-aarch64)
    apt_install g++-aarch64-linux-gnu
    STRIP=aarch64-linux-gnu-strip cc aarch64-linux-gnu-g++ ${s}_elf_aarch64_gcc13$suffix
    ;;
  gcc13-arm)
    apt_install g++-arm-linux-gnueabihf
    STRIP=arm-linux-gnueabihf-strip cc arm-linux-gnueabihf-g++ ${s}_elf_arm_gcc13$suffix
    ;;
  mingw345)
    apt_install mingw32
    cc i586-mingw32msvc-g++ ${s}_gcc345$suffix.exe -static
    ;;
  mingw421)
    apt_install mingw32
    # then fixtures-cc.yml drops its DWARF (libgcc's) with the runner's binutils
    cc i586-mingw32msvc-g++ ${s}_gcc421$suffix.exe -static
    ;;
  clang-cl)
    # clang-cl under the MSVC ABI, against the CRT and SDK xwin (in /debs) fetches; no stabs, no stripped twin.
    # Ubuntu ships neither the clang-cl nor the lld-link name: clang and lld in that mode are the same programs.
    llvm=${TAG:-18}
    apt_install ca-certificates
    if ! apt-cache show clang-$llvm >/dev/null 2>&1; then
      # past Ubuntu's own LLVMs
      echo "deb [trusted=yes] http://apt.llvm.org/noble/ llvm-toolchain-noble-$llvm main" > /etc/apt/sources.list.d/llvm.list
    fi
    apt_install clang-$llvm lld-$llvm
    /debs/xwin --accept-license --arch x86 --sdk-version 10.0.22621 --cache-dir /xwin-cache splat --output /xwin
    gr=/GR
    [ "$RTTI" = 0 ] && gr=/GR-
    o=/Od
    [ "$OPT" = 0 ] || o=/O$OPT
    exe=${s}_msvc_clang$TAG$suffix
    /usr/lib/llvm-$llvm/bin/clang --driver-mode=cl --target=i686-pc-windows-msvc /c $o /MD /EHsc $gr -Wno-c++11-narrowing -Wno-deprecated-register \
      -imsvc /xwin/crt/include -imsvc /xwin/sdk/include/ucrt -imsvc /xwin/sdk/include/um -imsvc /xwin/sdk/include/shared \
      "$source" /Fo$s.obj
    /usr/lib/llvm-$llvm/bin/lld -flavor link /subsystem:console /brepro /libpath:/xwin/crt/lib/x86 /libpath:/xwin/sdk/lib/um/x86 \
      /libpath:/xwin/sdk/lib/ucrt/x86 $s.obj /out:$exe.exe /map:$exe.map
    rm $s.obj
    ;;
  gcc)
    [ "$UPGRADE" = sarge ] && woody_to_sarge
    apt_install $PKG
    cc $GXX ${s}_elf_gcc$TAG$suffix
    ;;
  mingw)
    [ "$UPGRADE" = sarge ] && woody_to_sarge
    apt_install $PKG
    cc $GXX ${s}_gcc$TAG$suffix.exe -static
    ;;
  mingw323)
    woody_to_sarge
    apt_install build-essential flex-old bison make patch bzip2
    # rebuilds the MinGW-3.1.0-1 toolchain in /build from its sources in /build/src2, its target libraries
    # with stabs or, without FULLSTABS, without debug info, as the bundle shipped them
    [ "$FULLSTABS" = 1 ] && fs=_fullstabs || fs=
    [ "$FULLSTABS" = 1 ] && DBG=-gstabs+ || DBG=-g0
    DBG=$DBG sh "$src/build_mingw323.sh"
    cd /out
    cc /mingw/bin/mingw32-g++ ${s}_gcc323$fs$suffix.exe -static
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
  gcc|mingw) $GXX --version | head -1 ;;
  mingw*) i586-mingw32msvc-g++ --version | head -1 ;;
  clang-cl) /usr/lib/llvm-${TAG:-18}/bin/clang --version | head -1 ;;
  clang18) clang++-18 --version | head -1 ;;
  gcc13-aarch64) aarch64-linux-gnu-g++ --version | head -1 ;;
  gcc13-arm) arm-linux-gnueabihf-g++ --version | head -1 ;;
  *) g++ --version | head -1 ;;
esac > /out/compiler.txt
ls -l /out

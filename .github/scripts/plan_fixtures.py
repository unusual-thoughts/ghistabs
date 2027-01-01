"""Plans fixtures-cc.yml's jobs: turns its toolchains input into one matrix per kind of runner.

A toolchain is either a named recipe from README.md (gcc41, mingw421, mingw323, clang-cl, cl, ...) or a version:

  gcc-<version>[@<release>]    g++ from the Debian i386 release that ships it: the release whose default g++ it
                               is, else the first with a g++-<version> package. gcc-4.2, gcc-3.4@sarge, gcc-14.
  mingw-<version>[@<release>]  the MinGW cross g++ of the Debian i386 release that ships it: mingw32
                               (i586-mingw32msvc) up to 4.2, then g++-mingw-w64-i686. mingw-3.4, mingw-4.6, mingw-12.
  clang-cl-<major>             clang-cl and lld-link of that LLVM, on Ubuntu 24.04 (apt.llvm.org past its own).
  cl-<14.NN>                   cl from that MSVC toolset (vcvarsall -vcvars_ver), installed into the runner's
                               Visual Studio 2022 when it is missing. cl-14.38, cl-14.29.

  plan_fixtures.py <toolchains...|all>   with SOURCE, OPT, RTTI, STABS, FULLSTABS, DWARF in the environment;
                                         writes name=, linux= and windows= to $GITHUB_OUTPUT (stdout without it).
"""
import gzip
import json
import lzma
import os
import re
import sys
import urllib.request

ARCHIVE = "http://archive.debian.org/debian"
CURRENT = "http://deb.debian.org/debian"

# Debian releases with an i386 image, oldest first: (release, image, mirrors). Sarge has no i386 image: its
# toolchains start from woody's and dist-upgrade it (build_fixture.sh, UPGRADE=sarge).
RELEASES = [
    ("potato", "debian/eol:potato", [ARCHIVE]),
    ("woody", "debian/eol:woody", [ARCHIVE]),
    ("sarge", "debian/eol:woody", [ARCHIVE]),
    ("etch", "debian/eol:etch", [ARCHIVE]),
    ("lenny", "debian/eol:lenny", [ARCHIVE]),
    ("squeeze", "debian/eol:squeeze", [ARCHIVE]),
    ("wheezy", "debian/eol:wheezy", [ARCHIVE]),
    ("jessie", "debian/eol:jessie", [ARCHIVE]),
    ("stretch", "debian/eol:stretch", [ARCHIVE]),
    ("buster", "debian/eol:buster", [ARCHIVE]),
    ("bullseye", "debian/eol:bullseye", [ARCHIVE, CURRENT]),
    ("bookworm", "debian:bookworm", [CURRENT]),
    ("trixie", "debian:trixie", [CURRENT]),
]
I386 = "linux/386"
UBUNTU = {"image": "ubuntu:24.04", "platform": "linux/amd64"}

# The named recipes, as README.md describes each fixture's build: build_fixture.sh <kind>.
def eol(release):
    return {"image": f"debian/eol:{release}", "platform": I386}

NAMED_LINUX = {
    "gcc272": eol("slink"), "gcc295": eol("potato"),
    "gcc32": eol("woody"), "gcc33": eol("woody"), "gcc34": eol("woody"),
    "gcc41": eol("etch"), "gcc43": eol("lenny"), "gcc44": eol("squeeze"), "gcc47": eol("wheezy"),
    "gcc49": eol("jessie"), "gcc6": eol("stretch"), "gcc8": eol("buster"), "gcc10": eol("bullseye"),
    "gcc12": {"image": "debian:bookworm", "platform": I386},
    "gcc13": UBUNTU, "gcc13-aarch64": UBUNTU, "gcc13-arm": UBUNTU,
    "mingw323": eol("woody"), "mingw345": eol("etch"), "mingw421": eol("lenny"),
    "clang18": UBUNTU, "clang-cl": UBUNTU,
}
# cl is pinned to the toolset the committed cl fixtures came from.
NAMED_WINDOWS = {"cl": {"vcvars": "14.44", "tag": ""}}

_packages = {}


def packages(release, mirrors):
    """The release's i386 binary packages: name -> [versions], epoch stripped."""
    if release in _packages:
        return _packages[release]
    found = None
    for mirror in mirrors:
        for ext, opener in ((".gz", gzip.decompress), (".xz", lzma.decompress)):
            url = f"{mirror}/dists/{release}/main/binary-i386/Packages{ext}"
            try:
                with urllib.request.urlopen(url, timeout=60) as r:
                    found = opener(r.read()).decode("utf-8", "replace")
                break
            except Exception:
                continue
        if found is not None:
            break
    if found is None:
        raise SystemExit(f"::error::no package index for {release}")
    index = {}
    for stanza in found.split("\n\n"):
        name = re.search(r"^Package: (\S+)", stanza, re.M)
        version = re.search(r"^Version: (\S+)", stanza, re.M)
        if name and version:
            index.setdefault(name.group(1), []).append(version.group(1).split(":", 1)[-1])
    _packages[release] = index
    return index


def matches(version, wanted):
    """Whether a Debian version's leading components are the wanted ones: 4.1.1-21 is 4.1, 10.2.1-6 is 10."""
    have = re.split(r"[.\-+~]", version)
    want = wanted.split(".")
    return have[:len(want)] == want


def releases(only):
    picked = [r for r in RELEASES if only in (None, r[0])]
    if not picked:
        raise SystemExit(f"::error::unknown release {only}; known: {' '.join(r[0] for r in RELEASES)}")
    return picked


def tag(version):
    return version.replace(".", "")


def resolve_gcc(version, only):
    # The release's default g++ first: that is how the named fixtures were built.
    for release, image, mirrors in releases(only):
        if any(matches(v, version) for v in packages(release, mirrors).get("g++", [])):
            return release, image, "g++", "g++"
    for release, image, mirrors in releases(only):
        index = packages(release, mirrors)
        for pkg in (f"g++-{version}", f"g++-{version.split('.')[0]}"):
            if pkg in index and any(matches(v, version) for v in index[pkg]):
                return release, image, pkg, pkg
    raise SystemExit(f"::error::no Debian i386 release ships g++ {version}")


def resolve_mingw(version, only):
    for release, image, mirrors in releases(only):
        index = packages(release, mirrors)
        if any(matches(v, version) for v in index.get("g++-mingw-w64-i686", [])):
            return release, image, "g++-mingw-w64-i686", "i686-w64-mingw32-g++"
        # jessie's mingw32 is only a transitional package for mingw-w64
        if any(matches(v, version) and not re.match(r"4\.[3-9]|[5-9]|\d\d", v) for v in index.get("mingw32", [])):
            return release, image, "mingw32", "i586-mingw32msvc-g++"
    raise SystemExit(f"::error::no Debian i386 release ships a MinGW g++ {version}")


def vs_component(vcvars):
    """The Visual Studio 2022 installer component of an MSVC toolset: 14.38 is VC.14.38.17.8, 14.29 VS 2019's 16.11."""
    minor = int(vcvars.split(".")[1])
    if minor >= 30:
        return f"Microsoft.VisualStudio.Component.VC.{vcvars}.17.{minor - 30}.x86.x64"
    if minor == 29:
        return "Microsoft.VisualStudio.Component.VC.14.29.16.11.x86.x64"
    raise SystemExit(f"::error::cl-{vcvars}: the Visual Studio 2022 installer has toolsets 14.29 and up only")


def plan(asked):
    linux, windows = [], []
    if asked in ([], ["all"]):
        asked = list(NAMED_LINUX) + list(NAMED_WINDOWS)
    for t in asked:
        spec, _, only = t.partition("@")
        only = only or None
        if t in NAMED_LINUX:
            linux.append(dict(toolchain=t, kind=t, pkg="", gxx="", tag="", upgrade="", **NAMED_LINUX[t]))
        elif t in NAMED_WINDOWS:
            windows.append(dict(toolchain=t, **NAMED_WINDOWS[t]))
        elif m := re.fullmatch(r"gcc-(\d+(?:\.\d+)*)", spec):
            release, image, pkg, gxx = resolve_gcc(m.group(1), only)
            linux.append(dict(toolchain=t, kind="gcc", image=image, platform=I386, pkg=pkg, gxx=gxx,
                              tag=tag(m.group(1)), upgrade="sarge" if release == "sarge" else "", release=release))
        elif m := re.fullmatch(r"mingw-(\d+(?:\.\d+)*)", spec):
            release, image, pkg, gxx = resolve_mingw(m.group(1), only)
            linux.append(dict(toolchain=t, kind="mingw", image=image, platform=I386, pkg=pkg, gxx=gxx,
                              tag=tag(m.group(1)), upgrade="sarge" if release == "sarge" else "", release=release))
        elif (m := re.fullmatch(r"clang-cl-(\d+)", spec)) and not only:
            linux.append(dict(toolchain=t, kind="clang-cl", pkg="", gxx="", tag=m.group(1), upgrade="", **UBUNTU))
        elif (m := re.fullmatch(r"cl-(14\.\d+)", spec)) and not only:
            windows.append(dict(toolchain=t, vcvars=m.group(1), tag=tag(m.group(1)), component=vs_component(m.group(1))))
        else:
            raise SystemExit(f"::error::unknown toolchain {t}: give a named one ({' '.join(list(NAMED_LINUX) + list(NAMED_WINDOWS))})"
                             " or gcc-<version>[@release], mingw-<version>[@release], clang-cl-<major>, cl-14.<NN>")
    return linux, windows


def main():
    env = os.environ
    source = env.get("SOURCE", "hello.cc")
    if not re.fullmatch(r"[A-Za-z0-9_]+\.(cc|cpp|c)", source):
        raise SystemExit(f"::error::source must be a file name in the features directory, not {source!r}")
    if env.get("OPT", "0") not in ("0", "1", "2"):
        raise SystemExit(f"::error::opt must be 0, 1 or 2, not {env['OPT']!r}")
    name = source.rsplit(".", 1)[0]
    name += f"_O{env['OPT']}" if env.get("OPT", "0") != "0" else ""
    name += "_nortti" if env.get("RTTI") == "0" else ""
    if env.get("DWARF"):
        if not re.fullmatch(r"[2-5]", env["DWARF"]):
            raise SystemExit(f"::error::dwarf must be a DWARF version, 2 to 5, not {env['DWARF']!r}")
        name += f"_dwarf{env['DWARF']}"
    elif env.get("STABS") == "0":
        name += "_nostabs"
    name += "_fullstabs" if env.get("FULLSTABS") == "1" else ""
    linux, windows = plan(" ".join(sys.argv[1:]).split())
    lines = [f"name={name}", "linux=" + json.dumps(linux), "windows=" + json.dumps(windows)]
    for entry in linux + windows:
        print(f"{entry['toolchain']}: " + ", ".join(f"{k} {v}" for k, v in entry.items() if v and k != "toolchain"),
              file=sys.stderr)
    if "GITHUB_OUTPUT" in env:
        with open(env["GITHUB_OUTPUT"], "a") as out:
            out.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))


if __name__ == "__main__":
    main()

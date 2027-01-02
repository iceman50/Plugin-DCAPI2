#!/usr/bin/env python3
# Copyright (C) 2026 iceman50
# SPDX-License-Identifier: GPL-3.0-or-later
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Build every plugin for Windows and for Linux, and wrap the SDK with the packages in dist/.

    py -3 tools/build-dist.py [--qt FOLDER] [--distro Debian] [--no-strip] [--static-runtime]

Run it on Windows with MinGW-w64 (cmake and mingw32-make on the PATH) and a WSL distribution that has cmake, g++, make, tar and python3.
Protocol Analyzer needs Qt 6.8 or later besides: --qt names the folder of a static one for Windows that was built with the MinGW-w64 on the
PATH, and the distribution needs the development files of its own. Without --qt the plugin is left out. In order, the tool

  1. copies the SDK (include, schemas, docs, tools, cmake, examples, plugins, tests, ...) to dist/dcapi2-sdk-<API version>/;
  2. builds that copy with MinGW-w64 into build/dist-win;
  3. builds the same copy in the WSL distribution (in its home folder, dcapi2-dist, removed afterward) and brings the packages back;
  4. packs each plugin again with its Windows and its Linux library in one .dcext2 (dist/dcapi2-sdk-<version>/plugins/);
  5. checks the packages, writes BUILD-INFO.txt, plugins/README.txt and plugins/SHA256SUMS, and zips the folder to
     dist/dcapi2-sdk-<API version>.zip.

What is built is the copy that ships, so the sources in the zip are the ones that compiled. The build is Release with -Werror, and the
libraries are stripped (--no-strip keeps their symbols, except in Protocol Analyzer for Windows, as most of that is Qt). The Windows libraries
carry their C++ runtime. The Linux libraries use the system's libstdc++ unless --static-runtime links it in (docs/dcapi2-guide.md, section 18,
asks for that), which raises the glibc they need to that of the machine that builds; Protocol Analyzer uses the system's always, as Qt does.
BUILD-INFO.txt says what the libraries ask for, read from the libraries themselves. dist/ and build/ are ignored by git.
"""

import argparse
import base64
import datetime
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
DIST = ROOT / "dist"

# What goes into the SDK folder (the rest of the repository is not part of the SDK), and what is left out of it (as .gitignore does).
SDK_ITEMS = ("README.md", "LICENSE", "CMakeLists.txt", "include", "schemas", "docs", "tools", "cmake", "examples", "plugins", "tests")
SKIP_DIRS = {"build", "out", "dist", "__pycache__", ".vs", ".vscode", ".idea"}
SKIP_SUFFIXES = {".dcext2", ".dll", ".so", ".dylib", ".exp", ".lib", ".obj", ".o", ".pdb", ".ilk", ".pyc"}

WSL_DIR = "dcapi2-dist"      # in the home folder of the distribution
WINDOWS, LINUX = "pe-x64", "elf-x64"
PARTS = ("examples", "plugins")      # the folders of the repository that have plugins, each in a folder of its own
QT_PLUGINS = ("ProtocolAnalyzer",)


class DistError(Exception):
    pass


def say(message):
    print("\n==> " + message, flush=True)


def run(cmd):
    print("+ " + " ".join(str(c) for c in cmd), flush=True)
    result = subprocess.run([str(c) for c in cmd])
    if result.returncode:
        raise DistError("%s failed (exit code %d)" % (cmd[0], result.returncode))


def output(cmd):
    result = subprocess.run([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    return result.returncode, result.stdout.decode("utf-8", "replace").strip()


def remove_tree(path, parent):
    """Delete a folder this tool made, and only if it is below the folder it belongs in."""
    path = Path(path).resolve()
    if parent.resolve() not in path.parents:
        raise DistError("refusing to delete %s: it is not inside %s" % (path, parent))
    if path.exists():
        shutil.rmtree(path)


def api_version():
    text = (ROOT / "include" / "dcapi2.h").read_text(encoding="utf-8")
    major = re.search(r"#define\s+DCAPI2_MAJOR\s+(\d+)", text)
    minor = re.search(r"#define\s+DCAPI2_MINOR\s+(\d+)", text)
    if not major or not minor:
        raise DistError("include/dcapi2.h does not define DCAPI2_MAJOR and DCAPI2_MINOR")
    return "%s.%s" % (major.group(1), minor.group(1))


def stage_sdk(target):
    for item in SDK_ITEMS:
        source = ROOT / item
        if source.is_file():
            target.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target / item)
        elif source.is_dir():
            for folder, dirs, files in os.walk(source):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("cmake-build-"))
                for name in sorted(files):
                    if Path(name).suffix.lower() in SKIP_SUFFIXES:
                        continue
                    path = Path(folder) / name
                    destination = target / path.relative_to(ROOT)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(path, destination)
        else:
            raise DistError("%s is missing from the repository" % item)


def tar_tree(folder):
    """The folder as a tar stream, with plain owners and modes (what Windows reports is not what Linux wants)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for path in sorted(folder.rglob("*")):
            info = archive.gettarinfo(str(path), arcname=path.relative_to(folder).as_posix())
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            if info.isdir():
                info.mode = 0o755
                archive.addfile(info)
            else:
                info.mode = 0o644
                with open(path, "rb") as stream:
                    archive.addfile(info, stream)
    return buffer.getvalue()


def need(tool):
    if not shutil.which(tool):
        raise DistError("%s is not on the PATH" % tool)


def check_qt_plugins(packages, qt, where):
    missing = [name for name in QT_PLUGINS if qt and name not in [p.stem for p in packages]]
    if missing:
        raise DistError("the build for %s left out %s: see what CMake says above about Qt" % (where, ", ".join(missing)))


def build_windows(sdk, strip, qt):
    for tool in ("cmake", "mingw32-make", "g++"):
        need(tool)
    code, machine = output(["g++", "-dumpmachine"])
    if code or machine != "x86_64-w64-mingw32":
        raise DistError("g++ on the PATH builds for %r, not for x86_64-w64-mingw32 (MinGW-w64, 64 bit)" % machine)
    build = BUILD / "dist-win"
    remove_tree(build, BUILD)
    configure = ["cmake", "-S", sdk, "-B", build, "-G", "MinGW Makefiles", "-DCMAKE_BUILD_TYPE=Release", "-DDCAPI2_WERROR=ON",
                 "-DDCAPI2_QT_PLUGINS=%s" % ("ON" if qt else "OFF")]
    if qt:
        configure.append("-DCMAKE_PREFIX_PATH=%s" % qt.resolve().as_posix())
    if strip:
        configure.append("-DCMAKE_MODULE_LINKER_FLAGS_RELEASE=-s")
    run(configure)
    run(["cmake", "--build", build, "--target", "dcext2_all", "--parallel", str(os.cpu_count() or 4)])
    packages = sorted(p for part in PARTS for p in (build / part).glob("*/*.dcext2"))
    if not packages:
        raise DistError("the Windows build made no package")
    check_qt_plugins(packages, qt, "Windows")
    facts = {"cc": output(["g++", "--version"])[1].splitlines()[0], "cmake": output(["cmake", "--version"])[1].splitlines()[0]}
    if qt:
        version = qt / "lib" / "cmake" / "Qt6" / "Qt6ConfigVersionImpl.cmake"
        found = re.search(r'PACKAGE_VERSION "([0-9.]+)"', version.read_text(encoding="utf-8")) if version.is_file() else None
        facts["qt"] = found.group(1) if found else "6"
    return packages, facts


def wsl(distro, script, data=None, capture=False):
    """Run a bash script in the distribution. The script travels as base64 and runs from a file: wsl.exe hands the command line to a
    shell of the distribution, which would expand $variables and quotation marks of the script before bash ever read it."""
    step = "$HOME/.dcapi2-dist-step.sh"
    encoded = base64.b64encode(("trap 'rm -f \"$0\"' EXIT\n" + script).encode("utf-8")).decode("ascii")    # the file removes itself
    cmd = ["wsl.exe", "-d", distro, "--", "bash", "-c", "echo %s | base64 -d > %s && bash %s" % (encoded, step, step)]
    kwargs = {"stdout": subprocess.PIPE} if capture else {}
    if data is None:
        kwargs["stdin"] = subprocess.DEVNULL
    else:
        kwargs["input"] = data
    if not capture:
        print("+ [%s] %s" % (distro, script.replace("\n", "; ")), flush=True)
    result = subprocess.run(cmd, **kwargs)
    if result.returncode:
        raise DistError("the script in %s failed (exit code %d): %s" % (distro, result.returncode, script.strip()[:120]))
    return result.stdout if capture else None


def linux_facts(distro, libraries):
    """What these libraries ask of the machine that loads them, read from the libraries themselves."""
    lines = wsl(distro, "cd $HOME/%s/build\n"
                        "objdump -T %s | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -n 1\n"
                        "echo \"[$(objdump -T %s | grep -o 'GLIBCXX_[0-9.]*' | sort -uV | tail -n 1)]\"\n"
                        "readelf -d %s | grep NEEDED | sed 's/.*\\[\\(.*\\)\\]/\\1/' | sort -u | tr '\\n' ' '\n"
                        "echo\n" % (WSL_DIR, libraries, libraries, libraries), capture=True).decode("utf-8", "replace").splitlines()
    if len(lines) < 3 or not lines[0].startswith("GLIBC_"):
        raise DistError("could not read what the Linux libraries need (got %r)" % lines)
    return {"glibc_floor": lines[0].replace("GLIBC_", ""), "glibcxx_floor": lines[1].strip("[]").replace("GLIBCXX_", ""), "needs": lines[2].strip()}


def build_linux(distro, sdk, strip, static_runtime, qt):
    need("wsl.exe")
    wsl(distro, "for t in cmake g++ make python3 tar base64; do command -v $t >/dev/null || { echo \"$t is not installed\"; exit 1; }; done")
    # With --static-runtime the C++ runtime goes into the libraries (docs/dcapi2-guide.md, section 18), so that they do not depend on the
    # libstdc++ of the program that loads them; --exclude-libs keeps what that adds out of the export table (the version script of the
    # examples does the same). Without it they use the system's libstdc++, as a build of your own does. Which is better depends on the
    # machine that builds: a static libstdc++ brings the glibc symbols of its own version along (glibc 2.38 on Debian 13, the floor of the
    # libraries rises from 2.32 to 2.38), so build on the oldest distribution you mean to support if you use it. BUILD-INFO.txt says what
    # the libraries ask for, read from the libraries.
    linker = (["-static-libstdc++", "-static-libgcc", "-Wl,--exclude-libs,ALL"] if static_runtime else []) + (["-s"] if strip else [])
    flags = "-DCMAKE_BUILD_TYPE=Release -DDCAPI2_WERROR=ON -DDCAPI2_QT_PLUGINS=%s" % ("ON" if qt else "OFF")
    if linker:
        flags += " \"-DCMAKE_MODULE_LINKER_FLAGS_RELEASE=%s\"" % " ".join(linker)
    wsl(distro, "set -e\nW=$HOME/%s\nrm -rf $W\nmkdir -p $W/sdk\ntar -xf - -C $W/sdk\n"
                "cmake -S $W/sdk -B $W/build %s\ncmake --build $W/build --target dcext2_all --parallel $(nproc)\n" % (WSL_DIR, flags),
        data=tar_tree(sdk))
    stream = wsl(distro, "cd $HOME/%s/build && tar -cf - $(ls %s 2>/dev/null)" % (WSL_DIR, " ".join("%s/*/*.dcext2" % part for part in PARTS)),
                 capture=True)
    facts = wsl(distro, "g++ --version | head -n 1\ncmake --version | head -n 1\n. /etc/os-release; echo $PRETTY_NAME\nldd --version | head -n 1\n",
                capture=True).decode("utf-8", "replace").splitlines()
    if len(facts) < 4:
        raise DistError("could not read what built the Linux libraries (got %r)" % facts)
    info = {"cc": facts[0], "cmake": facts[1], "os": facts[2], "libc": facts[3], "static_runtime": static_runtime}
    info.update(linux_facts(distro, "examples/*/*.so"))
    info["qt"] = linux_facts(distro, " ".join("plugins/%s/*.so" % name for name in QT_PLUGINS)) if qt else None
    if static_runtime and "libstdc++" in info["needs"]:
        raise DistError("--static-runtime was asked for, but the Linux libraries still need libstdc++ (%s)" % info["needs"])
    wsl(distro, "rm -rf $HOME/%s" % WSL_DIR)

    target = BUILD / "dist-linux"
    remove_tree(target, BUILD)
    packages = []
    with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as archive:
        for member in archive.getmembers():
            if not member.isfile() or not re.fullmatch(r"(%s)/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+\.dcext2" % "|".join(PARTS), member.name):
                raise DistError("unexpected entry in what the Linux build returned: %r" % member.name)
            destination = target / member.name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(archive.extractfile(member).read())
            packages.append(destination)
    if not packages:
        raise DistError("the Linux build made no package")
    check_qt_plugins(packages, qt, "Linux")
    return sorted(packages), info


def element_text(root, tag):
    node = root.find(tag)
    return (node.text or "").strip() if node is not None else ""


def read_package(path, platform):
    """What a single-platform package holds: who it is, its library, and its extra files."""
    with zipfile.ZipFile(path) as package:
        root = ET.fromstring(package.read("info.xml"))
        plugins = {p.get("Platform"): (p.text or "").strip() for p in root.findall("Plugin")}
        if set(plugins) != {platform}:
            raise DistError("%s should carry %s only, but carries %s" % (path, platform, sorted(plugins)))
        files = {}
        for node in root.findall("Files/File"):
            name = (node.text or "").strip()
            files[name] = package.read(name)
        ident = tuple(element_text(root, tag) for tag in ("ApiVersion", "UUID", "Name", "Version"))
        return ident, plugins[platform], package.read(plugins[platform]), files


def check_pe(data):
    if data[:2] != b"MZ" or len(data) < 0x40:
        return "not a PE file"
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[offset:offset + 4] != b"PE\0\0":
        return "not a PE file"
    machine, = struct.unpack_from("<H", data, offset + 4)
    characteristics, = struct.unpack_from("<H", data, offset + 22)
    if machine != 0x8664:
        return "not for x86-64"
    if not characteristics & 0x2000:
        return "not a DLL"
    return ""


def check_elf(data):
    if data[:4] != b"\x7fELF" or len(data) < 20:
        return "not an ELF file"
    if data[4] != 2 or data[5] != 1:
        return "not 64 bit little-endian"
    kind, machine = struct.unpack_from("<HH", data, 16)
    if machine != 0x3E:
        return "not for x86-64"
    if kind != 3:
        return "not a shared object"
    return ""


def merge_packages(sdk, windows, linux):
    """One .dcext2 per plugin with both libraries, made by the packer from the plugin's own manifest."""
    if sorted(p.name for p in windows) != sorted(p.name for p in linux):
        raise DistError("the two builds made different packages: Windows %s, Linux %s" %
                        (sorted(p.name for p in windows), sorted(p.name for p in linux)))
    plugins = sdk / "plugins"
    plugins.mkdir(exist_ok=True)      # (the sources of the plugins that are no examples are there already)
    scratch = BUILD / "dist-merge"
    remove_tree(scratch, BUILD)
    linux_by_name = {p.name: p for p in linux}
    made = []
    for win in windows:
        lin = linux_by_name[win.name]
        ident_w, path_w, binary_w, files_w = read_package(win, WINDOWS)
        ident_l, path_l, binary_l, files_l = read_package(lin, LINUX)
        if ident_w != ident_l or files_w != files_l:
            raise DistError("%s differs between the builds (manifest or extra files)" % win.name)
        for label, data, check in (("Windows", binary_w, check_pe), ("Linux", binary_l, check_elf)):
            problem = check(data)
            if problem:
                raise DistError("the %s library of %s is %s" % (label, win.name, problem))

        folder = scratch / win.stem
        (folder / WINDOWS).mkdir(parents=True)
        (folder / LINUX).mkdir()
        library_w = folder / WINDOWS / Path(path_w).name
        library_l = folder / LINUX / Path(path_l).name
        library_w.write_bytes(binary_w)
        library_l.write_bytes(binary_l)
        command = [sys.executable, sdk / "tools" / "dcext2-pack.py", "--manifest", sdk / win.parent.parent.name / win.parent.name / "info.xml",
                   "--binary", "%s=%s" % (WINDOWS, library_w), "--binary", "%s=%s" % (LINUX, library_l)]
        for name, data in sorted(files_w.items()):
            extra = folder / "files" / name
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_bytes(data)
            command += ["--file", "%s=%s" % (extra, name)]
        output_path = plugins / win.name
        run(command + ["-o", output_path])
        made.append((output_path, ident_w, len(binary_w), len(binary_l)))
    remove_tree(scratch, BUILD)
    return made


def verify_package(sdk, path):
    with zipfile.ZipFile(path) as package:
        if package.testzip() is not None:
            raise DistError("%s is damaged" % path.name)
        info = package.read("info.xml")
        platforms = sorted(p.get("Platform") for p in ET.fromstring(info).findall("Plugin"))
        if platforms != sorted([WINDOWS, LINUX]):
            raise DistError("%s carries %s" % (path.name, platforms))
    scratch = BUILD / "dist-check.xml"
    scratch.write_bytes(info)
    try:
        run([sys.executable, sdk / "tools" / "dcext2-pack.py", "--manifest", scratch, "--check"])
    finally:
        scratch.unlink()


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def git_state():
    code, commit = output(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"])
    if code:
        return "not a git checkout"
    code, changes = output(["git", "-C", ROOT, "status", "--porcelain"])
    return commit + (" plus uncommitted changes" if changes else "")


def kib(size):
    return "%d KiB" % ((size + 1023) // 1024)


def write_notes(sdk, version, made, windows, linux, strip):
    stripped = ", stripped" if strip else ""
    if linux["static_runtime"]:
        runtime = "C++ runtime linked in"
        asks = ["needs %s" % linux["needs"], "and glibc %s or newer" % linux["glibc_floor"]]
    else:
        runtime = "system libstdc++"
        asks = ["needs %s" % linux["needs"], "glibc %s or newer, and a libstdc++ that has GLIBCXX_%s" % (linux["glibc_floor"], linux["glibcxx_floor"])]
    lines = ["DCAPI2 SDK %s" % version, "",
             "Built (UTC):  %s" % datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M"),
             "Source:       %s" % git_state(),
             "",
             "Windows:      pe-x64, built with %s (%s)" % (windows["cc"], windows["cmake"]),
             "              Release, -Werror, C++ runtime linked in%s" % stripped,
             "Linux:        elf-x64, built with %s (%s)" % (linux["cc"], linux["cmake"]),
             "              on %s (%s)" % (linux["os"], linux["libc"]),
             "              Release, -Werror, %s%s" % (runtime, stripped)] + ["              " + a for a in asks]
    if linux["qt"]:
        lines += ["", "With Qt:      %s" % ", ".join(QT_PLUGINS),
                  "              Windows: Qt %s linked in" % windows["qt"],
                  "              Linux: shares the Qt of the program, needs %s," % linux["qt"]["needs"],
                  "              glibc %s or newer, and a libstdc++ that has GLIBCXX_%s" % (linux["qt"]["glibc_floor"], linux["qt"]["glibcxx_floor"])]
    lines += ["", "The plugins were checked against a stand-in for the host; they have not been run in a real one by this build.", ""]
    (sdk / "BUILD-INFO.txt").write_text("\n".join(lines), encoding="utf-8", newline="\n")

    rows = ["Ready-to-install plugin packages", "================================", "",
            "Each .dcext2 holds the plugin for Windows (pe-x64, MinGW-w64) and for Linux (elf-x64, GCC): the program installs the one that",
            "fits its platform. Add a package where the program manages its plugins, or open it. SHA256SUMS has a checksum for each file",
            "(sha256sum -c SHA256SUMS). The sources are in ../examples, and in the folders here; ../README.md says how to build them again.", "",
            "%-28s %-9s %-12s %-12s %s" % ("package", "version", "pe-x64", "elf-x64", "size"), ""]
    sums = []
    for path, ident, size_w, size_l in made:
        rows.append("%-28s %-9s %-12s %-12s %s" % (path.name, ident[3], kib(size_w), kib(size_l), kib(path.stat().st_size)))
        sums.append("%s  %s" % (sha256(path), path.name))
    (sdk / "plugins" / "README.txt").write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    (sdk / "plugins" / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8", newline="\n")


def make_zip(sdk, archive):
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as package:
        for path in sorted(sdk.rglob("*")):
            if path.is_file():
                package.write(path, (Path(sdk.name) / path.relative_to(sdk)).as_posix())
    with zipfile.ZipFile(archive) as package:
        if package.testzip() is not None:
            raise DistError("the zip is damaged")
        written = {n for n in package.namelist()}
    expected = {(Path(sdk.name) / p.relative_to(sdk)).as_posix() for p in sdk.rglob("*") if p.is_file()}
    if written != expected:
        raise DistError("the zip does not hold what the folder holds")
    return len(written)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--distro", default="Debian", help="the WSL distribution that builds the Linux libraries (default: Debian)")
    parser.add_argument("--no-strip", action="store_true", help="keep the symbols in the libraries")
    parser.add_argument("--static-runtime", action="store_true",
                        help="link the C++ runtime into the Linux libraries (see the note in build_linux: it raises the glibc they need)")
    parser.add_argument("--qt", type=Path, metavar="FOLDER", help="a static Qt 6 for Windows, for Protocol Analyzer (left out without it)")
    args = parser.parse_args()
    if args.qt and not (args.qt / "lib" / "cmake" / "Qt6" / "Qt6Config.cmake").is_file():
        raise DistError("there is no Qt 6 in %s" % args.qt)
    strip = not args.no_strip

    version = api_version()
    name = "dcapi2-sdk-" + version
    sdk = DIST / name
    archive = DIST / (name + ".zip")
    DIST.mkdir(exist_ok=True)
    BUILD.mkdir(exist_ok=True)

    say("Copying the SDK to %s" % sdk.relative_to(ROOT))
    remove_tree(sdk, DIST)
    if archive.exists():
        archive.unlink()
    stage_sdk(sdk)

    say("Building for Windows (MinGW-w64)")
    windows, windows_info = build_windows(sdk, strip, args.qt)

    say("Building for Linux (WSL: %s)" % args.distro)
    linux, linux_info = build_linux(args.distro, sdk, strip, args.static_runtime, args.qt)

    say("Packing each plugin with both libraries")
    made = merge_packages(sdk, windows, linux)
    for path, _, _, _ in made:
        verify_package(sdk, path)
    write_notes(sdk, version, made, windows_info, linux_info, strip)

    say("Zipping")
    count = make_zip(sdk, archive)

    print("\n%-28s %-9s %10s %10s %10s" % ("package", "version", "pe-x64", "elf-x64", "package"))
    for path, ident, size_w, size_l in made:
        print("%-28s %-9s %10s %10s %10s" % (path.name, ident[3], kib(size_w), kib(size_l), kib(path.stat().st_size)))
    print("\n%s: %d files, %s" % (archive.relative_to(ROOT), count, kib(archive.stat().st_size)))
    print("sha256 %s" % sha256(archive))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except DistError as e:
        print("build-dist: %s" % e, file=sys.stderr)
        sys.exit(1)

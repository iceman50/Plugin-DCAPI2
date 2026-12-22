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

"""Refresh the files of this folder that come from the NoxDC++ source tree.

The program defines the API: include/dcapi2.h is dcpp/plugins/dcapi2.h there. The C++ helpers, the example, the pack tool,
the schema of the manifest and the three documents are kept in the same tree (sdk/dcapi2, schemas, docs). This copies them
here, so that this folder holds what the program was built and tested with.

    python tools/sync-from-nox.py [--nox PATH] [--check]

--nox    the NoxDC++ source folder (default: ../NoxDCPlusPlus-Source, next to this folder)
--check  change nothing: list what differs, and exit with 1 if anything does
--force  also overwrite a file that has been edited here and not committed

A file that differs from the NoxDC++ copy and has changes here that git has not committed is kept as it is (and listed as
"kept"), so that an edit made in this folder is never lost silently; commit or discard the edit, or use --force. Files that
exist only here (README.md, LICENSE, CMakeLists.txt, .gitignore, .gitattributes and this script) are never touched.
Exit codes: 0 done (or in sync), 1 --check found a difference, 2 some files were kept.
"""

import argparse
import os
import re
import subprocess
import sys

HERE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

# (source relative to the NoxDC++ tree, destination relative to this folder)
FILES = [
    ("dcpp/plugins/dcapi2.h", "include/dcapi2.h"),
    ("sdk/dcapi2/include/dcapi2.hpp", "include/dcapi2.hpp"),
    ("sdk/dcapi2/examples/hello/CMakeLists.txt", "examples/hello/CMakeLists.txt"),
    ("sdk/dcapi2/examples/hello/hello.cpp", "examples/hello/hello.cpp"),
    ("sdk/dcapi2/examples/hello/info.xml", "examples/hello/info.xml"),
    ("sdk/dcapi2/tools/dcext2-pack.py", "tools/dcext2-pack.py"),
    ("schemas/dcext2.xsd", "schemas/dcext2.xsd"),
    ("docs/dcapi2-guide.md", "docs/dcapi2-guide.md"),
    ("docs/dcapi2-migration.md", "docs/dcapi2-migration.md"),
    ("docs/Plugin format (dcext2).txt", "docs/Plugin format (dcext2).txt"),
]


def read(path):
    with open(path, "rb") as f:
        return f.read()


def git(nox, *args):
    """What git says in the NoxDC++ tree, or "" when it cannot say (no git, not a repository)."""
    try:
        done = subprocess.run(["git", "-C", nox, *args], capture_output=True, text=True)
    except OSError:
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def edited_here(target):
    """Whether git sees a change in this folder's copy that is not committed (an untracked file counts: nothing to compare)."""
    if not os.path.isdir(os.path.join(HERE, ".git")):
        return False
    return bool(git(HERE, "status", "--porcelain", "--", target))


def api_version(header):
    text = header.decode("utf-8")
    major = re.search(r"#define\s+DCAPI2_MAJOR\s+(\d+)u?", text)
    minor = re.search(r"#define\s+DCAPI2_MINOR\s+(\d+)u?", text)
    return "%s.%s" % (major.group(1), minor.group(1)) if major and minor else "?"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--nox", default=os.path.join(HERE, "..", "NoxDCPlusPlus-Source"),
                        help="the NoxDC++ source folder (default: ../NoxDCPlusPlus-Source)")
    parser.add_argument("--check", action="store_true", help="change nothing; exit with 1 if a file differs")
    parser.add_argument("--force", action="store_true", help="also overwrite files that were edited here and not committed")
    options = parser.parse_args()
    nox = os.path.abspath(options.nox)

    missing = [source for source, _ in FILES if not os.path.isfile(os.path.join(nox, *source.split("/")))]
    if missing:
        sys.exit("sync-from-nox: %s is not a NoxDC++ source folder with the DCAPI2 SDK; missing: %s" % (nox, ", ".join(missing)))

    differs = 0
    kept = 0
    for source, target in FILES:
        data = read(os.path.join(nox, *source.split("/")))
        destination = os.path.join(HERE, *target.split("/"))
        old = read(destination) if os.path.isfile(destination) else None
        if old == data:
            state = "same"
        elif options.check:
            differs += 1
            state = "new" if old is None else "differs"
        elif old is not None and not options.force and edited_here(target):
            kept += 1
            state = "kept"
        else:
            differs += 1
            state = "new" if old is None else "updated"
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            with open(destination, "wb") as f:
                f.write(data)
        print("%-8s %s" % (state, target))

    header = read(os.path.join(nox, "dcpp", "plugins", "dcapi2.h"))
    commit = git(nox, "rev-parse", "--short", "HEAD")
    pending = git(nox, "status", "--porcelain", "--", *[source for source, _ in FILES])
    print("DCAPI2 %s, from %s%s" % (api_version(header), nox, " (commit %s)" % commit if commit else ""))
    if pending:
        print("note: these files are not committed in the NoxDC++ tree:")
        print("\n".join("  " + line for line in pending.splitlines()))
    if options.check:
        print("%s" % ("in sync" if not differs else "%d file(s) differ: run without --check to update them" % differs))
        return 1 if differs else 0
    print("%d file(s) written, %d already the same" % (differs, len(FILES) - differs - kept))
    if kept:
        print("%d file(s) kept: they have changes here that are not committed (commit or discard them, or use --force)" % kept)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

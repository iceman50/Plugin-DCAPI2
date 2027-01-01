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

"""Makes plugins.xml: a list of plugins that programs with DCAPI2 can show, and install from.

    python tools/make-plugin-list.py --download https://example.org/plugins/ --name "My plugins" PACKAGE...

PACKAGE is a .dcext2 file, or a folder that has some. What the list says of a plugin comes from its package: the manifest, the size and the SHA-256.
Put plugins.xml and the packages on a server that has https://, the packages where --download says (the names of the files are added to it), and give
people the address of plugins.xml: they add it in the plugin browser of their program. It tells them that nobody has checked your list, and shows what
a plugin asks to be allowed to do before it installs one. Make the list again whenever a package changes: one that is not the same byte by byte is
refused.

The list of the DCAPI2 plugins themselves is signed, with a key that only their author has:

    python tools/make-plugin-list.py --official v1.00 --key FILE  of the packages in dist/, for the release with that tag
    python tools/make-plugin-list.py --new-key --key FILE         the key that signs it: needed once, for all lists

Instead of --key the environment variable DCAPI2_PLUGINS_KEY can say where the key is. Never put it into the sources or on a server, and keep a copy of
it in a safe place."""

import argparse
import base64
import datetime
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr
import zipfile

HERE = Path(__file__).resolve().parent
REPOSITORY = "https://github.com/iceman50/Plugin-DCAPI2"
# The public half of the key that signs the list of this repository. Programs that come with that list have it too.
PUBLIC_KEY = "NTlEZGopWDlunbyl7UaDPJfIdcsdH80As40SoBCpz60="
# What goes from the manifest into the list as it is, and whether it has to be there.
FIELDS = (("UUID", True), ("Name", True), ("Version", True), ("ApiVersion", True), ("Author", False), ("Description", False), ("Website", False))
MAX_LIST, MAX_PACKAGE = 2 * 1024 * 1024, 128 * 1024 * 1024


def openssl():
    """The program openssl: of the system, or the one that comes with Git for Windows."""
    found = shutil.which("openssl")
    git = shutil.which("git")
    for place in [Path(git).resolve().parents[1] / folder / "bin" / "openssl.exe" for folder in ("mingw64", "usr")] if git and not found else []:
        found = found or (str(place) if place.is_file() else None)
    if not found:
        sys.exit("The program openssl is needed (Git for Windows has it)")
    return found


def run(*words):
    done = subprocess.run([openssl(), *map(str, words)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if done.returncode:
        sys.exit("openssl %s: %s" % (words[0], done.stderr.decode(errors="replace").strip()))
    return done.stdout


def public_half(key):
    """The 32 bytes of the public key, in base 64."""
    return base64.b64encode(run("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]).decode()


def new_key(key):
    if key.exists():
        sys.exit("%s is there already. A new key would cut off all programs that were made with this one." % key)
    key.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    made = run("genpkey", "-algorithm", "ed25519")
    with open(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(made)
    print("The key is %s: keep a copy of it in a safe place.\nThe public half, for PUBLIC_KEY in this tool and for the programs that come with the list:\n%s" % (key, public_half(key)))


def sign(text, key):
    with tempfile.TemporaryDirectory() as folder:
        body, signature = Path(folder) / "body", Path(folder) / "signature"
        body.write_bytes(text)
        run("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", body, "-out", signature)
        return text + b"<!-- signature: " + base64.b64encode(signature.read_bytes()) + b" -->\n"


def packages(places):
    found = []
    for place in places:
        if place.is_dir():
            found += sorted(place.glob("*.dcext2"), key=lambda path: path.name.lower())
        elif place.is_file():
            found.append(place)
        else:
            sys.exit("%s is not there" % place)
    if not found:
        sys.exit("There are no .dcext2 packages in %s" % ", ".join(map(str, places)))
    return found


def check(manifest, name):
    """The packer knows what a manifest may have in it."""
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / "info.xml"
        file.write_bytes(manifest)
        done = subprocess.run([sys.executable, str(HERE / "dcext2-pack.py"), "--manifest", str(file), "--check"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if done.returncode:
        sys.exit("%s: %s" % (name, done.stdout.decode(errors="replace").strip()))


def entry(path, download):
    """The element of a package."""
    if not re.fullmatch(r"[A-Za-z0-9_+~-][A-Za-z0-9._+~-]{0,127}", path.name):
        sys.exit("%s: the name of a package has only letters, digits and . _ + ~ - in it" % path.name)
    data = path.read_bytes()
    if len(data) > MAX_PACKAGE:
        sys.exit("%s is too large" % path.name)
    try:
        with zipfile.ZipFile(path) as package:
            manifest = package.read("info.xml")
    except (zipfile.BadZipFile, KeyError) as problem:
        sys.exit("%s is no plugin package: %s" % (path.name, problem))
    check(manifest, path.name)
    root = ET.fromstring(manifest)
    lines = ["\t<Plugin>"]
    said = {}
    for tag, needed in FIELDS:
        node = root.find(tag)
        said[tag] = (node.text or "").strip() if node is not None else ""
        if said[tag]:
            lines.append("\t\t<%s>%s</%s>" % (tag, escape(said[tag]), tag))
        elif needed:
            sys.exit("%s: the manifest has no %s" % (path.name, tag))
    for group, tag, values in (("Capabilities", "Capability", [(node.text or "").strip() for node in root.findall("Capabilities/Capability")]),
                               ("Platforms", "Platform", sorted({node.get("Platform") for node in root.findall("Plugin")}))):
        if values:
            lines += ["\t\t<%s>" % group] + ["\t\t\t<%s>%s</%s>" % (tag, escape(value), tag) for value in values] + ["\t\t</%s>" % group]
    lines += ["\t\t<Package Size=%s SHA256=%s>%s</Package>" % (quoteattr(str(len(data))), quoteattr(hashlib.sha256(data).hexdigest()), escape(download + path.name)), "\t</Plugin>"]
    return said, "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("packages", nargs="*", type=Path, metavar="PACKAGE", help="a .dcext2 file, or a folder that has some")
    parser.add_argument("--download", help="the address that the packages are at, without the name of the file: https://...")
    parser.add_argument("--name", help="what the list is called")
    parser.add_argument("--website", help="where a person reads about the plugins: https://...")
    parser.add_argument("-o", "--output", type=Path, help="the file to write (plugins.xml beside the first package)")
    parser.add_argument("--official", metavar="TAG", help="the signed list of this repository, for the release with this tag")
    parser.add_argument("--new-key", action="store_true", help="make the key that signs that list")
    parser.add_argument("--key", type=Path, default=os.environ.get("DCAPI2_PLUGINS_KEY") or None, help="the file with the key that signs")
    # (To try it with a key of one's own.)
    parser.add_argument("--any-key", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if (args.official or args.new_key) and not args.key:
        parser.error("--key is needed: the file with the key that signs the list")
    if args.new_key:
        return new_key(args.key)

    download, name, website, places = args.download, args.name, args.website, args.packages
    if args.official:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", args.official):
            parser.error("%s is no tag" % args.official)
        if not args.key.is_file():
            sys.exit("%s, the key that signs the list, is not there. It is needed for all lists; --new-key makes the first one." % args.key)
        if public_half(args.key) != PUBLIC_KEY and not args.any_key:
            sys.exit("%s is not the key that the programs know (PUBLIC_KEY in this tool)" % args.key)
        download = download or "%s/releases/download/%s/" % (REPOSITORY, args.official)
        name = name or "DCAPI2 plugins"
        website = website or REPOSITORY
        places = places or sorted((HERE.parent / "dist").glob("dcapi2-sdk-*/plugins"))[-1:]
    if not places:
        parser.error("which packages?")
    if not download or not download.startswith("https://"):
        parser.error("--download is needed: the https:// address that the packages are at")
    if not name:
        parser.error("--name is needed: what the list is called")
    if website and not website.startswith(("https://", "http://")):
        parser.error("--website is an address: https://...")
    download = download.rstrip("/") + "/"

    found = packages(places)
    made = [entry(path, download) for path in found]
    ids = [said["UUID"].lower() for said, _ in made]
    if len(set(ids)) != len(ids):
        sys.exit("Two of the packages are the same plugin (UUID)")
    made.sort(key=lambda each: each[0]["Name"].lower())
    lines = ['<?xml version="1.0" encoding="utf-8" standalone="yes"?>', '<PluginList Format="1">', "\t<Name>%s</Name>" % escape(name),
             "\t<Date>%s</Date>" % datetime.date.today().isoformat()] + (["\t<Website>%s</Website>" % escape(website)] if website else [])
    text = "\n".join(lines + [element for _, element in made] + ["</PluginList>", ""]).encode("utf-8")
    if args.official:
        text = sign(text, args.key)
    if len(text) > MAX_LIST:
        sys.exit("The list is too large")
    output = args.output or found[0].parent / "plugins.xml"
    output.write_bytes(text)
    for said, _ in made:
        print("%-24s %s" % (said["Name"], said["Version"]))
    print("Made %s%s. %s" % (output, ", signed" if args.official else "", "Put it into the release %s together with the packages." % args.official if args.official
                             else "Put it on your server; the packages go to %s" % download))


if __name__ == "__main__":
    main()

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

"""Pack a DCAPI2 plugin into a .dcext2 package.

    dcext2-pack.py --manifest info.xml --binary pe-x64=build/hello.dll --binary elf-x64=build/libhello.so \\
                   [--file assets/icon.png ...] -o hello.dcext2

The manifest names the plugin; this tool adds the <Plugin Platform="..."> element of every binary it is given and
a <Files> element for every extra file, checks what the program checks when the package is installed (so that the
mistakes show up here), and writes the zip with info.xml first. A package carries one binary per platform:
pe-x64, pe-arm64 (Windows), elf-x64, elf-arm64 (Linux). Extra files go to the plugin's install folder
at the path given (relative, with "/" separators); a binary lands at the top of that folder, under its file name.

--check validates the manifest and writes nothing: the one you wrote (it has no <Plugin> elements yet; this tool adds them
when it packs the libraries) or the info.xml of a finished package.
"""

import argparse
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

PLATFORMS = ("pe-x64", "pe-arm64", "elf-x64", "elf-arm64")
CAPABILITIES = (
    "chat.read", "chat.write", "chat.intercept", "net.tap", "net.tap.credentials", "net.intercept",
    "net.udp.send", "hub.read", "hub.control", "queue.read", "queue.write", "http", "core.stats",
    "ui.menu", "ui.view", "ui.notify", "ui.native",
)
SETTING_TYPES = ("bool", "int", "string", "choice", "path", "password")
UUID = re.compile(r"^\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}$")
VERSION = re.compile(r"^[0-9]{1,9}(\.[0-9]{1,9}){0,3}$")
KEY = re.compile(r"^[a-z0-9_.-]{1,64}$")
HOST = re.compile(r"^[a-z0-9][a-z0-9.-]*[a-z0-9]$|^[a-z0-9]$")
# A web address as written in a web page: a host name with a port perhaps, then a path of the characters of RFC 3986 that
# cannot end an attribute or start a tag. No user name, no space.
WEBSITE = re.compile(r"[Hh][Tt][Tt][Pp][Ss]?://[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?(:[0-9]{1,5})?"
                     r"([/?#][A-Za-z0-9\-._~:/?#\[\]!$&()*+,;=%]*)?")

MAX_ENTRIES = 1024
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_MANIFEST = 256 * 1024


class PackError(Exception):
    pass


def text(root, tag, required=False):
    nodes = root.findall(tag)
    if len(nodes) > 1:
        raise PackError("the manifest repeats the %s element" % tag)
    if not nodes:
        if required:
            raise PackError("the manifest has no %s element" % tag)
        return ""
    return (nodes[0].text or "").strip()


def bad_text(value, multiline=False):
    """True if the text has what the program refuses in what the user reads: control characters (line breaks and tabs
    only where they are allowed) and characters that change the direction of the text."""
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            if not (multiline and ch in "\t\r\n"):
                return True
        elif 0x80 <= code <= 0x9F or code in (0x2028, 0x2029) or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            return True
    return False


def check_manifest(root):
    """The rules of the program, so that a package that breaks them is not built."""
    if root.tag != "dcext2":
        raise PackError("the root element must be <dcext2> (this is not a DCAPI2 manifest)")
    api = text(root, "ApiVersion", True)
    if not re.match(r"^[0-9]+\.[0-9]+$", api) or int(api.split(".")[0]) != 2:
        raise PackError("ApiVersion must be 2.<minor>, for example 2.0")
    if not UUID.match(text(root, "UUID", True)):
        raise PackError("UUID must look like {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}")
    name = text(root, "Name", True)
    if not name or len(name) > 100:
        raise PackError("Name must be 1 to 100 characters")
    if bad_text(name):
        raise PackError("Name must be one line of text, with no control characters")
    if not VERSION.match(text(root, "Version", True)):
        raise PackError("Version must be one to four numbers separated by dots (1.2.3)")
    author = text(root, "Author")
    if len(author) > 200:
        raise PackError("Author is longer than 200 characters")
    if bad_text(author):
        raise PackError("Author must be one line of text, with no control characters")
    description = text(root, "Description")
    if len(description) > 4000:
        raise PackError("Description is longer than 4000 characters")
    if bad_text(description, True):
        raise PackError("Description has control characters (line breaks and tabs are fine)")
    website = text(root, "Website")
    if website and (len(website) > 500 or not WEBSITE.fullmatch(website)):
        raise PackError("Website must be an http or https address of at most 500 characters, written as in a web page "
                        "(a host name, a port perhaps, a path; no user name, no space, no quotation mark)")
    ui = text(root, "Ui")
    if ui and ui not in ("none", "optional", "required"):
        raise PackError("Ui must be none, optional or required")

    caps = []
    for cap in root.findall("Capabilities/Capability"):
        value = (cap.text or "").strip()
        if value not in CAPABILITIES:
            raise PackError("unknown capability: %s" % value)
        caps.append(value)
    hosts = []
    for host in root.findall("HttpHosts/Host"):
        value = (host.text or "").strip().lower()
        if not HOST.match(value) or len(value) > 253:
            raise PackError("invalid HTTP host: %s" % value)
        if value not in hosts:
            hosts.append(value)
    if len(hosts) > 32:
        raise PackError("too many HTTP hosts (at most 32)")
    if "http" in caps and not hosts:
        raise PackError("the http capability needs at least one <Host> in <HttpHosts>")
    deps = root.findall("Dependencies/Plugin")
    if len(deps) > 32:
        raise PackError("too many dependencies (at most 32)")
    for dep in deps:
        if not UUID.match((dep.text or "").strip()):
            raise PackError("invalid dependency UUID: %s" % (dep.text or "").strip())

    keys = set()
    settings = root.findall("Settings/Setting")
    if len(settings) > 64:
        raise PackError("too many settings (at most 64)")
    for setting in settings:
        key = setting.get("Key", "")
        kind = setting.get("Type", "")
        if not KEY.match(key) or key in keys:
            raise PackError("invalid or repeated setting key: %s" % key)
        keys.add(key)
        if kind not in SETTING_TYPES:
            raise PackError("the setting %s has an unknown type: %s" % (key, kind))
        if len(setting.get("Label", "")) > 200 or len(setting.get("Help", "")) > 1000:
            raise PackError("the label or help of the setting %s is too long" % key)
        if bad_text(setting.get("Label", "")) or bad_text(setting.get("Help", ""), True):
            raise PackError("the label or help of the setting %s has control characters" % key)
        default = setting.get("Default", "")
        if kind == "int":
            lo, hi = setting.get("Min", ""), setting.get("Max", "")
            if lo or hi:
                try:
                    lo_i, hi_i = int(lo), int(hi)
                except ValueError:
                    raise PackError("the setting %s needs both Min and Max as whole numbers" % key)
                if lo_i > hi_i:
                    raise PackError("the setting %s has Min above Max" % key)
            if default:
                try:
                    value = int(default)
                except ValueError:
                    raise PackError("the default of the setting %s is not a whole number" % key)
                if (lo or hi) and not (int(lo) <= value <= int(hi)):
                    raise PackError("the default of the setting %s is outside its range" % key)
        elif kind == "bool":
            if default and default not in ("0", "1", "true", "false"):
                raise PackError("the default of the setting %s must be 0, 1, true or false" % key)
        choices = setting.findall("Choice")
        if kind == "choice":
            if not choices or len(choices) > 64:
                raise PackError("the setting %s needs 1 to 64 choices" % key)
            if any(not c.get("Value") for c in choices):
                raise PackError("a choice of the setting %s has no value" % key)
            if any(len(c.get("Value", "")) > 200 or len(c.get("Label", "")) > 200 or bad_text(c.get("Value", "")) or
                   bad_text(c.get("Label", "")) for c in choices):
                raise PackError("a choice of the setting %s is longer than 200 characters or has control characters" % key)
        elif choices:
            raise PackError("the setting %s has choices but is not a choice" % key)


def package_path_ok(path):
    if not path or path.startswith("/") or "\\" in path or ":" in path:
        return False
    parts = path.split("/")
    return all(p not in ("", ".", "..") for p in parts) and len(path) <= 240


def pack(args):
    manifest_bytes = open(args.manifest, "rb").read()
    if len(manifest_bytes) > MAX_MANIFEST:
        raise PackError("the manifest is larger than %d KiB" % (MAX_MANIFEST // 1024))
    try:
        tree = ET.ElementTree(ET.fromstring(manifest_bytes))
    except ET.ParseError as e:
        raise PackError("the manifest is not valid XML: %s" % e)
    root = tree.getroot()
    check_manifest(root)

    if args.check:
        if not root.findall("Plugin"):
            return "manifest is fine (it names no binary yet: packing adds the <Plugin> elements)"
        return "manifest is fine"

    for old in root.findall("Plugin") + root.findall("Files"):
        root.remove(old)

    contents = {}      # package path -> bytes
    binaries = {}      # platform -> the name the binary is installed under
    for item in args.binary or []:
        platform, _, path = item.partition("=")
        if platform not in PLATFORMS or not path:
            raise PackError("--binary is PLATFORM=PATH with PLATFORM one of %s" % ", ".join(PLATFORMS))
        if platform in binaries:
            raise PackError("two binaries for %s" % platform)
        name = path.replace("\\", "/").rsplit("/", 1)[-1]
        data = open(path, "rb").read()
        if not data:
            raise PackError("%s is empty" % path)
        binaries[platform] = name
        contents["bin/" + platform + "/" + name] = data
        element = ET.SubElement(root, "Plugin", {"Platform": platform})
        element.text = "bin/" + platform + "/" + name
    if not binaries:
        raise PackError("give at least one --binary")

    files = ET.Element("Files")
    for item in args.file or []:
        path, _, target = item.partition("=")
        target = target or path.replace("\\", "/")
        if not package_path_ok(target):
            raise PackError("the install path of %s is not a plain relative path: %s" % (path, target))
        if target == "info.xml" or target in contents:
            raise PackError("the install path %s is taken" % target)
        contents[target] = open(path, "rb").read()
        ET.SubElement(files, "File").text = target
    if len(files):
        root.append(files)

    # What the program installs for one platform: its binary at the top of the folder, the extra files at their paths.
    for platform, name in binaries.items():
        installed = [name.lower()] + [(f.text or "").lower() for f in files]
        if len(set(installed)) != len(installed):
            raise PackError("on %s two files would be installed under one name (%s is one of them)" % (platform, name))
        for target in installed:
            parts = target.split("/")
            if any("/".join(parts[:i]) in installed for i in range(1, len(parts))):
                raise PackError("on %s a file would stand where a folder is needed (%s)" % (platform, target))

    for path, data in contents.items():
        if len(data) > MAX_FILE:
            raise PackError("%s is larger than %d MiB" % (path, MAX_FILE // (1024 * 1024)))
    if sum(len(d) for d in contents.values()) > MAX_TOTAL:
        raise PackError("the package is larger than %d MiB" % (MAX_TOTAL // (1024 * 1024)))
    if len(contents) + 1 > MAX_ENTRIES:
        raise PackError("too many files")

    ET.indent(tree, space="\t")
    final = b'<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="utf-8")
    with zipfile.ZipFile(args.output, "w", zipfile.ZIP_DEFLATED) as package:
        package.writestr("info.xml", final)
        for path in sorted(contents):
            package.writestr(path, contents[path])
    return args.output


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, help="the info.xml of the plugin")
    parser.add_argument("--binary", action="append", help="PLATFORM=PATH of a plugin binary (repeat for more platforms)")
    parser.add_argument("--file", action="append", help="an extra file: PATH or PATH=INSTALL/PATH (repeat)")
    parser.add_argument("-o", "--output", help="the .dcext2 file to write")
    parser.add_argument("--check", action="store_true", help="only check the manifest (yours, or the one of a finished package)")
    args = parser.parse_args()
    if not args.check and not args.output:
        parser.error("-o is required")
    try:
        written = pack(args)
    except (PackError, OSError) as e:
        print("dcext2-pack: %s" % e, file=sys.stderr)
        return 1
    print(written if args.check else "wrote %s" % written)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# Copyright (C) 2026 iceman50
# SPDX-License-Identifier: GPL-3.0-or-later
"""
A pretend media player on the session bus of D-Bus: it owns org.mpris.MediaPlayer2.<name> and answers the two calls that Now
Playing makes (org.freedesktop.DBus.Properties.GetAll and Get) with whatever a JSON file says. It speaks the wire protocol of D-Bus
itself, with no library, so that the plugin's own client is tested against a real bus daemon and a second, independent writer.

    dbus-run-session -- sh -c 'python3 tests/fake_mpris.py --state state.json & sleep 1; <the test>'

The state file is read again for every request, so a test changes the track by rewriting it:

    {"status": "Playing", "title": "Song", "artist": ["A", "B"], "album": "Album", "length_us": 215000000, "position_us": 12000000,
     "genre": ["Rock"], "track": 3, "date": "2019-03-01", "bitrate": 320000, "identity": "Fake Player", "hang": false}

"hang": true makes the player stop answering (the call must time out on the other side). Without --state a fixed track is played.
Run with --self-test to check the encoder against the examples of the specification and exit.
"""
import argparse
import json
import os
import socket
import struct
import sys
import time

DEFAULT = {"status": "Playing", "title": "Fixture Song", "artist": ["Fixture Artist"], "album": "Fixture Album",
           "length_us": 215000000, "position_us": 12000000, "identity": "Fake Player"}


def align_of(c):
    return {'n': 2, 'q': 2, 'b': 4, 'i': 4, 'u': 4, 's': 4, 'o': 4, 'a': 4, 'x': 8, 't': 8, 'd': 8, '(': 8, '{': 8}.get(c, 1)


def extent(sig):
    c = sig[0]
    if c == 'a':
        return 1 + extent(sig[1:])
    if c in '({':
        close = ')' if c == '(' else '}'
        i = 1
        while sig[i] != close:
            i += extent(sig[i:])
        return i + 1
    return 1


class V:
    """A variant: a value with its type."""
    def __init__(self, sig, value):
        self.sig, self.value = sig, value


class Writer:
    def __init__(self):
        self.b = bytearray()

    def align(self, n):
        self.b += b'\0' * ((-len(self.b)) % n)

    def enc(self, sig, v):
        c = sig[0]
        self.align(align_of(c))
        if c == 'y':
            self.b.append(v)
        elif c == 'b':
            self.b += struct.pack('<I', 1 if v else 0)
        elif c in 'nqiuxtd':
            self.b += struct.pack('<' + {'n': 'h', 'q': 'H', 'i': 'i', 'u': 'I', 'x': 'q', 't': 'Q', 'd': 'd'}[c], v)
        elif c in 'so':
            data = v.encode('utf-8')
            self.b += struct.pack('<I', len(data)) + data + b'\0'
        elif c == 'g':
            data = v.encode('ascii')
            self.b.append(len(data))
            self.b += data + b'\0'
        elif c == 'v':
            self.enc('g', v.sig)
            self.enc(v.sig, v.value)
        elif c == 'a':
            element = sig[1:1 + extent(sig[1:])]
            at = len(self.b)
            self.b += b'\0\0\0\0'
            self.align(align_of(element[0]))
            start = len(self.b)
            items = list(v.items()) if element[0] == '{' else v
            for item in items:
                self.enc(element, item)
            self.b[at:at + 4] = struct.pack('<I', len(self.b) - start)
        elif c == '(':
            members = sig[1:-1]
            i = 0
            for value in v:
                n = extent(members[i:])
                self.enc(members[i:i + n], value)
                i += n
        elif c == '{':
            key = extent(sig[1:])
            self.enc(sig[1:1 + key], v[0])
            self.enc(sig[1 + key:-1], v[1])
        else:
            raise ValueError(sig)


def encode(sig, value):
    w = Writer()
    w.enc(sig, value)
    return bytes(w.b)


def message(kind, serial, fields, body_sig='', body=()):
    """fields: list of (code, sig, value)."""
    bw = Writer()
    for i, t in enumerate(body_sig_list(body_sig)):
        bw.enc(t, body[i])
    body_bytes = bytes(bw.b)
    all_fields = list(fields) + ([(8, 'g', body_sig)] if body_sig else [])
    fw = Writer()
    for code, sig, value in all_fields:
        fw.align(8)
        fw.b.append(code)
        fw.enc('g', sig)
        fw.enc(sig, value)
    head = b'l' + bytes([kind, 0, 1]) + struct.pack('<III', len(body_bytes), serial, len(fw.b))
    out = bytearray(head) + fw.b
    out += b'\0' * ((-len(out)) % 8)
    return bytes(out) + body_bytes


def body_sig_list(sig):
    out = []
    while sig:
        n = extent(sig)
        out.append(sig[:n])
        sig = sig[n:]
    return out


class Reader:
    def __init__(self, data):
        self.d, self.p = data, 0

    def align(self, n):
        self.p += (-self.p) % n

    def u32(self):
        self.align(4)
        v = struct.unpack_from('<I', self.d, self.p)[0]
        self.p += 4
        return v

    def string(self, kind='s'):
        if kind == 'g':
            n = self.d[self.p]
            self.p += 1
        else:
            n = self.u32()
        s = self.d[self.p:self.p + n].decode('utf-8')
        self.p += n + 1
        return s

    def value(self, sig):
        c = sig[0]
        self.align(align_of(c))
        if c in 'so':
            return self.string()
        if c == 'g':
            return self.string('g')
        if c == 'u':
            return self.u32()
        if c == 'y':
            self.p += 1
            return self.d[self.p - 1]
        if c == 'v':
            inner = self.string('g')
            return self.value(inner)
        raise ValueError('unsupported ' + sig)


def read_exact(s, n):
    data = b''
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def read_message(s):
    head = read_exact(s, 16)
    body_len, serial, fields_len = struct.unpack_from('<III', head, 4)
    rest = read_exact(s, fields_len + ((-fields_len) % 8) + body_len)
    full = head + rest
    r = Reader(full)
    r.p = 16
    end = 16 + fields_len
    f = {}
    while r.p < end:
        r.align(8)
        code = full[r.p]
        r.p += 1
        sig = r.string('g')
        f[code] = r.value(sig)
    r.p = 16 + fields_len + ((-fields_len) % 8)
    args = []
    for t in body_sig_list(f.get(8, '')):
        args.append(r.value(t))
    return full[1], serial, f, args


class Bus:
    def __init__(self):
        address = os.environ.get('DBUS_SESSION_BUS_ADDRESS', '')
        path = None
        for part in address.split(';'):
            if part.startswith('unix:'):
                for kv in part[5:].split(','):
                    if kv.startswith('path='):
                        path = kv[5:]
        if not path:
            raise SystemExit('no DBUS_SESSION_BUS_ADDRESS with a unix path')
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(path)
        self.s.sendall(b'\0AUTH EXTERNAL ' + str(os.geteuid()).encode().hex().encode() + b'\r\n')
        line = b''
        while not line.endswith(b'\r\n'):
            line += self.s.recv(1)
        if not line.startswith(b'OK'):
            raise SystemExit('login refused: %r' % line)
        self.s.sendall(b'BEGIN\r\n')
        self.serial = 0

    def call(self, dest, path, iface, member, sig='', body=()):
        self.serial += 1
        self.s.sendall(message(1, self.serial, [(1, 'o', path), (2, 's', iface), (3, 's', member), (6, 's', dest)], sig, body))
        while True:
            kind, serial, f, args = read_message(self.s)
            if kind in (2, 3) and f.get(5) == self.serial:
                return kind, args

    def reply(self, to, serial, sig='', body=()):
        self.serial += 1
        self.s.sendall(message(2, self.serial, [(5, 'u', serial), (6, 's', to)], sig, body))

    def error(self, to, serial, name, text):
        self.serial += 1
        self.s.sendall(message(3, self.serial, [(4, 's', name), (5, 'u', serial), (6, 's', to)], 's', (text,)))


def properties(state, iface):
    if iface == 'org.mpris.MediaPlayer2':
        return {'Identity': V('s', state.get('identity', 'Fake Player')), 'CanQuit': V('b', False), 'DesktopEntry': V('s', 'fake')}
    if iface == 'org.mpris.MediaPlayer2.Player':
        meta = {'mpris:trackid': V('o', '/org/fake/track/1')}
        if state.get('title') is not None:
            meta['xesam:title'] = V('s', state['title'])
        artist = state.get('artist')
        if artist is not None:
            meta['xesam:artist'] = V('as', artist) if isinstance(artist, list) else V('s', artist)
        if state.get('album') is not None:
            meta['xesam:album'] = V('s', state['album'])
        if state.get('length_us') is not None:
            meta['mpris:length'] = V(state.get('length_type', 'x'), state['length_us'])
        if state.get('genre') is not None:
            meta['xesam:genre'] = V('as', state['genre'])
        if state.get('track') is not None:
            meta['xesam:trackNumber'] = V('i', state['track'])
        if state.get('date') is not None:
            meta['xesam:contentCreated'] = V('s', state['date'])
        if state.get('bitrate') is not None:
            meta['xesam:audioBitrate'] = V('i', state['bitrate'])
        props = {'PlaybackStatus': V('s', state.get('status', 'Playing')), 'Metadata': V('a{sv}', meta), 'Volume': V('d', 0.5),
                 'CanPlay': V('b', True)}
        if state.get('position_us') is not None:
            props['Position'] = V('x', state['position_us'])
        return props
    return None


def serve(name, state_path):
    bus = Bus()
    kind, args = bus.call('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', 'Hello')
    kind, args = bus.call('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', 'RequestName', 'su',
                          ('org.mpris.MediaPlayer2.' + name, 4))
    if kind != 2 or args[0] != 1:
        raise SystemExit('could not own the name: %r' % (args,))
    sys.stderr.write('fake_mpris: serving org.mpris.MediaPlayer2.%s\n' % name)
    sys.stderr.flush()
    while True:
        try:
            kind, serial, f, args = read_message(bus.s)
        except EOFError:
            return
        if kind != 1:
            continue
        sender = f.get(7)
        state = dict(DEFAULT)
        if state_path:
            try:
                with open(state_path, encoding='utf-8') as fh:
                    state = json.load(fh)
            except (OSError, ValueError):
                pass
        if state.get('hang'):
            continue
        member, iface = f.get(3), f.get(2)
        if iface == 'org.freedesktop.DBus.Properties' and member == 'GetAll' and len(args) == 1:
            props = properties(state, args[0])
            if props is None:
                bus.error(sender, serial, 'org.freedesktop.DBus.Error.UnknownInterface', 'no such interface')
            else:
                bus.reply(sender, serial, 'a{sv}', (props,))
        elif iface == 'org.freedesktop.DBus.Properties' and member == 'Get' and len(args) == 2:
            props = properties(state, args[0]) or {}
            if args[1] in props:
                bus.reply(sender, serial, 'v', (props[args[1]],))
            else:
                bus.error(sender, serial, 'org.freedesktop.DBus.Error.UnknownProperty', 'no such property')
        elif iface == 'org.freedesktop.DBus.Peer' and member == 'Ping':
            bus.reply(sender, serial)
        else:
            bus.error(sender, serial, 'org.freedesktop.DBus.Error.UnknownMethod', 'not here')


def self_test():
    # Encodings worked out by hand from the specification (alignment of each type, lengths of strings and arrays).
    assert encode('s', 'hi') == b'\x02\0\0\0hi\0'
    assert encode('(yu)', (1, 2)) == b'\x01\0\0\0\x02\0\0\0'
    assert encode('as', ['a', 'bc']) == b'\x0f\0\0\0' b'\x01\0\0\0a\0' b'\0\0' b'\x02\0\0\0bc\0'
    assert encode('v', V('u', 7)) == b'\x01u\0\0\x07\0\0\0'
    assert encode('a{sv}', {}) == b'\0\0\0\0\0\0\0\0'
    assert encode('ay', b'') == b'\0\0\0\0'
    assert encode('a{sv}', {'k': V('b', True)}) == (b'\x10\0\0\0' b'\0\0\0\0' b'\x01\0\0\0k\0' b'\x01b\0' b'\0\0\0' b'\x01\0\0\0')
    assert extent('a{sv}') == 5 and extent('(ss)a(yv)') == 4 and extent('aas') == 3
    print('ok')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--name', default='fakeplayer')
    parser.add_argument('--state')
    parser.add_argument('--self-test', action='store_true')
    options = parser.parse_args()
    if options.self_test:
        self_test()
    else:
        serve(options.name, options.state)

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

"""Synthesizes the two short notification sounds of the examples, so that they are made from nothing but this script.

    python make_sounds.py            # writes ../buddy-alert/buddy.wav and ../download-butler/done.wav

Each is a few sine notes with a quick decay: mono, 16-bit, 22,050 Hz, about 0.4 seconds and 17 KiB. The output is the same
on every run (no random numbers, no clock).
"""

import math
import os
import struct
import sys
import wave

RATE = 22050


def note(freq, seconds, volume=0.35):
    """One note: a sine and its octave, with a short attack and an exponential decay so that it does not click."""
    count = int(RATE * seconds)
    attack = int(RATE * 0.005)
    samples = []
    for i in range(count):
        t = i / RATE
        envelope = math.exp(-5.0 * t / seconds) * (min(1.0, i / attack) if attack else 1.0)
        value = math.sin(2 * math.pi * freq * t) + 0.3 * math.sin(2 * math.pi * freq * 2 * t)
        samples.append(volume * envelope * value / 1.3)
    return samples


def write(path, notes):
    samples = []
    for freq, seconds in notes:
        samples += note(freq, seconds)
    data = b"".join(struct.pack("<h", max(-32767, min(32767, int(s * 32767)))) for s in samples)
    with wave.open(path, "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(RATE)
        out.writeframes(data)
    print("wrote %s (%d bytes)" % (path, os.path.getsize(path)))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    # A buddy arrives: two notes going up (E5, A5).
    write(os.path.join(here, "..", "buddy-alert", "buddy.wav"), [(659.25, 0.16), (880.00, 0.24)])
    # A download finished: a rising triad (C5, E5, G5).
    write(os.path.join(here, "..", "download-butler", "done.wav"), [(523.25, 0.12), (659.25, 0.12), (783.99, 0.20)])
    return 0


if __name__ == "__main__":
    sys.exit(main())

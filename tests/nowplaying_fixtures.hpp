/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

// Replies of a real D-Bus daemon (dbus-daemon 1.16, Debian 13), captured whole off the socket, as the reader of np_dbus.hpp sees them.
// They are here so that the D-Bus code is tested against messages it did not write.
//
//   listnames        the answer of the daemon itself to ListNames (an array of strings), made by the daemon
//   daemon_getall    the daemon's own answer to Properties.GetAll("org.freedesktop.DBus") (an a{sv} holding arrays of strings)
//   getall_player    GetAll("org.mpris.MediaPlayer2.Player") of tests/fake_mpris.py, routed by the daemon (which adds the sender and
//                    renumbers); busctl (systemd's own D-Bus library) decodes it as: PlaybackStatus "Playing", Metadata {xesam:title
//                    "Fixture Song é中", xesam:artist ["Fixture Artist", "Second Artist"], xesam:album "Fixture Album", mpris:length 215000000
//                    (x), xesam:genre ["Rock"], xesam:trackNumber 3, xesam:contentCreated "2019-03-01", xesam:audioBitrate 320000 (i),
//                    mpris:trackid (o)}, Volume 0.5, CanPlay true, Position 12345678 (x)
//   get_identity     Properties.Get("org.mpris.MediaPlayer2", "Identity"): a variant holding "Fake Player"
//   unknown_method   an error reply (org.freedesktop.DBus.Error.UnknownMethod, "not here")
//
// To make them again: tests/fake_mpris.py on a private bus (dbus-run-session), and a client that prints the replies in hex.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace fixtures {

using std::vector;

inline vector<uint8_t> hex_bytes(const char* hex) {
	vector<uint8_t> out;
	auto nibble = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
	for(size_t i = 0; hex[i] && hex[i + 1]; i += 2) out.push_back(static_cast<uint8_t>(nibble(hex[i]) * 16 + nibble(hex[i + 1])));
	return out;
}

inline vector<uint8_t> listnames() {
	return hex_bytes(
		"6c0201015d000000030000003d00000006017300040000003a312e340000000005017500040000000801670002617300"
		"07017300140000006f72672e667265656465736b746f702e444275730000000059000000140000006f72672e66726565"
		"6465736b746f702e4442757300000000210000006f72672e6d707269732e4d65646961506c61796572322e66616b6570"
		"6c61796572000000040000003a312e3400000000040000003a312e3000");
}

inline vector<uint8_t> daemon_getall() {
	return hex_bytes(
		"6c020101b9000000040000004500000006017300040000003a312e340000000005017500050000000801670005617b73"
		"767d00000000000007017300140000006f72672e667265656465736b746f702e4442757300000000b100000000000000"
		"0800000046656174757265730002617300000000340000001a0000004163746976617461626c65536572766963657343"
		"68616e67656400000f00000048656164657246696c746572696e6700000000000a000000496e74657266616365730002"
		"61730000490000001f0000006f72672e667265656465736b746f702e444275732e4d6f6e69746f72696e670020000000"
		"6f72672e667265656465736b746f702e444275732e44656275672e537461747300");
}

inline vector<uint8_t> getall_player() {
	return hex_bytes(
		"6c020001180200000500000035000000050175000200000006017300040000003a312e34000000000801670005617b73"
		"767d00000000000007017300040000003a312e300000000010020000000000000e000000506c61796261636b53746174"
		"757300017300000007000000506c6179696e670000000000080000004d657461646174610005617b73767d0088010000"
		"0d0000006d707269733a747261636b696400016f00000000110000002f6f72672f66616b652f747261636b2f31000000"
		"0b000000786573616d3a7469746c650001730000120000004669787475726520536f6e6720c3a9e4b8ad000000000000"
		"0c000000786573616d3a6172746973740002617300000000260000000e00000046697874757265204172746973740000"
		"0d0000005365636f6e6420417274697374000000000000000b000000786573616d3a616c62756d00017300000d000000"
		"4669787475726520416c62756d0000000c0000006d707269733a6c656e6774680001780000000000c0a3d00c00000000"
		"0b000000786573616d3a67656e726500026173000900000004000000526f636b00000000000000001100000078657361"
		"6d3a747261636b4e756d626572000169000000000300000014000000786573616d3a636f6e74656e7443726561746564"
		"000173000a000000323031392d30332d303100000000000012000000786573616d3a617564696f426974726174650001"
		"6900000000e2040006000000566f6c756d65000164000000000000000000e03f0700000043616e506c61790001620000"
		"010000000000000008000000506f736974696f6e000178004e61bc0000000000");
}

inline vector<uint8_t> get_identity() {
	return hex_bytes(
		"6c02000114000000060000002d000000050175000300000006017300040000003a312e34000000000801670001760000"
		"07017300040000003a312e3000000000017300000b00000046616b6520506c6179657200");
}

inline vector<uint8_t> unknown_method() {
	return hex_bytes(
		"6c0300010d000000070000006500000004017300280000006f72672e667265656465736b746f702e444275732e457272"
		"6f722e556e6b6e6f776e4d6574686f640000000000000000050175000600000006017300040000003a312e3400000000"
		"080167000173000007017300040000003a312e3000000000080000006e6f74206865726500");
}

} // namespace fixtures

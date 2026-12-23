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

#include "testing.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>

using namespace mock;

namespace {

const uint64_t kT0 = 1800000000;

struct World {
	Mock m;
	uint64_t now = kT0;
	explicit World(Options o = options("wire-tap", "wire_tap")) : m(std::move(o)) {
		std::string error;
		if(!m.load(error)) { std::cerr << "load failed: " << error << "\n"; std::exit(3); }
	}
	void startOk() { const auto st = m.start(); CHECK_EQ(st, DCAPI2_OK); m.emitUiReady(); m.sync(); }
	void set(const std::string& key, const std::string& value) { CHECK_EQ(m.userSetting(key, value), DCAPI2_OK); m.sync(); }
	void tick(unsigned n = 1) { for(unsigned i = 0; i < n; ++i) m.emitTimerSecond(++now); m.sync(); }
	void on() { CHECK(m.runCommand("/wiretap on")); m.sync(); }
	void off() { CHECK(m.runCommand("/wiretap off")); m.sync(); }

	static int32_t channelOf(int32_t event) {
		if(event == DCAPI2_EV_NET_HUB_IN || event == DCAPI2_EV_NET_HUB_OUT) return DCAPI2_NET_HUB;
		if(event == DCAPI2_EV_NET_PEER_IN || event == DCAPI2_EV_NET_PEER_OUT) return DCAPI2_NET_PEER;
		return DCAPI2_NET_UDP;
	}
	// One line on the wire. (The mock plays the host: it cuts the line to what the plugin asked for and takes credentials out.)
	void line(int32_t event, const std::string& payload, int32_t protocol = DCAPI2_PROTO_ADC, uint32_t flags = 0) {
		NetMsg n;
		n.event = event; n.channel = channelOf(event); n.protocol = protocol; n.flags = flags; n.payload = payload;
		if(n.channel == DCAPI2_NET_HUB) n.hub = 3;
		if(n.channel == DCAPI2_NET_PEER) { n.peer = 7; n.port = 412; n.ip = "10.0.0.2"; }
		if(n.channel == DCAPI2_NET_UDP) { n.port = 6000; n.ip = "10.0.0.3"; }
		m.net(n);
	}
	void hubIn(const std::string& payload, int32_t protocol = DCAPI2_PROTO_ADC) { line(DCAPI2_EV_NET_HUB_IN, payload, protocol); m.sync(); }
	void hubOut(const std::string& payload, int32_t protocol = DCAPI2_PROTO_ADC) { line(DCAPI2_EV_NET_HUB_OUT, payload, protocol); m.sync(); }

	std::vector<std::string> tab() {
		m.sync();
		std::vector<std::string> out;
		for(const auto& t: m.logTitles) if(t.second == "Wire Tap") { auto it = m.logLines.find(t.first); if(it != m.logLines.end()) out.insert(out.end(), it->second.begin(), it->second.end()); }
		return out;
	}
	std::string last() { const auto t = tab(); return t.empty() ? std::string() : t.back(); }
	size_t count(const std::string& part) {
		size_t n = 0;
		for(const auto& l: tab()) if(l.find(part) != std::string::npos) ++n;
		for(const auto& l: m.systemLog) if(l.find(part) != std::string::npos) ++n;
		return n;
	}
	bool said(const std::string& part) { return count(part) > 0; }
	size_t trafficLines() { size_t n = 0; for(const auto& l: tab()) if(l.compare(0, 3, "<< ") == 0 || l.compare(0, 3, ">> ") == 0) ++n; return n; }
	bool everywhere(const std::string& part) { return said(part); }
	size_t subs() { return m.subscriptions(); }
};

const size_t kBase = 3;      // UI_READY (the tab), the clock, the settings

} // namespace

TEST(describe_and_start) {
	World w;
	CHECK_EQ(w.m.describedName, std::string("Wire Tap"));
	CHECK_EQ(w.m.describedUuid, w.m.manifestUuid);
	CHECK_EQ(w.m.granted(), w.m.manifestCaps());
	CHECK_EQ(w.m.manifestCaps(), uint64_t(DCAPI2_CAP_NET_TAP | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_MENU));
	CHECK((w.m.granted() & DCAPI2_CAP_NET_TAP_CREDENTIALS) == 0);       // never
	CHECK((w.m.granted() & DCAPI2_CAP_NET_INTERCEPT) == 0);
	w.startOk();
	CHECK_EQ(w.subs(), kBase);
	CHECK_EQ(w.m.commandNames().size(), size_t(1));
	CHECK_EQ(w.m.registeredMenus(), size_t(2));
	CHECK_EQ(w.m.openLogs(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_EQ(w.subs(), size_t(0));
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(it_is_off_until_asked) {
	World w;
	w.startOk();
	w.hubIn("IINF NIfoo");
	w.hubOut("BINF AAAA");
	CHECK_EQ(w.trafficLines(), size_t(0));
	CHECK_EQ(w.subs(), kBase);               // not even a subscription: the host copies nothing
	// No setting turns it on (nor is any stored one read as such).
	CHECK_EQ(w.m.userSetting("capture", "1"), DCAPI2_E_NOTFOUND);
	CHECK_EQ(w.m.userSetting("enabled", "1"), DCAPI2_E_NOTFOUND);
	w.m.stop();
	w.m.setConfigRaw("capture", "1", 'b');
	w.m.setConfigRaw("enabled", "1", 'b');
	w.m.setConfigRaw("capturing", "1", 'b');
	w.startOk();
	CHECK_EQ(w.subs(), kBase);
	w.hubIn("IINF NIfoo");
	CHECK_EQ(w.trafficLines(), size_t(0));
	w.m.stop();
}

TEST(on_by_command_shows_hub_lines_both_ways) {
	World w;
	w.startOk();
	w.on();
	CHECK(w.said("Capture started: hub, both ways, up to 512 bytes a line, at most 100 lines a second, chat text hidden. It stops by itself after 10 minutes."));
	CHECK_EQ(w.subs(), kBase + 2);
	w.hubIn("IINF NIfoo");
	w.hubOut("BINF AAAA NIbar", DCAPI2_PROTO_ADC);
	w.hubIn("$Lock EXTENDEDPROTOCOL Pk=x", DCAPI2_PROTO_NMDC);
	const auto t = w.tab();
	CHECK(std::find(t.begin(), t.end(), "<< hub#3 adc 10.0.0.1:411 | IINF NIfoo") != t.end());
	CHECK(std::find(t.begin(), t.end(), ">> hub#3 adc 10.0.0.1:411 | BINF AAAA NIbar") != t.end());
	CHECK(std::find(t.begin(), t.end(), "<< hub#3 nmdc 10.0.0.1:411 | $Lock EXTENDEDPROTOCOL Pk=x") != t.end());
	// Peers and UDP are not wanted: no observers for them, so nothing comes.
	w.line(DCAPI2_EV_NET_PEER_IN, "CSUP ADBASE"); w.line(DCAPI2_EV_NET_UDP_IN, "URES x"); w.m.sync();
	CHECK_EQ(w.trafficLines(), size_t(3));
	w.on();
	CHECK(w.said("Already capturing."));
	CHECK_EQ(w.subs(), kBase + 2);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(menu_items_start_and_stop_and_the_summary_is_told) {
	World w;
	w.startOk();
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Wire Tap: start capture"));
	w.m.sync();
	CHECK_EQ(w.subs(), kBase + 2);
	w.hubIn("IINF NIfoo");
	w.set("hide", "iinf");
	w.hubIn("IINF NIbar");
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Wire Tap: stop capture"));
	w.m.sync();
	CHECK_EQ(w.subs(), kBase);
	CHECK(w.said("Capture stopped: 1 lines shown, 1 left out by the filters, 0 not shown because of the limits."));
	w.hubIn("IINF NIafter");
	CHECK_EQ(w.trafficLines(), size_t(1));
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Wire Tap: stop capture"));
	w.m.sync();
	CHECK(w.said("Not capturing."));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(what_is_watched_follows_the_settings) {
	World w;
	w.startOk();
	w.set("peer", "1");
	w.set("udp", "1");
	w.on();
	CHECK_EQ(w.subs(), kBase + 6);
	w.line(DCAPI2_EV_NET_PEER_IN, "CGET file TTH/ABC 0 -1", DCAPI2_PROTO_ADC);
	w.line(DCAPI2_EV_NET_PEER_OUT, "$ADCSND file x 0 5", DCAPI2_PROTO_NMDC);
	w.line(DCAPI2_EV_NET_UDP_IN, "URES SIAA", DCAPI2_PROTO_ADC);
	w.line(DCAPI2_EV_NET_UDP_OUT, "USCH x", DCAPI2_PROTO_ADC);
	w.m.sync();
	auto t = w.tab();
	CHECK(std::find(t.begin(), t.end(), "<< peer#7 adc 10.0.0.2:412 | CGET file TTH/ABC 0 -1") != t.end());
	CHECK(std::find(t.begin(), t.end(), ">> peer#7 nmdc 10.0.0.2:412 | $ADCSND file x 0 5") != t.end());
	CHECK(std::find(t.begin(), t.end(), "<< udp adc 10.0.0.3:6000 | URES SIAA") != t.end());
	CHECK(std::find(t.begin(), t.end(), ">> udp adc 10.0.0.3:6000 | USCH x") != t.end());
	// While capturing, a changed setting makes new observers (and gives the old back).
	w.set("direction", "in");
	CHECK_EQ(w.subs(), kBase + 3);
	CHECK(w.said("Settings changed: hub, peer, udp, incoming only"));
	w.hubOut("BINF out");
	w.hubIn("BINF in");
	CHECK_EQ(w.last(), std::string("<< hub#3 adc 10.0.0.1:411 | BINF in"));
	w.set("direction", "out");
	CHECK_EQ(w.subs(), kBase + 3);
	w.hubIn("BINF in2");
	w.hubOut("BINF out2");
	CHECK_EQ(w.last(), std::string(">> hub#3 adc 10.0.0.1:411 | BINF out2"));
	w.set("hub", "0");
	w.set("peer", "0");
	CHECK_EQ(w.subs(), kBase + 1);
	w.set("udp", "0");                       // nothing left to watch: it stops, and says so
	CHECK_EQ(w.subs(), kBase);
	CHECK(w.said("Capture stopped: no kind of connection is selected any more."));
	w.on();
	CHECK(w.said("No kind of connection is selected in the settings"));
	CHECK_EQ(w.subs(), kBase);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_host_is_asked_to_cut_the_line) {
	World w;
	w.startOk();
	w.set("payload", "64");
	w.on();
	w.hubIn(std::string(500, 'a'));
	auto l = w.last();
	CHECK(l.find(std::string(64, 'a')) != std::string::npos);
	CHECK(l.find(std::string(65, 'a')) == std::string::npos);
	CHECK(l.find("[cut: 64 of 500 bytes]") != std::string::npos);
	w.set("payload", "4096");
	w.hubIn(std::string(5000, 'b'));
	l = w.last();
	CHECK(l.find(std::string(4096, 'b')) == std::string::npos);        // 3000 are shown of the 4096 that came
	CHECK(l.find(std::string(2900, 'b')) != std::string::npos);
	CHECK(l.size() <= 4096);
	CHECK(l.find("[cut: 4096 of 5000 bytes]") != std::string::npos);
	CHECK_EQ(w.m.userSetting("payload", "63"), DCAPI2_E_ARG);
	CHECK_EQ(w.m.userSetting("payload", "4097"), DCAPI2_E_ARG);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(credentials_never_reach_it) {
	World w;
	w.startOk();
	w.on();
	w.hubOut("HPAS secret1 secret2");
	w.hubOut("$MyPass hunter2", DCAPI2_PROTO_NMDC);
	w.hubIn("IINF PDXYZ123 NIbob KYkeykeykey");
	w.line(DCAPI2_EV_NET_HUB_OUT, "BINF AAAA PDprivateid123", DCAPI2_PROTO_ADC); w.m.sync();
	for(const char* secret: { "secret1", "secret2", "hunter2", "XYZ123", "keykeykey", "privateid123" }) {
		CHECK(!w.said(secret));
	}
	CHECK(w.said(">> hub#3 adc 10.0.0.1:411 | HPAS * *  [redacted]"));
	CHECK(w.said(">> hub#3 nmdc 10.0.0.1:411 | $MyPass *  [redacted]"));
	CHECK(w.said("| IINF PD* NIbob KY*  [redacted]"));
	CHECK((w.m.granted() & DCAPI2_CAP_NET_TAP_CREDENTIALS) == 0);
	w.m.stop();
}

TEST(what_people_say_is_hidden_unless_asked) {
	World w;
	w.startOk();
	w.on();
	const std::string bmsg = "BMSG ABCD hello\\severybody", dmsg = "DMSG ABCD EFGH psst\\ssecret";
	w.hubIn(bmsg);
	w.hubIn("IMSG welcome\\sto\\sthe\\shub");
	w.hubIn(dmsg);
	w.hubOut("EMSG ABCD EFGH psst\\ssecret");
	w.hubOut("BMSG");
	w.hubIn("<bob> the password is swordfish", DCAPI2_PROTO_NMDC);
	w.hubOut("$To: bob From: me $<me> meet me at noon", DCAPI2_PROTO_NMDC);
	w.hubOut("$MCTo: bob $<me> private too", DCAPI2_PROTO_NMDC);
	for(const char* word: { "hello", "welcome", "psst", "swordfish", "noon", "private too" }) CHECK(!w.said(word));
	CHECK(w.said("| chat: text hidden (" + std::to_string(bmsg.size()) + " bytes)"));
	CHECK(w.said("| private message: text hidden (" + std::to_string(dmsg.size()) + " bytes)"));
	CHECK(w.said("| chat: text hidden (4 bytes)"));
	CHECK_EQ(w.trafficLines(), size_t(8));
	// What only looks like chat is not hidden.
	w.hubIn("BMSGX not chat");
	w.hubIn("BINF AAAA NImsg");
	w.hubIn("XMSG nothing");
	CHECK(w.said("| BMSGX not chat"));
	CHECK(w.said("| BINF AAAA NImsg"));
	CHECK(w.said("| XMSG nothing"));
	// And when it is asked for, it is shown.
	w.set("hide_chat", "0");
	w.hubIn("BMSG ABCD hello\\severybody");
	CHECK(w.said("| BMSG ABCD hello\\severybody"));
	w.m.stop();
}

TEST(filters_and_their_order) {
	World w;
	w.startOk();
	w.set("only", "BINF; $Search ;;");
	w.on();
	w.hubIn("BINF AAAA");
	w.hubIn("IINF AAAA");
	w.hubIn("$Search Hub:me F?T?0?9?foo", DCAPI2_PROTO_NMDC);
	w.hubIn("BSCH AAAA ANfoo");
	CHECK_EQ(w.trafficLines(), size_t(2));
	w.set("hide", "aaaa");               // wins over "only"
	w.hubIn("BINF AAAA");
	w.hubIn("BINF BBBB");
	CHECK_EQ(w.trafficLines(), size_t(3));
	CHECK_EQ(w.last(), std::string("<< hub#3 adc 10.0.0.1:411 | BINF BBBB"));
	// Only filters that are text and short are taken, and not too many.
	std::string many;
	for(int i = 0; i < 100; ++i) many += "p" + std::to_string(100 + i) + ";";
	w.set("only", many + std::string(100, 'x') + ";BINF");
	w.hubIn("BINF CCCC");                // "BINF" is past the 16th: not read
	CHECK_EQ(w.trafficLines(), size_t(3));
	w.hubIn("p100 here");
	CHECK_EQ(w.trafficLines(), size_t(4));
	w.set("only", "");
	w.set("hide", "");
	w.hubIn("anything");
	CHECK_EQ(w.trafficLines(), size_t(5));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_busy_hub_is_counted_not_followed) {
	World w;
	w.startOk();
	w.set("rate", "10");
	w.on();
	for(int i = 0; i < 50; ++i) w.line(DCAPI2_EV_NET_HUB_IN, "BINF AAAA N" + std::to_string(i));
	w.m.sync();
	CHECK_EQ(w.trafficLines(), size_t(10));
	CHECK(!w.said("lines were not shown"));
	w.tick();
	CHECK(w.said("40 lines were not shown in the last second (at most 10 are shown a second, and no more than 2000 looked at)."));
	// The next second has its own allowance.
	for(int i = 0; i < 12; ++i) w.line(DCAPI2_EV_NET_HUB_IN, "BINF BBBB N" + std::to_string(i));
	w.m.sync();
	CHECK_EQ(w.trafficLines(), size_t(20));
	w.tick();
	CHECK(w.said("2 lines were not shown in the last second"));
	w.tick();
	CHECK_EQ(w.count("lines were not shown"), size_t(2));       // a quiet second says nothing
	// A flood: only a number of them are looked at.
	for(int i = 0; i < 30000; ++i) w.line(DCAPI2_EV_NET_HUB_IN, "BINF CCCC");
	w.m.sync();
	CHECK_EQ(w.trafficLines(), size_t(30));
	w.tick();
	CHECK(w.said("29990 lines were not shown in the last second"));
	w.off();
	CHECK(w.said("Capture stopped: 30 lines shown, 0 left out by the filters, 30032 not shown because of the limits."));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_most_it_may_write_is_within_what_the_host_takes) {
	World w;
	w.startOk();
	w.set("rate", "400");
	w.on();
	for(int i = 0; i < 700; ++i) w.line(DCAPI2_EV_NET_HUB_IN, "BINF AAAA N" + std::to_string(i));
	w.m.sync();
	CHECK_EQ(w.trafficLines(), size_t(400));
	w.tick();
	CHECK_EQ(w.m.countStatus(DCAPI2_E_LIMIT), size_t(0));        // the host takes 500 a second
	CHECK_EQ(w.m.userSetting("rate", "401"), DCAPI2_E_ARG);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(binary_and_hostile_lines_are_made_safe) {
	World w;
	w.startOk();
	w.on();
	w.hubIn(std::string("\x00\x01\xff\xfe", 4) + "abc");
	CHECK(w.said("| [binary, 7 bytes] 0001fffe616263"));
	const std::string escapes = "\x1b[31mred\x1b]0;title\x07";
	w.hubIn(escapes);
	CHECK(w.said("| [binary, " + std::to_string(escapes.size()) + " bytes] 1b5b33316d726564"));
	w.line(DCAPI2_EV_NET_HUB_IN, "plain text but flagged", DCAPI2_PROTO_ADC, DCAPI2_NETF_BINARY); w.m.sync();
	CHECK(w.said("| [binary, 22 bytes] 706c61696e2074657874"));
	w.hubIn(std::string(100, '\x02'));
	{
		std::string hex;
		for(int i = 0; i < 24; ++i) hex += "02";
		CHECK(w.said("| [binary, 100 bytes] " + hex + "..."));
	}
	// Text that is not UTF-8, or is made to confuse: still one safe line.
	w.hubIn("caf\xe9 \xc3\x28 \xf0\x28\x8c\xbc ok");
	w.hubIn("bidi \xe2\x80\xae txet \xe2\x80\xa6 \xc2\x9b[31m done");
	w.hubIn("tabs\tand\r\nlines");
	for(const auto& l: w.tab()) for(const unsigned char c: l) CHECK(c >= 0x20 && c != 0x7f);
	CHECK(w.said("| tabs and  lines"));
	// The address and the charset come from outside as well.
	NetMsg n;
	n.event = DCAPI2_EV_NET_HUB_IN; n.channel = DCAPI2_NET_HUB; n.protocol = DCAPI2_PROTO_NMDC; n.hub = 9;
	n.ip = "1.2.3.4\r\nFAKE LINE"; n.encoding = "x\ny" + std::string(100, 'z'); n.payload = "$Hello";
	w.m.net(n); w.m.sync();
	for(const auto& l: w.tab()) for(const unsigned char c: l) CHECK(c >= 0x20 && c != 0x7f);
	n.encoding = "windows-1252"; n.ip = ""; n.port = 0; n.payload = "$Quit bob";
	w.m.net(n); w.m.sync();
	CHECK_EQ(w.last(), std::string("<< hub#9 nmdc/windows-1252 ? | $Quit bob"));
	n.encoding = "UTF-8"; n.flags = DCAPI2_NETF_TLS;
	w.m.net(n); w.m.sync();
	CHECK_EQ(w.last(), std::string("<< hub#9 nmdc ? tls | $Quit bob"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(lost_events_are_reported) {
	World w;
	w.startOk();
	w.on();
	w.m.emitDropped(DCAPI2_EV_NET_HUB_IN, 42);
	w.m.sync();
	CHECK(w.said("The host lost 42 lines because this plugin could not keep up"));
	w.off();
	w.m.emitDropped(DCAPI2_EV_NET_HUB_IN, 5);
	w.m.sync();
	CHECK_EQ(w.count("The host lost"), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(it_stops_by_itself) {
	World w;
	w.startOk();
	w.set("minutes", "1");
	w.on();
	w.hubIn("BINF a");
	w.tick(59);
	CHECK_EQ(w.subs(), kBase + 2);
	w.tick(1);
	CHECK_EQ(w.subs(), kBase);
	CHECK(w.said("Capture stopped (time is up): 1 lines shown"));
	w.hubIn("BINF b");
	CHECK_EQ(w.trafficLines(), size_t(1));
	// Started again, the time starts again.
	w.on();
	w.tick(59);
	CHECK_EQ(w.subs(), kBase + 2);
	w.tick(1);
	CHECK_EQ(w.subs(), kBase);
	CHECK_EQ(w.m.userSetting("minutes", "0"), DCAPI2_E_ARG);
	CHECK_EQ(w.m.userSetting("minutes", "241"), DCAPI2_E_ARG);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(status_and_usage) {
	World w;
	w.startOk();
	CHECK(w.m.runCommand("/wiretap"));
	CHECK(w.said("Not capturing. /wiretap on starts it"));
	w.on();
	w.hubIn("BINF a");
	CHECK(w.m.runCommand("/wiretap status"));
	CHECK(w.said("Capturing: hub, both ways"));
	CHECK(w.said("So far: 1 lines shown"));
	CHECK(w.m.runCommand("/wiretap bogus"));
	CHECK(w.said("Usage: /wiretap on | off | status"));
	CHECK(w.m.runCommand("/wiretap   START "));
	CHECK(w.said("Already capturing."));
	CHECK(w.m.runCommand("/wiretap Stop"));
	CHECK_EQ(w.subs(), kBase);
	w.m.stop();
}

TEST(it_can_be_stopped_while_capturing_and_started_again) {
	World w;
	for(int round = 0; round < 3; ++round) {
		w.startOk();
		CHECK_EQ(w.subs(), kBase);                // always off at the start
		w.set("peer", "1");
		w.on();
		CHECK_EQ(w.subs(), kBase + 4);
		w.hubIn("BINF a");
		w.m.stop();
		CHECK_EQ(w.subs(), size_t(0));
		CHECK_EQ(w.m.registeredCommands(), size_t(0));
		CHECK_EQ(w.m.registeredMenus(), size_t(0));
		CHECK_EQ(w.m.openLogs(), size_t(0));
	}
	CHECK_NO_MISTAKES(w.m);
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(without_a_window_it_captures_nothing) {
	auto o = options("wire-tap", "wire_tap");
	o.ui = false;
	World w(std::move(o));
	w.startOk();
	w.on();
	CHECK(w.said("There is no window to show the traffic in, so nothing is captured."));
	CHECK_EQ(w.subs(), size_t(3));               // (the clock, the settings, and the window that never came)
	w.hubIn("BINF a");
	CHECK_EQ(w.m.openLogs(), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(without_net_tap_it_says_so) {
	auto o = options("wire-tap", "wire_tap");
	o.deny = { "net.tap" };
	World w(std::move(o));
	w.startOk();
	w.on();
	CHECK(w.said("Cannot watch the traffic"));
	CHECK(w.said("the net.tap capability was not granted"));
	CHECK_EQ(w.subs(), kBase);
	CHECK(w.m.runCommand("/wiretap status"));
	CHECK(w.said("Not capturing."));
	w.set("peer", "1");
	w.on();
	CHECK_EQ(w.subs(), kBase);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(it_holds_up_under_threads) {
	World w;
	w.startOk();
	w.set("rate", "2");                  // (the clock of this test runs far faster than a second a tick, and the host counts real time)
	std::atomic<bool> stop { false };
	std::thread ui([&] {
		for(int i = 0; i < 300 && !stop; ++i) {
			w.m.runCommand(i % 3 == 0 ? "/wiretap on" : i % 3 == 1 ? "/wiretap off" : "/wiretap status");
			if(i % 10 == 0) w.m.clickMenu(DCAPI2_MENU_PLUGINS, i % 20 ? "Wire Tap: start capture" : "Wire Tap: stop capture");
			std::this_thread::sleep_for(std::chrono::microseconds(100));
		}
	});
	std::thread settings([&] {
		const char* directions[] = { "both", "in", "out" };
		for(int i = 0; i < 200 && !stop; ++i) {
			w.m.userSetting("direction", directions[i % 3]);
			w.m.userSetting("peer", i % 2 ? "1" : "0");
			w.m.userSetting("udp", i % 5 ? "0" : "1");
			w.m.userSetting("only", i % 4 ? "" : "BINF;IINF");
			std::this_thread::sleep_for(std::chrono::microseconds(150));
		}
	});
	for(int i = 0; i < 400; ++i) {
		const int32_t events[] = { DCAPI2_EV_NET_HUB_IN, DCAPI2_EV_NET_HUB_OUT, DCAPI2_EV_NET_PEER_IN, DCAPI2_EV_NET_UDP_OUT };
		for(int k = 0; k < 20; ++k) w.line(events[(i + k) % 4], "BINF AAAA N" + std::to_string(i));
		if(i % 7 == 0) { w.now += 1; w.m.emitTimerSecond(w.now); }
	}
	stop = true;
	ui.join();
	settings.join();
	w.m.sync();
	w.off();
	CHECK_EQ(w.subs(), kBase);
	{
		// Three threads at a speed no person has can ask for more lines than the host's limit (500 a second of real time) allows,
		// and the host then answers E_LIMIT to log_append: that is its job, not the plugin's mistake. Any other failure is.
		size_t other = 0;
		for(const auto& c: w.m.statusLog) if(!(c.fn == "log_append" && c.status == DCAPI2_E_LIMIT)) ++other;
		CHECK_EQ(other, size_t(0));
	}
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

int main(int argc, char** argv) { return runTests(argc, argv); }

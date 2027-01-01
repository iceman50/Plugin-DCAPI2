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

// The parts of the DCAPI2 Workbench that need no host (examples/Workbench/wb_core.hpp): the words of a command, numbers, the
// events and the lines that describe them. Every record is described at every size from nothing to whole, each in a buffer of
// exactly that size, so that a sanitizer sees a read past what the size covers. Ends with random input.

#include "wb_core.hpp"

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <random>
#include <string>
#include <thread>
#include <vector>

using std::string, std::string_view, std::to_string;
using std::unique_ptr, std::vector;
using std::atomic, std::thread;
using std::cerr, std::cout;
namespace chrono = std::chrono;

using namespace wb;

namespace {

int failures = 0, checks = 0;
#define CHECK(cond) do { ++checks; if(!(cond)) { ++failures; cerr << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond "\n"; } } while(0)
#define CHECK_EQ(a, b) do { ++checks; const auto va_ = (a); const auto vb_ = (b); if(!(va_ == vb_)) { ++failures; cerr << __FILE__ << ":" << __LINE__ << ": " #a " == " #b " failed: [" << va_ << "] vs [" << vb_ << "]\n"; } } while(0)
#define CHECK_HAS(hay, needle) do { ++checks; const string h_ = (hay); if(h_.find(needle) == string::npos) { ++failures; cerr << __FILE__ << ":" << __LINE__ << ": [" << h_ << "] does not contain [" << (needle) << "]\n"; } } while(0)

std::ostream& operator<<(std::ostream& out, const vector<int32_t>& v) {
	out << '{';
	for(size_t i = 0; i < v.size(); ++i) out << (i ? " " : "") << v[i];
	return out << '}';
}

dcapi2_str s(const char* text) { return dcapi2_str { text, strlen(text) }; }
dcapi2_str s(const string& text) { return dcapi2_str { text.data(), text.size() }; }

/** Nothing in a line that the host would refuse or that would mislead in a tab: no control character, no layout control, UTF-8. */
bool tidy(const string& line) {
	if(!dcx::valid_utf8(line)) return false;
	for(size_t i = 0; i < line.size();) {
		uint32_t cp = 0;
		const size_t n = dcx::utf8_decode(line, i, cp);
		if(!n) return false;
		if(cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F) || dcx::is_layout_control(cp)) return false;
		i += n;
	}
	return true;
}

void args() {
	const string line = "  watch   chat.in\tnet.hub  ";
	Args a(line);
	CHECK_EQ(a.size(), size_t(3));
	CHECK_EQ(string(a[0]), string("watch"));
	CHECK_EQ(string(a[1]), string("chat.in"));
	CHECK_EQ(string(a[2]), string("net.hub"));
	CHECK_EQ(string(a[3]), string(""));
	CHECK_EQ(string(a.rest(1)), string("chat.in\tnet.hub"));
	CHECK_EQ(string(a.rest(3)), string(""));
	const string text = "say . hello   there  you ";
	Args b(text);
	CHECK_EQ(string(b.rest(2)), string("hello   there  you"));     // the inner spaces as typed
	const string empty = "   \t ";
	CHECK(Args(empty).empty());
	CHECK(Args(string_view()).empty());
	// More words than are told apart: rest() still reaches the end.
	string many;
	for(int i = 0; i < 100; ++i) many += "w" + to_string(i) + " ";
	Args c(many);
	CHECK_EQ(c.size(), Args::kMaxWords);
	string expected = many.substr(many.find("w63"));
	expected.pop_back();
	CHECK_EQ(string(c.rest(63)), expected);
}

void numbers() {
	uint64_t n = 0;
	CHECK(parse_number("0", n) && n == 0);
	CHECK(parse_number("18446744073709551615", n) && n == UINT64_MAX);
	CHECK(!parse_number("18446744073709551616", n));
	CHECK(!parse_number("99999999999999999999", n));
	CHECK(parse_number("0x1F", n) && n == 31);
	CHECK(parse_number("0xffffffffffffffff", n) && n == UINT64_MAX);
	CHECK(!parse_number("0x1ffffffffffffffff", n));
	CHECK(!parse_number("0x", n));
	CHECK(!parse_number("0xg", n));
	CHECK(!parse_number("", n));
	CHECK(!parse_number("-1", n));
	CHECK(!parse_number("+1", n));
	CHECK(!parse_number(" 1", n));
	CHECK(!parse_number("1 ", n));
	CHECK(!parse_number("1e3", n));
	CHECK(parse_in_range("5", 0, 5, n) && n == 5);
	CHECK(!parse_in_range("6", 0, 5, n));
	CHECK(!parse_in_range("0", 1, 65535, n));
	CHECK(plain_file_name("chime.wav"));
	CHECK(plain_file_name("a-b_c.1"));
	CHECK(!plain_file_name(""));
	CHECK(!plain_file_name(".hidden"));
	CHECK(!plain_file_name("a..b"));
	CHECK(!plain_file_name("../x"));
	CHECK(!plain_file_name("a/b"));
	CHECK(!plain_file_name("a\\b"));
	CHECK(!plain_file_name("a b"));
	CHECK(!plain_file_name(string(65, 'a')));
	CHECK(plain_file_name(string(64, 'a')));
	CHECK_EQ(status_code(DCAPI2_OK), string("OK"));
	CHECK_EQ(status_code(DCAPI2_E_FAIL), string("E_FAIL"));
	CHECK_EQ(status_code(DCAPI2_E_TYPE), string("E_TYPE"));
	CHECK_EQ(status_code(-12), string("status -12"));
	CHECK_EQ(status_code(5), string("status 5"));
	CHECK_EQ(status_text(DCAPI2_OK), string("ok"));
	CHECK_EQ(status_text(DCAPI2_E_DENIED), string("E_DENIED (denied (capability missing))"));
	CHECK_EQ(status_text(-100), string("status -100"));
}

void events() {
	CHECK_EQ(event_name(DCAPI2_EV_CHAT_IN), string("chat.in"));
	CHECK_EQ(event_name(DCAPI2_EV_CONFIG_CHANGED), string("config.changed"));
	CHECK_EQ(event_name(DCAPI2_EV_DROPPED), string("dropped"));
	CHECK_EQ(event_name(99), string("event 99"));
	// Every event of the header but NONE and DROPPED is named once.
	for(int32_t e = 1; e < DCAPI2_EV_COUNT; ++e) {
		int named = 0;
		for(const auto& x: kEvents) if(x.id == e) ++named;
		CHECK_EQ(named, e == DCAPI2_EV_DROPPED ? 0 : 1);
	}
	CHECK_EQ(match_events("chat.in", false), vector<int32_t>({ DCAPI2_EV_CHAT_IN }));
	CHECK_EQ(match_events("CHAT.IN", false).size(), size_t(1));
	CHECK_EQ(match_events("chat", false), vector<int32_t>({ DCAPI2_EV_CHAT_IN, DCAPI2_EV_CHAT_OUT }));
	CHECK_EQ(match_events("chat", true), vector<int32_t>({ DCAPI2_EV_CHAT_IN, DCAPI2_EV_CHAT_OUT, DCAPI2_EV_CHAT_DECORATE }));
	CHECK(match_events("chat.decorate", false).empty());                   // intercept only
	CHECK_EQ(match_events("chat.decorate", true), vector<int32_t>({ DCAPI2_EV_CHAT_DECORATE }));
	CHECK_EQ(match_events("net.hub", false), vector<int32_t>({ DCAPI2_EV_NET_HUB_IN, DCAPI2_EV_NET_HUB_OUT }));
	CHECK_EQ(match_events("net", true).size(), size_t(6));
	CHECK(match_events("hub", true).empty());                              // observe only
	CHECK_EQ(match_events("hub", false), vector<int32_t>({ DCAPI2_EV_HUB_ONLINE, DCAPI2_EV_HUB_OFFLINE }));
	CHECK_EQ(match_events("all", false).size(), size_t(22));
	CHECK_EQ(match_events("all", true).size(), size_t(11));
	CHECK(match_events("ch", false).empty());                              // a group ends at a dot
	CHECK(match_events("chat.", false).empty());
	CHECK(match_events("", false).empty());
	CHECK(match_events("dropped", false).empty());
	CHECK(match_events(string("chat.in\0x", 9), false).empty());
}

void lines() {
	CHECK_EQ(hex("\x01\xab", 8), string("01 ab"));
	CHECK_EQ(hex("abc", 2), string("61 62\xE2\x80\xA6"));
	CHECK_EQ(hex("", 8), string(""));
	uint32_t sid = 0;
	memcpy(&sid, "AAAB", 4);
	CHECK_EQ(sid_text(sid), string("AAAB"));
	memcpy(&sid, "ab\x01z", 4);
	CHECK_HAS(sid_text(sid), "0x");

	dcapi2_chat_event c {};
	c.size = sizeof(c);
	c.hub = 3; c.user = 7; c.flags = DCAPI2_CHATF_THIRD_PERSON;
	c.nick = s("bob");
	c.text = s("waves");
	CHECK_EQ(describe(DCAPI2_EV_CHAT_IN, &c), string("chat.in hub 3 user 7 <bob> waves [/me]"));
	// What a stranger typed is made tidy: control characters, a right-to-left override, bytes that are not UTF-8, length.
	const string hostile = string("a\x01" "b\r\nc\xe2\x80\xae" "d\xff") + string(5000, 'x');
	c.text = s(hostile);
	c.nick = s("\xe2\x80\xae" "evil\x1b[31m");
	c.flags = 0;
	const string line = describe(DCAPI2_EV_PM_IN, &c, 100);
	CHECK(tidy(line));
	CHECK(line.size() < 200);
	CHECK_HAS(line, "a b  cd\xEF\xBF\xBD");

	dcapi2_decorate_event d {};
	d.size = sizeof(d);
	d.flags = DCAPI2_CHATF_SYSTEM;
	d.text = s("hello");
	CHECK_EQ(describe(DCAPI2_EV_CHAT_DECORATE, &d), string("chat.decorate hub 0 user 0 <> hello [the program's own line]"));

	dcapi2_net_event n {};
	n.size = sizeof(n);
	n.channel = DCAPI2_NET_HUB; n.protocol = DCAPI2_PROTO_ADC; n.hub = 2; n.port = 1511;
	n.flags = DCAPI2_NETF_TLS | DCAPI2_NETF_TRUNCATED | DCAPI2_NETF_REDACTED;
	n.ip = s("10.0.0.1");
	n.encoding = s("utf-8");
	const string bin = "BINF AAAB NIbob";
	n.payload = dcapi2_bytes { reinterpret_cast<const uint8_t*>(bin.data()), bin.size() };
	n.original_len = 900;
	CHECK_EQ(describe(DCAPI2_EV_NET_HUB_IN, &n), string("net.hub.in hub 2 adc 10.0.0.1:1511, 15 bytes of 900, tls, redacted: BINF AAAB NIbob"));
	const string raw("\x00\x01\x02\xff", 4);
	n.payload = dcapi2_bytes { reinterpret_cast<const uint8_t*>(raw.data()), raw.size() };
	n.flags = DCAPI2_NETF_BINARY | DCAPI2_NETF_OUT;
	n.channel = DCAPI2_NET_UDP;
	n.protocol = DCAPI2_PROTO_UNKNOWN;
	n.encoding = s("windows-1252");
	CHECK_EQ(describe(DCAPI2_EV_NET_UDP_OUT, &n), string("net.udp.out udp 10.0.0.1:1511, 4 bytes, sent, windows-1252: 00 01 02 ff"));
	n.channel = DCAPI2_NET_PEER; n.peer = 44; n.flags = 0; n.protocol = DCAPI2_PROTO_NMDC;
	n.payload = dcapi2_bytes { nullptr, 0 };
	n.ip = dcapi2_str { nullptr, 0 };
	CHECK_EQ(describe(DCAPI2_EV_NET_PEER_IN, &n), string("net.peer.in peer 44 nmdc, 0 bytes, windows-1252: "));

	dcapi2_hub_info h {};
	h.size = sizeof(h);
	h.id = 5; h.users = 12; h.protocol = DCAPI2_PROTO_ADC; h.flags = DCAPI2_HUBF_CONNECTED | DCAPI2_HUBF_OP;
	h.name = s("Example"); h.url = s("adcs://hub.example:1511"); h.nick = s("me");
	CHECK_EQ(describe(DCAPI2_EV_HUB_ONLINE, &h), string("hub.online hub 5 \"Example\" adcs://hub.example:1511, you are \"me\", 12 users, adc connected op"));

	dcapi2_user_info u {};
	u.size = sizeof(u);
	u.id = 9; u.hub = 5; u.protocol = DCAPI2_PROTO_ADC; u.flags = DCAPI2_USERF_BOT;
	memcpy(&u.sid, "AAAC", 4);
	u.nick = s("bot"); u.cid = s("CIDCIDCID"); u.ip = s("203.0.113.9");
	CHECK_EQ(describe(DCAPI2_EV_USER_ONLINE, &u), string("user.online user 9 <bot> on hub 5, cid CIDCIDCID, sid AAAC, ip 203.0.113.9 bot"));

	dcapi2_peer_info p {};
	p.size = sizeof(p);
	p.id = 44; p.protocol = DCAPI2_PROTO_ADC; p.port = 412; p.flags = DCAPI2_NETF_TLS; p.ip = s("203.0.113.5");
	CHECK_EQ(describe_peer(p), string("peer 44, user not yet known, adc 203.0.113.5:412, tls"));

	dcapi2_queue_info q {};
	q.size = sizeof(q);
	q.file_size = 2048; q.downloaded = 1024; q.priority = 5; q.sources = 1; q.flags = DCAPI2_QUEUEF_FILE_LIST;
	q.target = s("C:/Downloads/x.bin"); q.tth = s("TTH"); q.source = s("C:/Downloads/old.bin");
	CHECK_EQ(describe(DCAPI2_EV_QUEUE_MOVED, &q),
		string("queue.moved \"C:/Downloads/x.bin\", 2.00 KiB, 1.00 KiB done, priority 5, 1 source, tth TTH, a file list, from \"C:/Downloads/old.bin\""));

	dcapi2_timer_event t {};
	t.size = sizeof(t);
	t.tick = 1500; t.utc = 1800000000;
	CHECK_EQ(describe(DCAPI2_EV_TIMER_SECOND, &t), string("timer.second tick 1500 ms, 2027-01-15T08:00:00Z"));
	dcapi2_ui_event ui {};
	ui.size = sizeof(ui);
	CHECK_EQ(describe(DCAPI2_EV_UI_READY, &ui), string("ui.ready (no native extension)"));
	ui.flags = DCAPI2_UIF_WIN32;
	CHECK_EQ(describe(DCAPI2_EV_UI_READY, &ui), string("ui.ready win32"));
	dcapi2_config_event cfg {};
	cfg.size = sizeof(cfg);
	CHECK_EQ(describe(DCAPI2_EV_CONFIG_CHANGED, &cfg), string("config.changed (several keys)"));
	cfg.key = s("payload");
	CHECK_EQ(describe(DCAPI2_EV_CONFIG_CHANGED, &cfg), string("config.changed payload"));
	dcapi2_dropped_event dr {};
	dr.size = sizeof(dr);
	dr.dropped = 3; dr.total = 10;
	CHECK_EQ(describe(DCAPI2_EV_DROPPED, &dr), string("events were lost: 3 (10 since the start)"));
	CHECK_EQ(describe(DCAPI2_EV_CHAT_IN, nullptr), string("chat.in (no record)"));
	CHECK_EQ(describe(77, &dr), string("event 77"));
}

/** Each record, at each size from 8 bytes to whole, copied into a buffer of exactly that size: describe() reads no further. */
template<class R> void everySize(int32_t event, const R& whole) {
	for(size_t size = 8; size <= sizeof(R); ++size) {
		unique_ptr<unsigned char[]> buffer(new unsigned char[size]);
		memcpy(buffer.get(), &whole, size);
		const uint32_t sz = static_cast<uint32_t>(size);
		memcpy(buffer.get(), &sz, sizeof(sz));
		const string line = describe(event, buffer.get(), 64);
		CHECK(tidy(line));
		if(size < sizeof(R)) CHECK_HAS(line, "too small to read");
		else CHECK(line.find("too small") == string::npos);
	}
	// A size below the size field itself.
	unsigned char tiny[8] = { 4, 0, 0, 0, 0, 0, 0, 0 };
	CHECK_HAS(describe(event, tiny), "too small to read");
}

void sizes() {
	dcapi2_chat_event c {}; c.size = sizeof(c); c.nick = s("n"); c.text = s("t");
	everySize(DCAPI2_EV_CHAT_OUT, c);
	dcapi2_decorate_event d {}; d.size = sizeof(d); d.text = s("t");
	everySize(DCAPI2_EV_CHAT_DECORATE, d);
	dcapi2_net_event n {}; n.size = sizeof(n); n.payload = dcapi2_bytes { reinterpret_cast<const uint8_t*>("x"), 1 };
	everySize(DCAPI2_EV_NET_HUB_OUT, n);
	dcapi2_hub_info h {}; h.size = sizeof(h); h.url = s("adc://x");
	everySize(DCAPI2_EV_HUB_OFFLINE, h);
	dcapi2_user_info u {}; u.size = sizeof(u); u.nick = s("u");
	everySize(DCAPI2_EV_USER_OFFLINE, u);
	dcapi2_queue_info q {}; q.size = sizeof(q); q.target = s("t");
	everySize(DCAPI2_EV_QUEUE_FINISHED, q);
	dcapi2_timer_event t {}; t.size = sizeof(t);
	everySize(DCAPI2_EV_TIMER_MINUTE, t);
	dcapi2_config_event cfg {}; cfg.size = sizeof(cfg);
	everySize(DCAPI2_EV_CONFIG_CHANGED, cfg);
	dcapi2_dropped_event dr {}; dr.size = sizeof(dr);
	everySize(DCAPI2_EV_DROPPED, dr);
	// ui.ready has two fields, both within the eight bytes every record has.
	dcapi2_ui_event ui {}; ui.size = sizeof(ui); ui.flags = DCAPI2_UIF_QT6;
	CHECK_EQ(describe(DCAPI2_EV_UI_READY, &ui), string("ui.ready qt6"));
	// The records describe_* is handed directly (from the host's packed buffers) check their size too.
	dcapi2_peer_info p {}; p.size = 8;
	CHECK_HAS(describe_peer(p), "too small");
}

void gate() {
	LineGate g;
	int allowed = 0;
	for(int i = 0; i < 25; ++i) if(g.allow(10)) ++allowed;
	CHECK_EQ(allowed, 10);
	CHECK_EQ(g.take_held(), uint64_t(15));
	CHECK_EQ(g.take_held(), uint64_t(0));
	// From many threads at once: never more than the limit in a second, and every line counted one way or the other.
	LineGate shared;
	atomic<int> passed { 0 };
	vector<thread> threads;
	for(int t = 0; t < 8; ++t) threads.emplace_back([&] { for(int i = 0; i < 1000; ++i) if(shared.allow(100)) ++passed; });
	for(auto& t: threads) t.join();
	const auto held = shared.take_held();
	CHECK(passed.load() >= 100 && passed.load() <= 100 * 8);       // (a slow machine may cross into further seconds)
	CHECK_EQ(uint64_t(passed.load()) + held, uint64_t(8000));
}

void fuzz() {
	std::mt19937 rng(20261224);
	const char alphabet[] = { 'a', 'Z', '0', '9', 'x', 'X', ' ', '\t', '\n', '.', '@', '-', '\0', '\x01', '\x7f', '\xc3', '\xa9', '\xe2', '\x80', '\xae', '\xff' };
	auto random = [&](size_t max) {
		string out(rng() % (max + 1), ' ');
		for(auto& c: out) c = alphabet[rng() % sizeof(alphabet)];
		return out;
	};
	for(int round = 0; round < 20000; ++round) {
		const string line = random(80);
		Args a(line);
		CHECK(a.size() <= Args::kMaxWords);
		for(size_t i = 0; i <= a.size(); ++i) {
			CHECK(a.rest(i).size() <= line.size());
			for(const char c: a[i]) CHECK(!is_space(c));
		}
		uint64_t n = 0;
		parse_number(random(24), n);
		(void)plain_file_name(random(70));
		(void)match_events(random(16), (rng() & 1) != 0);
		const string text = random(300), nick = random(40);
		dcapi2_chat_event c {};
		c.size = sizeof(c);
		c.nick = s(nick);
		c.text = s(text);
		c.flags = rng();
		CHECK(tidy(describe(DCAPI2_EV_CHAT_IN, &c, 1 + rng() % 400)));
		dcapi2_net_event e {};
		e.size = sizeof(e);
		e.flags = rng();
		e.channel = static_cast<int32_t>(rng() % 5);
		e.payload = dcapi2_bytes { reinterpret_cast<const uint8_t*>(text.data()), text.size() };
		e.ip = s(nick);
		e.encoding = s(nick);
		CHECK(tidy(describe(DCAPI2_EV_NET_PEER_OUT, &e, 1 + rng() % 400)));
	}
}

} // namespace

int main() {
	args();
	numbers();
	events();
	lines();
	sizes();
	gate();
	fuzz();
	cout << (failures ? "FAILED" : "ok") << ": " << checks << " checks, " << failures << " failures\n";
	return failures ? 1 : 0;
}

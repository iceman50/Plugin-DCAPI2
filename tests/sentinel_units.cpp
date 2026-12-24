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

// The parts of Hub Sentinel that need no host (examples/hub-sentinel/sentinel_core.hpp): protocol text, the lists a user writes or
// downloads, magnet links, the flood counter and the quarantine. Ends with random input into every parser.

#include "sentinel_core.hpp"

#include <cstdint>
#include <iostream>
#include <random>
#include <string>
#include <thread>
#include <vector>

using std::string, std::string_view, std::to_string;
using std::vector;
using std::thread;
using std::cerr, std::cout;

using namespace sentinel;

namespace {

int failures = 0, checks = 0;
#define CHECK(cond) do { ++checks; if(!(cond)) { ++failures; cerr << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond "\n"; } } while(0)
#define CHECK_EQ(a, b) do { ++checks; const auto va_ = (a); const auto vb_ = (b); if(!(va_ == vb_)) { ++failures; cerr << __FILE__ << ":" << __LINE__ << ": " #a " == " #b " failed: [" << va_ << "] vs [" << vb_ << "]\n"; } } while(0)

uint32_t sidOf(const char* four) { uint32_t s = 0; memcpy(&s, four, 4); return s; }
const string kTth = "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ";

void protocolText() {
	CHECK_EQ(adc_escape("a b\nc\\d"), string("a\\sb\\nc\\\\d"));
	CHECK_EQ(nmdc_escape("a&b$c|d"), string("a&amp;b&#36;c&#124;d"));
	CHECK_EQ(*sid_text(sidOf("ABC2")), string("ABC2"));
	CHECK(!sid_text(sidOf("ab12")));
	CHECK(!sid_text(0));
	CHECK(nmdc_nick_ok("bob[x]"));
	CHECK(!nmdc_nick_ok("bo b"));
	CHECK(!nmdc_nick_ok("bo$b"));
	CHECK(!nmdc_nick_ok("bo|b"));
	CHECK(!nmdc_nick_ok("b\xc3\xb6"));
	CHECK(!nmdc_nick_ok(""));
	CHECK_EQ(*adc_chat_line(sidOf("AAAB"), "hi there\\", false), string("BMSG AAAB hi\\sthere\\\\"));
	CHECK_EQ(*adc_chat_line(sidOf("AAAB"), "waves", true), string("BMSG AAAB waves ME1"));
	CHECK(!adc_chat_line(sidOf("AAAB"), "two\nlines", false));        // a control character: not shown again
	CHECK(!adc_chat_line(sidOf("AAAB"), "", false));
	CHECK(!adc_chat_line(sidOf("AAAB"), "bad \xff utf8", false));
	CHECK(!adc_chat_line(0, "x", false));
	CHECK_EQ(*nmdc_chat_line("bob", "a|b $5 & c", false), string("<bob> a&#124;b &#36;5 &amp; c"));
	CHECK_EQ(*nmdc_chat_line("bob", "waves", true), string("<bob> /me waves"));
	CHECK(!nmdc_chat_line("bob", "caf\xc3\xa9", false));
	CHECK(!nmdc_chat_line("b b", "x", false));
	CHECK(!nmdc_chat_line("bob", "a\rb", false));
	CHECK_EQ(text_hash("abc"), text_hash("abc"));
	CHECK(text_hash("abc") != text_hash("abd"));
	CHECK(text_hash(string(2000, 'a')) != text_hash(string(2001, 'a')));      // the length counts past the first 1024 bytes
}

void magnets() {
	CHECK_EQ(percent_decode("a%20b+c%zz%4", false), string("a b+c%zz%4"));
	CHECK_EQ(percent_decode("a%20b+c", true), string("a b c"));
	CHECK_EQ(percent_decode("%", true), string("%"));
	CHECK_EQ(percent_decode("%4", true), string("%4"));
	CHECK_EQ(percent_decode("%41", true), string("A"));
	auto m = parse_magnet("magnet:?xt=urn:tree:tiger:" + kTth + "&xl=1048576&dn=Some+file%20name.txt");
	CHECK(m.has_value());
	if(m) {
		CHECK_EQ(m->tth, kTth);
		CHECK_EQ(m->size, uint64_t(1048576));
		CHECK_EQ(m->name, string("Some file name.txt"));
	}
	string lower = kTth;
	for(auto& c: lower) if(c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
	m = parse_magnet("  MAGNET:?dn=x&XL=5&XT=URN:TREE:TIGER:" + lower + "  ");
	CHECK(m && m->tth == kTth && m->size == 5);
	CHECK(!parse_magnet("magnet:?xt=urn:tree:tiger:" + kTth));                       // no size
	CHECK(!parse_magnet("magnet:?xl=5&dn=x"));                                       // no hash
	CHECK(!parse_magnet("magnet:?xt=urn:tree:tiger:" + kTth + "&xl=-1"));
	CHECK(!parse_magnet("magnet:?xt=urn:tree:tiger:" + kTth + "&xl=5&xl=6"));        // two sizes
	CHECK(parse_magnet("magnet:?xt=urn:tree:tiger:" + kTth + "&xl=5&xl=5"));
	CHECK(!parse_magnet("magnet:?xt=urn:tree:tiger:" + kTth + "&xt=urn:tree:tiger:" + string(39, 'A') + "&xl=5"));
	CHECK(!parse_magnet("magnet:?xt=urn:tree:tiger:" + kTth.substr(0, 38) + "1&xl=5"));   // 1 is not base32
	CHECK(!parse_magnet("http://x/?xt=urn:tree:tiger:" + kTth + "&xl=5"));
	CHECK(!parse_magnet("magnet:?xt=urn:tree:tiger:" + kTth + "&xl=5&dn=" + string(5000, 'a')));
	m = parse_magnet("magnet:?xt=urn:tree:tiger:" + kTth + "&xl=5&dn=%0d%0aevil%e2%80%ae");
	CHECK(m.has_value());
	if(m) for(const unsigned char c: m->name) CHECK(c >= 0x20);

	CHECK_EQ(safe_file_name("a/b\\c:d*e?f\"g<h>i|j"), string("a_b_c_d_e_f_g_h_i_j"));
	CHECK_EQ(safe_file_name("..\\..\\x"), string("_._x"));
	CHECK_EQ(safe_file_name("a...b..c.txt"), string("a.b.c.txt"));
	CHECK_EQ(safe_file_name(" .hidden. "), string("hidden"));
	CHECK_EQ(safe_file_name("CON"), string("_CON"));
	CHECK_EQ(safe_file_name("com1.txt"), string("_com1.txt"));
	CHECK_EQ(safe_file_name("console.txt"), string("console.txt"));
	CHECK_EQ(safe_file_name(""), string("download"));
	CHECK_EQ(safe_file_name("..."), string("download"));
	CHECK(safe_file_name(string(500, 'x')).size() <= 120);
	for(const char* evil: { "../../etc/passwd", "C:\\Windows\\x", "/abs", "a\x01" "b", "\xe2\x80\xae" "gpj.exe" }) {
		const string s = safe_file_name(evil);
		CHECK(s.find('/') == string::npos && s.find('\\') == string::npos && s.find(':') == string::npos);
		CHECK(s.front() != '.' && s.back() != '.' && s.find("..") == string::npos);
	}
}

void endpoints() {
	auto e = parse_endpoint("203.0.113.7:514");
	CHECK(e && e->ip == "203.0.113.7" && e->port == 514);
	e = parse_endpoint(" [2001:db8::7]:6514 ");
	CHECK(e && e->ip == "2001:db8::7" && e->port == 6514);
	CHECK(!parse_endpoint("203.0.113.7"));
	CHECK(!parse_endpoint("203.0.113.7:0"));
	CHECK(!parse_endpoint("203.0.113.7:65536"));
	CHECK(!parse_endpoint("203.0.113.7:+5"));
	CHECK(!parse_endpoint("host.example:514"));
	CHECK(!parse_endpoint("2001:db8::7:514"));
	CHECK(!parse_endpoint("[2001:db8::7]514"));
	CHECK(!parse_endpoint("[]:514"));
	CHECK(!parse_endpoint("[zz]:514"));
	CHECK(!parse_endpoint(""));
	const string line = syslog_line(4, 1800000000, "dropped\n3 messages");
	CHECK_EQ(line, string("<12>1 2027-01-15T08:00:00Z - HubSentinel - - - dropped 3 messages"));
	CHECK(syslog_line(99, 0, "x").compare(0, 4, "<15>") == 0);
	CHECK(syslog_line(-5, 0, "x").compare(0, 3, "<8>") == 0);
	CHECK(syslog_line(6, 0, string(5000, 'a')).size() < 1000);
}

void lists() {
	const auto nicks = parse_nick_list("bob\nalice; Bob ;;\r\n carol \n" + string(70, 'x') + "\nd\x01" "e", 100);
	CHECK_EQ(nicks.size(), size_t(3));
	CHECK_EQ(nicks[0], string("bob"));
	CHECK_EQ(nicks[2], string("carol"));
	CHECK_EQ(parse_nick_list("a;b;c;d", 2).size(), size_t(2));
	CHECK_EQ(join_lines({ "a", "b" }), string("a\nb"));
	CHECK_EQ(join_lines({}), string());

	auto b = parse_blocklist("# comment\nnick: Bad Guy\ncid:" + string(39, 'b') + "\nword: buy now\nbogus line\nnick:\ncid:short\nWORD:" + string(60, 'w') + "\n");
	CHECK(b.nicks.count("bad guy"));
	CHECK(b.cids.count(string(39, 'B')));
	CHECK_EQ(b.words.size(), size_t(1));
	CHECK_EQ(b.words[0], string("buy now"));
	CHECK_EQ(b.skipped, size_t(4));
	CHECK(b.hasUsers());
	CHECK(!b.empty());
	string big;
	for(int i = 0; i < 3000; ++i) big += "nick:n" + to_string(i) + "\n";
	for(int i = 0; i < 100; ++i) big += "word:w" + to_string(i) + "\n";
	b = parse_blocklist(big);
	CHECK_EQ(b.nicks.size(), kMaxBlockEntries);
	CHECK_EQ(b.words.size(), kMaxWords);
	CHECK_EQ(b.skipped, size_t(1000 + 100 - kMaxWords));
	string huge;
	for(int i = 0; i < 25000; ++i) huge += "#\n";
	CHECK_EQ(parse_blocklist(huge).skipped, size_t(1));
	CHECK(parse_blocklist("").empty());

	auto a = parse_aliases("brb=be right back; AFK = away\t for a while ;bad key=x; brb=second; empty=; k=v=w; " + string(17, 'k') + "=x");
	CHECK_EQ(a.size(), size_t(3));
	CHECK_EQ(a[0].key, string("brb"));
	CHECK_EQ(a[1].key, string("afk"));
	CHECK_EQ(a[1].text, string("away  for a while"));
	CHECK_EQ(a[2].text, string("v=w"));
	CHECK_EQ(*expand_aliases(";;brb, then ;;AFK!", a), string("be right back, then away  for a while!"));
	CHECK(!expand_aliases(";;brbx and ;;nope", a));
	CHECK(!expand_aliases("no aliases", a));
	CHECK(!expand_aliases(";;brb", {}));
	CHECK_EQ(*expand_aliases(";;;brb", a), string(";be right back"));
	CHECK(!expand_aliases(string(5000, 'a') + ";;brb", a));
	vector<Alias> long1 = { { "x", string(300, 'y') } };
	const auto grown = expand_aliases(string(";;x ") + string(3000, 'z') + " ;;x ;;x ;;x ;;x", long1);
	CHECK(grown && grown->size() <= 4096);

	auto g = parse_groups("Ops = adcs://a.example:1511, adcs://b.example:1511 http://x; friends=dchub://c.example; ops=adc://dup; bad name=adc://x; empty=ftp://no");
	CHECK_EQ(g.size(), size_t(2));
	CHECK_EQ(g[0].name, string("ops"));
	CHECK_EQ(g[0].urls.size(), size_t(2));
	CHECK_EQ(g[1].urls[0], string("dchub://c.example"));
	CHECK(hub_url_ok("NMDCS://x"));
	CHECK(!hub_url_ok("adc://"));
	CHECK(!hub_url_ok("adc://a b"));
	CHECK(!hub_url_ok("adc://a\x01"));
	CHECK(!hub_url_ok("javascript:alert(1)"));

	CHECK_EQ(expand_kick("+kick %[nick] %[reason]", "bob", "spam"), string("+kick bob spam"));
	CHECK_EQ(expand_kick("!kick %[nick]", "bob", "x"), string("!kick bob"));
	CHECK_EQ(expand_kick("+kick %[nick] %[reason]", "bob", "a\nb"), string("+kick bob a b"));
	CHECK_EQ(expand_kick("%[nick]%[nick]", string(1500, 'n'), "").size() <= 1000, true);
}

void flood() {
	FloodGuard g;
	const auto key = sender_key(1, 7, "bob");
	CHECK(key == sender_key(1, 7, "other nick"));        // a user ID wins over the nick
	CHECK(key != sender_key(2, 7, "bob"));
	CHECK(sender_key(1, 0, "Bob") == sender_key(1, 0, "bob"));
	int64_t t = 1000;
	for(int i = 0; i < 6; ++i) { const auto v = g.check(key, "m" + to_string(i), t += 100, 6, 10, 3); CHECK(!v.flood && !v.repeat); }
	CHECK(g.check(key, "m6", t += 100, 6, 10, 3).flood);
	t += 10001;
	CHECK(!g.check(key, "again", t, 6, 10, 3).flood);     // the window has passed
	CHECK(!g.check(key, "same", t += 10, 0, 10, 3).repeat);
	CHECK(!g.check(key, "same", t += 10, 0, 10, 3).repeat);
	CHECK(g.check(key, "same", t += 10, 0, 10, 2).repeat);
	CHECK(!g.check(key, "same", t += 10, 0, 10, 0).repeat);   // 0: off
	CHECK(!g.check(key, "x", t += 10, 0, 10, 0).flood);       // 0: off
	for(uint64_t i = 0; i < FloodGuard::kMaxTracks + 500; ++i) g.check(i * 7919 + 3, "x", t, 6, 10, 3);
	CHECK(g.size() <= FloodGuard::kMaxTracks);
	g.forgetOlder(t + 1000000, 1000);
	CHECK_EQ(g.size(), size_t(0));

	PerSecond p;
	for(int i = 0; i < 3; ++i) CHECK(p.allow(1, 5000, 3));
	CHECK(!p.allow(1, 5500, 3));
	CHECK(p.allow(2, 5500, 3));
	CHECK(p.allow(1, 6000, 3));
	CHECK(p.allow(1, 100, 3));                            // the clock went back: a new window
	for(uint64_t k = 0; k < 1000; ++k) p.allow(k, 7000, 1);
}

void quarantine() {
	Quarantine q;
	for(int i = 0; i < 60; ++i) {
		Held h;
		h.hub = i % 2 ? 2 : 1;
		h.nick = "n" + to_string(i);
		h.text = i == 0 ? string(5000, 'a') + "\xc3\xa9" : "t" + to_string(i);
		CHECK_EQ(q.hold(h), uint64_t(i + 1));
	}
	CHECK_EQ(q.size(), Quarantine::kCapacity);
	CHECK_EQ(q.of(1).size(), size_t(25));
	CHECK_EQ(q.of(1).front().serial, uint64_t(11));
	auto latest = q.take(1, 0);
	CHECK(latest && latest->serial == 59);
	auto exact = q.take(2, 30);
	CHECK(exact && exact->text == "t29");
	CHECK(!q.take(1, 30));                                // of the other hub
	CHECK(!q.take(2, 30));                                // taken already
	q.restore(*exact);
	CHECK_EQ(q.size(), Quarantine::kCapacity - 1);
	const auto two = q.of(2);
	bool ordered = true;
	for(size_t i = 1; i < two.size(); ++i) if(two[i - 1].serial >= two[i].serial) ordered = false;
	CHECK(ordered);
	q.restore(*exact);                                    // twice: kept once
	CHECK_EQ(q.size(), Quarantine::kCapacity - 1);
	Held fake; fake.serial = 999;
	q.restore(fake);                                      // a number never given out
	CHECK_EQ(q.size(), Quarantine::kCapacity - 1);
	q.restore(*latest);
	CHECK_EQ(q.size(), Quarantine::kCapacity);
	Held old; old.hub = 1; old.serial = 1;                // older than everything in a full quarantine: not put back
	q.restore(old);
	CHECK_EQ(q.size(), Quarantine::kCapacity);
	q.forgetHub(1);
	CHECK_EQ(q.of(1).size(), size_t(0));
	CHECK_EQ(q.size(), size_t(25));
	Quarantine big;
	Held h; h.text = string(Quarantine::kMaxText - 1, 'a') + "\xe2\x82\xac";
	big.hold(h);
	CHECK(big.of(0).front().text.size() <= Quarantine::kMaxText);
	CHECK(dcx::valid_utf8(big.of(0).front().text));
}

void threads() {
	FloodGuard g;
	Quarantine q;
	PerSecond p;
	vector<thread> pool;
	for(int t = 0; t < 4; ++t) {
		pool.emplace_back([&, t] {
			for(int i = 0; i < 3000; ++i) {
				g.check(static_cast<uint64_t>(i % 300 + t), "x", i, 5, 1, 2);
				Held h; h.hub = static_cast<uint64_t>(t % 2); h.text = "x";
				q.hold(h);
				if(i % 7 == 0) q.take(static_cast<uint64_t>(t % 2), 0);
				if(i % 13 == 0) q.of(1);
				p.allow(static_cast<uint64_t>(i % 10), i, 3);
				if(i % 500 == 0) g.forgetOlder(i, 100);
			}
		});
	}
	for(auto& th: pool) th.join();
	CHECK(q.size() <= Quarantine::kCapacity);
}

/** Random bytes into every parser: nothing may crash, loop forever or hand back what it promised not to. */
void fuzz() {
	std::mt19937 rng(12345);
	static const char chars[] = "magnet:?xt=urn:tree:tiger:&xl=dn%+;=\n\r\t :[]./\\ABC234xyz#nickcidword\xc3\xa9\xff\x00\x01|$<>*\"";
	const string alphabet(chars, sizeof(chars) - 1);       // (with the NUL in the middle)
	for(int round = 0; round < 20000; ++round) {
		string s;
		const size_t n = rng() % 200;
		for(size_t i = 0; i < n; ++i) s += alphabet[rng() % alphabet.size()];
		if(round % 10 == 0) s = "magnet:?xt=urn:tree:tiger:" + kTth + "&xl=" + to_string(rng()) + "&dn=" + s;
		if(const auto m = parse_magnet(s)) {
			CHECK(dcx::is_base32_id(m->tth));
			const string f = safe_file_name(m->name);
			CHECK(!f.empty() && f.size() <= 120);
			CHECK(f.find_first_of("/\\:*?\"<>|") == string::npos);
			for(const unsigned char c: f) CHECK(c >= 0x20);
		}
		const string f = safe_file_name(s);
		CHECK(!f.empty() && f.find_first_of("/\\:*?\"<>|") == string::npos && f.find("..") == string::npos);
		if(const auto e = parse_endpoint(s)) CHECK(e->port >= 1 && e->port <= 65535 && !e->ip.empty());
		const auto b = parse_blocklist(s);
		for(const auto& c: b.cids) CHECK(dcx::is_base32_id(c));
		for(const auto& nick: parse_nick_list(s, 100)) CHECK(usable_nick(nick));
		const auto a = parse_aliases(s);
		if(const auto x = expand_aliases(s, a)) CHECK(x->size() <= 4096);
		for(const auto& g: parse_groups(s)) for(const auto& u: g.urls) CHECK(hub_url_ok(u));
		const string k = expand_kick(s, s, s);
		CHECK(k.size() <= 1004 && k.find('\n') == string::npos);
		if(const auto l = adc_chat_line(sidOf("AAAA"), s, rng() % 2 != 0)) CHECK(l->find('\n') == string::npos);
		if(const auto l = nmdc_chat_line("bob", s, rng() % 2 != 0)) CHECK(l->find('|') == string::npos);
		CHECK(syslog_line(static_cast<int>(rng() % 20) - 5, rng(), s).find('\n') == string::npos);
	}
}

} // namespace

int main() {
	protocolText();
	magnets();
	endpoints();
	lists();
	flood();
	quarantine();
	threads();
	fuzz();
	cout << (failures ? "FAILED" : "ok") << ": " << checks << " checks, " << failures << " failures\n";
	return failures ? 1 : 0;
}

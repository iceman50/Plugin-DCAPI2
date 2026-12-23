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

// Tests of examples/common/plugin_util.hpp and mini_json.hpp.
#include "plugin_util.hpp"
#include "mini_json.hpp"

#include <chrono>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <random>

static int failures = 0, checks = 0;
#define CHECK(cond) do { ++checks; if(!(cond)) { ++failures; std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond "\n"; } } while(0)
#define CHECK_EQ(a, b) do { ++checks; auto va = (a); auto vb = (b); if(!(va == vb)) { ++failures; std::cerr << __FILE__ << ":" << __LINE__ << ": " #a " == " #b " failed: [" << va << "] vs [" << vb << "]\n"; } } while(0)

using namespace dcx;

// What the host (validPluginText) accepts.
static bool host_accepts(std::string_view s) {
	if(!valid_utf8(s)) return false;
	for(const char c: s) {
		const auto u = static_cast<unsigned char>(c);
		if((u < 0x20 && u != '\t' && u != '\n' && u != '\r') || u == 0x7F) return false;
	}
	return true;
}

static void test_utf8() {
	CHECK(valid_utf8(""));
	CHECK(valid_utf8("plain ascii"));
	CHECK(valid_utf8("caf\xC3\xA9"));
	CHECK(valid_utf8("\xE2\x82\xAC"));                 // euro
	CHECK(valid_utf8("\xF0\x9F\x99\x82"));             // emoji
	CHECK(!valid_utf8("\xC0\x80"));                    // overlong NUL
	CHECK(!valid_utf8("\xC1\xBF"));                    // overlong
	CHECK(!valid_utf8("\xE0\x80\x80"));                // overlong
	CHECK(!valid_utf8("\xED\xA0\x80"));                // surrogate
	CHECK(!valid_utf8("\xF4\x90\x80\x80"));            // past U+10FFFF
	CHECK(!valid_utf8("\xF5\x80\x80\x80"));
	CHECK(!valid_utf8("\xE2\x82"));                    // truncated
	CHECK(!valid_utf8("\x80"));                        // lone continuation
	CHECK(!valid_utf8("\xFF"));
	CHECK(!valid_utf8("a\xC3"));
	CHECK(truncate_utf8("caf\xC3\xA9", 4) == "caf");   // would split the e-acute
	CHECK(truncate_utf8("caf\xC3\xA9", 5) == "caf\xC3\xA9");
	CHECK(truncate_utf8("\xF0\x9F\x99\x82x", 3) == "");
	CHECK(truncate_utf8("abc", 0) == "");
}

static void test_clean() {
	CHECK_EQ(clean("hello"), std::string("hello"));
	CHECK_EQ(clean("a\tb\nc\rd"), std::string("a b c d"));
	CHECK_EQ(clean("a\tb\nc\rd", 0, false), std::string("a\tb\ncd"));
	CHECK_EQ(clean(std::string("a\0b", 3)), std::string("a b"));
	CHECK_EQ(clean("a\x01z"), std::string("a z"));
	CHECK_EQ(clean("a\x7Fz"), std::string("a z"));
	CHECK_EQ(clean("a\xC2\x85z"), std::string("a z"));          // NEL, a C1 control
	CHECK_EQ(clean("a\xE2\x80\xAEz"), std::string("az"));       // right-to-left override dropped
	CHECK_EQ(clean("a\xE2\x80\xA8z"), std::string("az"));       // line separator dropped
	CHECK_EQ(clean("\xEF\xBB\xBFx"), std::string("x"));         // BOM dropped
	CHECK_EQ(clean("bad\xFF" "byte"), std::string("bad\xEF\xBF\xBD" "byte"));
	CHECK_EQ(clean("trunc\xE2\x82"), std::string("trunc\xEF\xBF\xBD\xEF\xBF\xBD"));
	CHECK_EQ(clean("keep \xF0\x9F\x99\x82 emoji"), std::string("keep \xF0\x9F\x99\x82 emoji"));
	// Truncation: ellipsis, at a character boundary, within the limit.
	CHECK_EQ(clean("0123456789", 10), std::string("0123456789"));
	CHECK_EQ(clean("0123456789A", 10), std::string("0123456\xE2\x80\xA6"));
	CHECK(clean("0123456789A", 10).size() <= 10);
	CHECK_EQ(clean("abcdef", 3), std::string("\xE2\x80\xA6"));
	CHECK_EQ(clean("abcdef", 2), std::string("ab"));
	CHECK_EQ(clean("abcdef", 1), std::string("a"));
	CHECK_EQ(clean("caf\xC3\xA9" "xxxxxxxx", 8), std::string("caf\xC3\xA9\xE2\x80\xA6"));   // 5 + 3 bytes: fits
	CHECK_EQ(clean("caf\xC3\xA9" "xxxxxxxx", 7), std::string("caf\xE2\x80\xA6"));          // the e-acute would not fit with the ellipsis
	// Cost does not depend on the size of the input.
	const std::string big(20 * 1024 * 1024, 'x');
	const auto begin = std::chrono::steady_clock::now();
	const auto cut = clean(big, 100);
	const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin).count();
	CHECK(cut.size() <= 100);
	CHECK(ms < 200);
	// Random bytes: always something the host accepts, never past the limit.
	std::mt19937 rng(12345);
	for(int round = 0; round < 20000; ++round) {
		std::string in(rng() % 40, '\0');
		for(auto& c: in) c = static_cast<char>(rng() % 4 == 0 ? rng() % 256 : (rng() % 3 == 0 ? 0xC0 + rng() % 64 : rng() % 128));
		const size_t max = (rng() % 3 == 0) ? 0 : rng() % 30;
		const bool single = rng() % 2;
		const auto out = clean(in, max, single);
		if(!host_accepts(out)) { CHECK(host_accepts(out)); break; }
		if(max) CHECK(out.size() <= max);
		if(single) CHECK(out.find_first_of("\t\r\n") == std::string::npos);
	}
}

static std::vector<size_t> naive_find_all(std::string_view hay, std::string_view pat, bool word) {
	std::vector<size_t> out;
	if(pat.empty()) return out;
	for(size_t i = 0; i + pat.size() <= hay.size(); ++i) {
		if(hay.substr(i, pat.size()) != pat) continue;
		if(word) {
			if(i > 0 && is_word_char(pat.front()) && is_word_char(hay[i - 1])) continue;
			const size_t e = i + pat.size();
			if(e < hay.size() && is_word_char(pat.back()) && is_word_char(hay[e])) continue;
		}
		out.push_back(i);
	}
	return out;
}

static void test_needle() {
	{
		Needle n("Hello");
		const std::string hay = to_lower("Say HELLO world, hello!");
		CHECK_EQ(n.find(hay), size_t(4));
		CHECK_EQ(n.find(hay, 5), size_t(17));
		CHECK_EQ(n.find(hay, 18), std::string_view::npos);
		CHECK_EQ(n.find(""), std::string_view::npos);
		CHECK_EQ(n.find("hell"), std::string_view::npos);
	}
	{
		Needle word("bob", true);
		CHECK_EQ(word.find("hi bob!"), size_t(3));
		CHECK_EQ(word.find("bobby"), std::string_view::npos);
		CHECK_EQ(word.find("a bobx bob"), size_t(7));
		CHECK_EQ(word.find("bob"), size_t(0));
		CHECK_EQ(word.find("_bob"), std::string_view::npos);
		CHECK_EQ(word.find("bob\xC3\xA9"), std::string_view::npos);   // a following non-ASCII letter is part of the word
	}
	{
		Needle punct("[pt]bob", true);                                 // edge '[' needs no gap
		CHECK_EQ(punct.find("x[pt]bob y"), size_t(1));
		CHECK_EQ(punct.find("x[pt]bobby"), std::string_view::npos);
	}
	{
		Needle overlap("aa");
		CHECK_EQ(overlap.find("aaa", 1), size_t(1));                   // overlapping matches are found
		Needle empty("");
		CHECK(empty.empty());
		CHECK_EQ(empty.find("anything"), std::string_view::npos);
	}
	// Against a brute-force search on random strings over a tiny alphabet (the hard case for KMP).
	std::mt19937 rng(777);
	for(int round = 0; round < 30000; ++round) {
		std::string hay(rng() % 30, 'a'), pat(1 + rng() % 5, 'a');
		for(auto& c: hay) c = static_cast<char>("ab _"[rng() % 4]);
		for(auto& c: pat) c = static_cast<char>("ab_"[rng() % 3]);
		const bool word = rng() % 2;
		Needle n(pat, word);
		std::vector<size_t> got;
		for(size_t at = 0;;) { const size_t f = n.find(hay, at); if(f == std::string_view::npos) break; got.push_back(f); at = f + 1; }
		const auto expect = naive_find_all(hay, pat, word);
		if(got != expect) { CHECK(got == expect); std::cerr << "  hay=[" << hay << "] pat=[" << pat << "] word=" << word << "\n"; break; }
	}
	// Worst case input for a naive search stays fast.
	{
		Needle n(std::string(48, 'a') + "b");
		const std::string hay(4096, 'a');
		const auto begin = std::chrono::steady_clock::now();
		for(int i = 0; i < 2000; ++i) (void)n.find(hay);
		const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin).count();
		CHECK(ms < 500);
	}
}

static void test_parse_needles() {
	auto n = parse_needles("one; =Two ;;  three  ;=;", ';', 10, 20);
	CHECK_EQ(n.size(), size_t(3));
	CHECK_EQ(n[0].text(), std::string("one"));
	CHECK(!n[0].whole_word());
	CHECK_EQ(n[1].text(), std::string("two"));
	CHECK(n[1].whole_word());
	CHECK_EQ(parse_needles("a;b;c;d", ';', 2, 5).size(), size_t(2));        // count cap
	CHECK_EQ(parse_needles("toolongpattern;ok", ';', 5, 5).size(), size_t(1));   // length cap
	CHECK_EQ(parse_needles("bad\xFF;ok", ';', 5, 10).size(), size_t(1));     // not UTF-8
	CHECK_EQ(parse_needles("ctl\x01x;ok", ';', 5, 10).size(), size_t(1));
	CHECK_EQ(parse_needles("", ';', 5, 10).size(), size_t(0));
}

static void test_chat_scanners() {
	const std::string tth = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFG";       // 39 characters
	CHECK_EQ(tth.size(), size_t(39));
	auto found = find_tth("see TTH:" + tth + " now");
	CHECK_EQ(found.size(), size_t(1));
	CHECK_EQ(found[0].start, size_t(8));
	CHECK_EQ(found[0].end, size_t(47));
	CHECK_EQ(find_tth(tth).size(), size_t(1));
	CHECK_EQ(find_tth(tth + "A").size(), size_t(0));                           // 40: not a hash
	CHECK_EQ(find_tth(tth.substr(1)).size(), size_t(0));                       // 38
	CHECK_EQ(find_tth("x" + tth).size(), size_t(0));                           // part of a longer word
	std::string lower = tth; lower[5] = 'a';
	CHECK_EQ(find_tth(lower).size(), size_t(0));
	std::string bad = tth; bad[5] = '1';                                       // 1 is not base32
	CHECK_EQ(find_tth(bad).size(), size_t(0));
	CHECK_EQ(find_tth(tth + " " + tth).size(), size_t(2));
	CHECK_EQ(find_tth("").size(), size_t(0));

	auto refs = find_references("see #123, (#45) and #7. not a#9 or #12ab or #00 or #12345678 or ##3 or #");
	CHECK_EQ(refs.size(), size_t(3));
	CHECK_EQ(refs[0].number, 123u);
	CHECK_EQ(refs[0].range.start, size_t(4));
	CHECK_EQ(refs[0].range.end, size_t(8));
	CHECK_EQ(refs[1].number, 45u);
	CHECK_EQ(refs[2].number, 7u);
	CHECK_EQ(find_references("#1234567").size(), size_t(1));                   // seven digits is the largest
	CHECK_EQ(find_references("#").size(), size_t(0));
}

static void test_format() {
	CHECK_EQ(format_bytes(0), std::string("0 B"));
	CHECK_EQ(format_bytes(1023), std::string("1023 B"));
	CHECK_EQ(format_bytes(1024), std::string("1.00 KiB"));
	CHECK_EQ(format_bytes(1536), std::string("1.50 KiB"));
	CHECK_EQ(format_bytes(1ull << 40), std::string("1.00 TiB"));
	CHECK_EQ(format_bytes(~0ull), std::string("16.00 EiB"));
	CHECK_EQ(format_rate(2048), std::string("2.00 KiB/s"));
	CHECK_EQ(format_count(0), std::string("0"));
	CHECK_EQ(format_count(999), std::string("999"));
	CHECK_EQ(format_count(1000), std::string("1,000"));
	CHECK_EQ(format_count(1234567), std::string("1,234,567"));
	CHECK_EQ(format_count(~0ull), std::string("18,446,744,073,709,551,615"));
	CHECK_EQ(format_duration(0), std::string("0s"));
	CHECK_EQ(format_duration(45), std::string("45s"));
	CHECK_EQ(format_duration(125), std::string("2m 5s"));
	CHECK_EQ(format_duration(3725), std::string("1h 2m"));
	CHECK_EQ(format_duration(90061), std::string("1d 1h 1m"));
	CHECK_EQ(format_duration(86400), std::string("1d 0h 0m"));
	int64_t v = 0;
	CHECK(parse_i64("42", v) && v == 42);
	CHECK(parse_i64(" -7 ", v) && v == -7);
	CHECK(!parse_i64("", v));
	CHECK(!parse_i64("12x", v));
	CHECK(!parse_i64("1 2", v));
	CHECK(!parse_i64("99999999999999999999", v));
	CHECK(!parse_i64("+5", v));
	CHECK(is_base32_id("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFG"));
	CHECK(!is_base32_id("abcdefghijklmnopqrstuvwxyz234567abcdefg"));
	CHECK(!is_base32_id(""));
	auto parts = split("a,,b,", ',');
	CHECK_EQ(parts.size(), size_t(2));
	CHECK_EQ(split("a,,b,", ',', true).size(), size_t(4));
	CHECK_EQ(split("", ',').size(), size_t(0));
	CHECK(trim("  x \n") == "x");
	CHECK(iequals("AbC", "aBc"));
	CHECK(!iequals("abc", "abd"));
}

static void test_time() {
	CHECK_EQ(format_utc(0), std::string("1970-01-01T00:00:00Z"));
	CHECK_EQ(format_utc(951782400), std::string("2000-02-29T00:00:00Z"));
	CHECK_EQ(format_utc(1700000000), std::string("2023-11-14T22:13:20Z"));
	CHECK_EQ(format_utc(4102444800ull), std::string("2100-01-01T00:00:00Z"));
	CHECK_EQ(format_utc(4107542399ull), std::string("2100-02-28T23:59:59Z"));        // 2100 is not a leap year
	CHECK_EQ(format_utc(4107542400ull), std::string("2100-03-01T00:00:00Z"));
	CHECK_EQ(format_utc(253402300799ull), std::string("9999-12-31T23:59:59Z"));
	CHECK_EQ(format_utc(86399), std::string("1970-01-01T23:59:59Z"));
	std::mt19937_64 rng(99);
#ifdef _WIN32
	const uint64_t range = 32535215999ull;          // the Windows C runtime stops at the end of the year 3000
#else
	const uint64_t range = 253402300800ull;
#endif
	for(int i = 0; i < 100000; ++i) {
		const uint64_t t = rng() % range;
		const auto ours = utc_from_unix(t);
		const std::time_t tt = static_cast<std::time_t>(t);
		std::tm parts {};
#ifdef _WIN32
		const std::tm* g = gmtime_s(&parts, &tt) == 0 ? &parts : nullptr;
#else
		const std::tm* g = gmtime_r(&tt, &parts);
#endif
		if(!g || g->tm_year + 1900 != ours.year || unsigned(g->tm_mon + 1) != ours.month || unsigned(g->tm_mday) != ours.day ||
			unsigned(g->tm_hour) != ours.hour || unsigned(g->tm_min) != ours.minute || unsigned(g->tm_sec) != ours.second) {
			CHECK(false);
			std::cerr << "  time " << t << " differs from gmtime\n";
			break;
		}
	}
}

// ---- JSON -----------------------------------------------------------------------------------------------

static bool parses(std::string_view text) { json::Value v; return json::parse(text, v); }

static void test_json() {
	json::Value v;
	std::string err;
	CHECK(json::parse(R"({"tag_name":"v1.2.3","draft":false,"prerelease":true,"n":-12.5e1,"list":[1,2,{"a":null}],"o":{}})", v, &err));
	CHECK(v.is_object());
	CHECK_EQ(v.string_or("tag_name"), std::string("v1.2.3"));
	CHECK(!v.bool_or("draft", true));
	CHECK(v.bool_or("prerelease"));
	CHECK(v.get("n") && v.get("n")->number == -125.0);
	CHECK(v.get("list") && v.get("list")->items.size() == 3);
	CHECK(v.get("list")->items[2].get("a")->type == json::Value::Type::Null);
	CHECK(v.get("missing") == nullptr);
	CHECK_EQ(v.string_or("missing", "fallback"), std::string("fallback"));
	CHECK_EQ(v.string_or("n", "x"), std::string("x"));                            // not a string
	// A quoted key inside a string is only a string.
	CHECK(json::parse(R"({"body":"x \"tag_name\": \"evil\" y","tag_name":"real"})", v));
	CHECK_EQ(v.string_or("tag_name"), std::string("real"));
	// Escapes.
	CHECK(json::parse(R"(["a\n\t\"\\\/\b\f\r","\u00e9","\u20ac","\ud83d\ude42","\ud83dx","\ude42","\ud83d\u0041"])", v));
	CHECK_EQ(v.items[0].string, std::string("a\n\t\"\\/\b\f\r"));
	CHECK_EQ(v.items[1].string, std::string("\xC3\xA9"));
	CHECK_EQ(v.items[2].string, std::string("\xE2\x82\xAC"));
	CHECK_EQ(v.items[3].string, std::string("\xF0\x9F\x99\x82"));
	CHECK_EQ(v.items[4].string, std::string("\xEF\xBF\xBD" "x"));                 // lone high surrogate
	CHECK_EQ(v.items[5].string, std::string("\xEF\xBF\xBD"));                      // lone low surrogate
	CHECK_EQ(v.items[6].string, std::string("\xEF\xBF\xBD" "A"));                  // high surrogate then something else
	CHECK(valid_utf8(v.items[3].string));
	// Things that must be refused.
	for(const char* bad: { "", " ", "{", "}", "[1,]", "[,1]", "{\"a\":1,}", "{\"a\"}", "{a:1}", "{\"a\" 1}", "[1 2]", "01", "-", "1.", ".5", "1e", "+1",
		"tru", "nul", "\"abc", "\"a\nb\"", "\"\\x\"", "\"\\u12\"", "\"\\u12G4\"", "[1] x", "{} {}", "'a'", "NaN", "Infinity", "[\"a\" \"b\"]", "{\"a\":}", "[" }) {
		if(parses(bad)) { CHECK(!parses(bad)); std::cerr << "  accepted: [" << bad << "]\n"; }
	}
	for(const char* good: { "0", "-0", "1", "-1.5", "1e10", "1E-2", "1.5e+3", "true", "false", "null", "\"\"", "[]", "{}", " [ 1 , 2 ] ", "\t{\n\"a\"\r:\n1}\n" }) {
		if(!parses(good)) { CHECK(parses(good)); std::cerr << "  refused: [" << good << "]\n"; }
	}
	CHECK(parses("1e999"));                                                         // out of range for a double, still JSON
	{
		struct Case { const char* text; double value; };
		for(const Case& c: { Case { "0", 0 }, Case { "-0", 0 }, Case { "7", 7 }, Case { "-1.5", -1.5 }, Case { "1e3", 1000 }, Case { "1E-2", 0.01 }, Case { "1.5e+3", 1500 },
			Case { "123456789", 123456789 }, Case { "0.25", 0.25 }, Case { "1e999", 0 }, Case { "-1e999", 0 }, Case { "1e-999", 0 }, Case { "12345.678", 12345.678 } }) {
			json::Value one;
			CHECK(json::parse(c.text, one));
			if(one.number != c.value) { CHECK(one.number == c.value); std::cerr << "  number [" << c.text << "] read as " << one.number << "\n"; }
		}
	}
	// Limits.
	CHECK(!parses(std::string(100000, '[')));
	CHECK(!parses(std::string(100000, '[') + std::string(100000, ']')));
	std::string deep_ok = std::string(32, '[') + std::string(32, ']');
	CHECK(parses(deep_ok));
	std::string deep_bad = std::string(33, '[') + std::string(33, ']');
	CHECK(!parses(deep_bad));
	{
		std::string many = "[";
		for(int i = 0; i < 250000; ++i) many += i ? ",0" : "0";
		many += "]";
		json::Value out;
		std::string e;
		CHECK(!json::parse(many, out, &e));
		CHECK(e.find("too many") != std::string::npos);
		CHECK(out.type == json::Value::Type::Null);                                 // nothing half-built is left behind
		json::Limits roomy; roomy.max_nodes = 300000;
		CHECK(json::parse(many, out, &e, roomy));
	}
	// An error says where.
	CHECK(!json::parse("[1,2,x]", v, &err));
	CHECK(err.find("at byte 5") != std::string::npos);
	// Mutations of a real document: never a crash, whatever the answer.
	const std::string seed = R"([{"url":"https://api.github.com/repos/o/r/releases/1","tag_name":"v1.0","name":"One \u00e9","draft":false,"prerelease":false,"published_at":"2026-01-01T00:00:00Z","body":"notes \"quoted\"\n","assets":[{"id":1,"size":12.5e3}]}])";
	std::mt19937 rng(4242);
	for(int i = 0; i < 200000; ++i) {
		std::string m = seed;
		const int edits = 1 + rng() % 4;
		for(int e2 = 0; e2 < edits; ++e2) {
			const size_t pos = rng() % m.size();
			switch(rng() % 4) {
			case 0: m[pos] = static_cast<char>(rng() % 256); break;
			case 1: m.erase(pos, 1 + rng() % 3); break;
			case 2: m.insert(pos, 1, "{}[]\",:\\"[rng() % 8]); break;
			default: m.resize(pos); break;
			}
			if(m.empty()) break;
		}
		json::Value out;
		(void)json::parse(m, out);
	}
	CHECK(true);
}


static void test_valid_plugin_text() {
	CHECK(valid_plugin_text(""));
	CHECK(valid_plugin_text("hello\tworld\r\nline"));
	CHECK(valid_plugin_text("caf\xC3\xA9 \xF0\x9F\x99\x82 \xC2\x80"));
	CHECK(!valid_plugin_text(std::string("a\0b", 3)));
	for(int c = 0; c < 0x20; ++c) {
		std::string t = "a";
		t += static_cast<char>(c);
		t += "b";
		CHECK_EQ(valid_plugin_text(t), c == 9 || c == 10 || c == 13);
	}
	CHECK(!valid_plugin_text("a\x7f"));
	CHECK(!valid_plugin_text("\xff"));
	CHECK(!valid_plugin_text("\xC0\x80"));
	CHECK(!valid_plugin_text("\xED\xA0\x80"));
	// It says what the host says, for anything.
	std::mt19937 rng(7);
	static const unsigned char alphabet[] = { 'a', 'b', ' ', '\t', '\n', '\r', 0x00, 0x01, 0x1B, 0x7F, 0x80, 0xBF, 0xC2, 0xC3, 0xE2, 0xF0, 0xF4, 0xFF, 0x9F, 0xA9 };
	for(int i = 0; i < 50000; ++i) {
		std::string t;
		const size_t n = rng() % 12;
		for(size_t k = 0; k < n; ++k) t += static_cast<char>(alphabet[rng() % sizeof(alphabet)]);
		CHECK_EQ(valid_plugin_text(t), host_accepts(t));
	}
}

int main() {
	test_utf8();
	test_clean();
	test_needle();
	test_parse_needles();
	test_chat_scanners();
	test_format();
	test_time();
	test_json();
	test_valid_plugin_text();
	std::cout << (failures ? "FAILED" : "ok") << ": " << checks << " checks, " << failures << " failures\n";
	return failures ? 1 : 0;
}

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

const std::string kTth = "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ";      // the root hash of an empty file: 39 characters, ends in Q

struct World {
	Mock m;
	Hub* hub = nullptr;
	explicit World(Options o = options("chat-highlighter", "chat_highlighter")) : m(std::move(o)) {
		std::string error;
		if(!m.load(error)) { std::cerr << "load failed: " << error << "\n"; std::exit(3); }
		hub = &m.addHub("adc://hub.example.org:411", "Example Hub", "Bob");
	}
	void startOk() { const auto st = m.start(); CHECK_EQ(st, DCAPI2_OK); }
	Verdict say(const std::string& text, const std::string& nick = "Alice", uint32_t flags = 0) { return m.decorate(hub->id, 77, nick, text, flags); }
	void set(const std::string& key, const std::string& value) { CHECK_EQ(m.userSetting(key, value), DCAPI2_OK); m.sync(); }
};

bool hasStyle(const Verdict& v, int32_t style, size_t start, size_t end, uint32_t arg = 0) {
	for(const auto& op: v.ops) if(op.type == DecorateOp::Style && op.style == style && op.start == start && op.end == end && (style < DCAPI2_STYLE_COLOR || op.arg == arg)) return true;
	return false;
}
bool hasLink(const Verdict& v, size_t start, size_t end, const std::string& url) {
	for(const auto& op: v.ops) if(op.type == DecorateOp::Link && op.start == start && op.end == end && op.text == url) return true;
	return false;
}
size_t count(const Verdict& v, DecorateOp::Type type) {
	size_t n = 0;
	for(const auto& op: v.ops) if(op.type == type) ++n;
	return n;
}
const uint32_t kOrange = 0xE07000, kTeal = 0x00909A;

} // namespace

TEST(describe_and_start) {
	World w;
	CHECK_EQ(w.m.describedName, std::string("Chat Highlighter"));
	w.startOk();
	CHECK(w.m.subscriptions() >= 4);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_EQ(w.m.subscriptions(), size_t(0));
}

TEST(your_nick_on_the_hub_is_marked) {
	World w;
	w.startOk();
	const auto v = w.say("hello Bob, how are you");
	CHECK(hasStyle(v, DCAPI2_STYLE_BOLD, 6, 9));
	CHECK(hasStyle(v, DCAPI2_STYLE_COLOR, 6, 9, kOrange));
	CHECK_EQ(v.ops.size(), size_t(2));
	// case does not matter, whole words only
	CHECK_EQ(w.say("BOB!").ops.size(), size_t(2));
	CHECK_EQ(w.say("bobsled Bobby bob2 xbob").ops.size(), size_t(0));
	CHECK_EQ(w.say("(bob)").ops.size(), size_t(2));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_hub_that_comes_online_later_and_one_that_leaves) {
	World w;
	w.startOk();
	auto& later = w.m.addHub("adc://later.example.org:411", "Later", "Carol");
	CHECK_EQ(w.m.decorate(later.id, 5, "Alice", "hi Carol").ops.size(), size_t(0));      // not known yet
	w.m.emitHubOnline(later);
	w.m.sync();
	CHECK_EQ(w.m.decorate(later.id, 5, "Alice", "hi Carol").ops.size(), size_t(2));
	CHECK_EQ(w.m.decorate(later.id, 5, "Alice", "hi Bob").ops.size(), size_t(0));        // Bob is the other hub's nick
	w.m.emitHubOffline(later);
	w.m.sync();
	CHECK_EQ(w.m.decorate(later.id, 5, "Alice", "hi Carol").ops.size(), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(you_are_not_marked_in_what_you_wrote) {
	World w;
	w.startOk();
	w.set("keywords", "hello");
	CHECK_EQ(w.say("Bob says hello to Bob", "Bob").ops.size(), size_t(0));
	CHECK_EQ(w.say("Bob says hello to Bob", "bob").ops.size(), size_t(0));       // the nick matches whatever its case
	CHECK(w.say("Bob says hello to Bob", "Bobby").ops.size() > 0);
	// but a link in it is still made
	CHECK_EQ(count(w.say(kTth, "Bob"), DecorateOp::Link), size_t(1));
	w.m.stop();
}

TEST(other_names_and_whole_words) {
	World w;
	w.startOk();
	w.set("names", " Robert ; =Bobby;;ro ");
	const auto v = w.say("hey robert and Robertson and Bobby and ro");
	CHECK(hasStyle(v, DCAPI2_STYLE_BOLD, 4, 10));
	CHECK(hasStyle(v, DCAPI2_STYLE_BOLD, 29, 34));
	CHECK(hasStyle(v, DCAPI2_STYLE_BOLD, 39, 41));
	CHECK_EQ(v.ops.size(), size_t(6));                  // "Robertson" and the "ro" in it are not names
	w.set("names", "");
	CHECK_EQ(w.say("hey robert").ops.size(), size_t(0));
	w.set("own_nick", "0");
	CHECK_EQ(w.say("hey Bob").ops.size(), size_t(0));
	w.set("own_nick", "1");
	CHECK_EQ(w.say("hey Bob").ops.size(), size_t(2));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(keywords_and_colours) {
	World w;
	w.startOk();
	w.set("keywords", "ubuntu; =linux ;");
	auto v = w.say("Xubuntu and linux and Linux and linuxy");
	CHECK(hasStyle(v, DCAPI2_STYLE_COLOR, 1, 7, kTeal));
	CHECK(hasStyle(v, DCAPI2_STYLE_COLOR, 12, 17, kTeal));
	CHECK(hasStyle(v, DCAPI2_STYLE_COLOR, 22, 27, kTeal));
	CHECK_EQ(v.ops.size(), size_t(3));
	w.set("keyword_color", "none");
	v = w.say("ubuntu");
	CHECK(hasStyle(v, DCAPI2_STYLE_BOLD, 0, 6));
	CHECK_EQ(v.ops.size(), size_t(1));
	w.set("keyword_color", "red");
	CHECK(hasStyle(w.say("ubuntu"), DCAPI2_STYLE_COLOR, 0, 6, 0xD83030));
	w.set("mention_color", "none");
	v = w.say("Bob");
	CHECK(hasStyle(v, DCAPI2_STYLE_BOLD, 0, 3));
	CHECK_EQ(v.ops.size(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_name_wins_over_a_keyword_in_the_same_place) {
	World w;
	w.startOk();
	w.set("keywords", "bob");
	const auto v = w.say("hi bob");
	CHECK_EQ(v.ops.size(), size_t(2));
	CHECK(hasStyle(v, DCAPI2_STYLE_COLOR, 3, 6, kOrange));
	w.m.stop();
}

TEST(a_root_hash_becomes_a_magnet_link) {
	World w;
	w.startOk();
	const std::string link = "magnet:?xt=urn:tree:tiger:" + kTth;
	auto v = w.say("get " + kTth + " now");
	CHECK(hasLink(v, 4, 43, link));
	CHECK_EQ(v.ops.size(), size_t(1));
	CHECK(hasLink(w.say(kTth), 0, 39, link));
	CHECK(hasLink(w.say("(" + kTth + ")."), 1, 40, link));
	// not a root hash: wrong length, wrong alphabet, a last character a root hash cannot have, part of a longer word
	CHECK_EQ(w.say(kTth + "A").ops.size(), size_t(0));
	CHECK_EQ(w.say(kTth.substr(1)).ops.size(), size_t(0));
	CHECK_EQ(w.say(kTth.substr(0, 38) + "B").ops.size(), size_t(0));
	CHECK_EQ(w.say("LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCL1Q").ops.size(), size_t(0));
	CHECK_EQ(w.say("x" + kTth).ops.size(), size_t(0));
	// addresses are the program's to link
	CHECK_EQ(w.say("magnet:?xt=urn:tree:tiger:" + kTth + "&dn=a.txt").ops.size(), size_t(0));
	CHECK_EQ(w.say("see http://example.org/" + kTth).ops.size(), size_t(0));
	CHECK_EQ(w.say("see <" + kTth + ">").ops.size(), size_t(1));          // brackets are not part of an address
	w.set("tth_links", "0");
	CHECK_EQ(w.say(kTth).ops.size(), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(issue_numbers_become_links_for_a_template) {
	World w;
	w.startOk();
	CHECK_EQ(w.say("see #123").ops.size(), size_t(0));          // off until there is an address
	w.set("issue_url", "https://github.com/owner/repo/issues/{}");
	auto v = w.say("see #123, (#45) and #7.");
	CHECK(hasLink(v, 4, 8, "https://github.com/owner/repo/issues/123"));
	CHECK(hasLink(v, 11, 14, "https://github.com/owner/repo/issues/45"));
	CHECK(hasLink(v, 20, 22, "https://github.com/owner/repo/issues/7"));
	CHECK_EQ(v.ops.size(), size_t(3));
	CHECK_EQ(w.say("a#9 ##3 #12ab #0 #12345678 #").ops.size(), size_t(0));
	CHECK_EQ(w.say("http://example.org/page#12").ops.size(), size_t(0));
	CHECK_EQ(w.say("see #12 at http://example.org/page#12").ops.size(), size_t(1));
	w.set("issue_url", "https://tracker.example.org/view?id={}&x=1");
	CHECK(hasLink(w.say("#5"), 0, 2, "https://tracker.example.org/view?id=5&x=1"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_bad_address_template_turns_the_feature_off) {
	World w;
	w.startOk();
	const char* bad[] = {
		"http://example.org/{}", "ftp://example.org/{}", "javascript:alert({})", "//example.org/{}", "https://example.org/",
		"https://example.org/{}{}", "https://example.org/{}/{}", "https://example.org/{", "https://example.org/}{",
		"https://user@example.org/{}", "https://example.org/a b/{}", "https://example.org/\"{}", "https://example.org/'{}",
		"https://example.org/<{}>", "https://example.org/\\{}", "https://example.org{}", "https://{}", "https:///{}", "https://.example.org/{}",
		"https://example.org/\xC3\xA9{}", "{}",
	};
	for(const char* t: bad) {
		w.set("issue_url", t);
		CHECK_EQ(w.say("#5").ops.size(), size_t(0));
	}
	w.set("issue_url", "https://example.org/" + std::string(300, 'a') + "/{}");
	CHECK_EQ(w.say("#5").ops.size(), size_t(0));
	// a bad one is mentioned once, not once for every change of a setting
	size_t warnings = 0;
	for(const auto& l: w.m.systemLog) if(l.find("issue address is not used") != std::string::npos) ++warnings;
	CHECK(warnings >= 1);
	w.set("issue_url", "https://example.org/{}");
	CHECK_EQ(w.say("#5").ops.size(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_same_bad_address_is_reported_once) {
	World w;
	w.startOk();
	w.set("issue_url", "http://example.org/{}");
	w.set("keywords", "a");
	w.set("keywords", "b");
	w.set("emoji", "1");
	size_t warnings = 0;
	for(const auto& l: w.m.systemLog) if(l.find("issue address is not used") != std::string::npos) ++warnings;
	CHECK_EQ(warnings, size_t(1));
	w.m.stop();
}

TEST(shortcodes_become_emoji_when_asked) {
	World w;
	w.startOk();
	CHECK_EQ(w.say("good :fire:").ops.size(), size_t(0));
	w.set("emoji", "1");
	auto v = w.say("good :fire: :TaDa: :+1:");
	CHECK_EQ(count(v, DecorateOp::Replace), size_t(3));
	CHECK_EQ(Mock::render("good :fire: :TaDa: :+1:", v.ops), std::string("good \xF0\x9F\x94\xA5 \xF0\x9F\x8E\x89 \xF0\x9F\x91\x8D"));
	// unknown names, other colons, times, addresses
	CHECK_EQ(w.say(":nothing: 12:30:45 ::fire :fire :x :: : :a:b:").ops.size(), size_t(0));
	CHECK_EQ(w.say("http://example.org/:fire:").ops.size(), size_t(0));
	v = w.say(":fire::tada:");
	CHECK_EQ(count(v, DecorateOp::Replace), size_t(2));
	v = w.say(":a:fire:");
	CHECK_EQ(count(v, DecorateOp::Replace), size_t(1));
	CHECK_EQ(Mock::render(":a:fire:", v.ops), std::string(":a\xF0\x9F\x94\xA5"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(an_emoji_is_not_cut_up_by_a_keyword) {
	World w;
	w.startOk();
	w.set("keywords", "fire");
	w.set("emoji", "1");
	auto v = w.say("a :fire: b fire");
	CHECK_EQ(count(v, DecorateOp::Replace), size_t(1));
	CHECK(hasStyle(v, DCAPI2_STYLE_COLOR, 11, 15, kTeal));
	CHECK_EQ(v.ops.size(), size_t(2));
	w.set("emoji", "0");
	v = w.say("a :fire: b fire");
	CHECK_EQ(count(v, DecorateOp::Replace), size_t(0));
	CHECK_EQ(v.ops.size(), size_t(2));                      // "fire" twice, as a keyword
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(marks_never_overlap) {
	World w;
	w.startOk();
	w.set("keywords", "abc;bcd;cde;=abcde");
	w.set("names", "bcde");
	w.set("emoji", "1");
	w.set("issue_url", "https://example.org/{}");
	// Whatever overlaps, no two marks share a byte and the host never refuses one.
	const std::string texts[] = { "abcde", "xabcdex abcde abcde", ":abcde: #12 " + kTth, "bob #1 bob bob" };
	for(const auto& text: texts) {
		const auto v = w.say(text);
		std::vector<std::pair<uint32_t, uint32_t>> ranges;
		for(const auto& op: v.ops) ranges.push_back({ op.start, op.end });
		std::sort(ranges.begin(), ranges.end());
		for(size_t i = 1; i < ranges.size(); ++i) CHECK(ranges[i - 1].second <= ranges[i].first || ranges[i - 1] == ranges[i]);
	}
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_programs_own_lines_and_empty_text_are_left_alone) {
	World w;
	w.startOk();
	w.set("keywords", "hello");
	CHECK_EQ(w.say("hello Bob " + kTth, "Alice", DCAPI2_CHATF_SYSTEM).ops.size(), size_t(0));
	CHECK_EQ(w.say("").ops.size(), size_t(0));
	CHECK(w.say("hello", "Alice", DCAPI2_CHATF_THIRD_PERSON).ops.size() > 0);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(hostile_text_cannot_break_it) {
	World w;
	w.startOk();
	w.set("keywords", "bob;\xC3\xA9t\xC3\xA9;a");
	w.set("emoji", "1");
	w.set("issue_url", "https://example.org/{}");
	const std::string hostile[] = {
		std::string("\xFF\xFE bob \x80\x80 bob\x80 #12\xC3 :fire:\xC3 \xC3"),
		std::string("bob\0bob #1", 10),
		"\xC3\xA9t\xC3\xA9 \xC3\xA9t\xC3\xA9t\xC3\xA9 bob\xC3\xA9 \xE2\x80\xAE bob \xE2\x80\xAC",
		std::string(5000, ':'), std::string(5000, '#'), std::string(3000, 'a') + " " + kTth,
		std::string("\xF0\x9F\x98\x84") + "bob" + std::string("\xF0\x9F\x98\x84"),
		"\xC3", "\x80", "bob\xC3",
	};
	for(const auto& text: hostile) {
		const auto v = w.say(text);
		for(const auto& op: v.ops) CHECK(op.start < op.end && op.end <= text.size());
	}
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_flood_of_matches_is_bounded) {
	World w;
	w.startOk();
	w.set("keywords", "a");
	w.set("emoji", "1");
	w.set("issue_url", "https://example.org/{}");
	std::string text;
	for(int i = 0; i < 4000; ++i) text += "a #1 :fire: ";
	const auto v = w.say(text);
	CHECK(v.ops.size() <= 64 * 2);
	CHECK(v.ops.size() >= 64);
	CHECK_NO_MISTAKES(w.m);                            // the host's allowance was not hit
	w.m.stop();
}

TEST(a_long_message_is_read_only_so_far) {
	World w;
	w.startOk();
	w.set("keywords", "needle");
	std::string text(200 * 1024, 'x');
	text.replace(100, 6, "needle");
	text.replace(150 * 1024, 6, "needle");
	const auto v = w.say(text);
	CHECK_EQ(v.ops.size(), size_t(1));
	CHECK(hasStyle(v, DCAPI2_STYLE_COLOR, 100, 106, kTeal));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(worst_case_text_takes_linear_time) {
	World w;
	w.startOk();
	// Forty-eight patterns that almost match a text that nearly matches every one of them.
	std::string list;
	for(int i = 0; i < 40; ++i) list += std::string(46, 'a') + "b" + std::string(1, char('c' + i % 20)) + ";";
	w.set("keywords", list.substr(0, list.size() - 1));
	w.set("names", std::string(47, 'a') + "b;" + std::string(40, 'a') + "b");
	const std::string text(250 * 1024, 'a');
	const auto begin = std::chrono::steady_clock::now();
	for(int i = 0; i < 20; ++i) w.say(text);
	const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin).count();
	std::cerr << "      20 worst-case messages of 250 KiB: " << ms << " ms\n";
	CHECK(ms < 5000);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(only_so_many_patterns_are_read) {
	World w;
	w.startOk();
	std::string names;
	for(int i = 0; i < 100; ++i) names += "name" + std::to_string(i) + ";";
	names += std::string(500, 'z') + ";last";
	w.set("names", names);
	CHECK_EQ(w.say("name0 name15 name16 name99 last " + std::string(500, 'z')).ops.size(), size_t(2 * 2));      // 16 names are read; the others and the long one are not
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(without_hub_read_the_listed_names_still_work) {
	auto o = options("chat-highlighter", "chat_highlighter");
	o.deny.insert("hub.read");
	World w(std::move(o));
	w.startOk();
	w.set("names", "carol");
	CHECK_EQ(w.say("hey Bob").ops.size(), size_t(0));
	CHECK_EQ(w.say("hey Carol").ops.size(), size_t(2));
	bool said = false;
	for(const auto& l: w.m.systemLog) if(l.find("hub.read was not granted") != std::string::npos) said = true;
	CHECK(said);
	w.m.stop();
}

TEST(it_runs_on_the_thread_of_the_caller_and_can_be_hammered) {
	World w;
	w.startOk();
	w.set("keywords", "alpha;=beta");
	w.set("emoji", "1");
	w.set("issue_url", "https://example.org/{}");
	std::atomic<bool> stop { false };
	std::atomic<size_t> total { 0 };
	std::vector<std::thread> workers;
	for(int t = 0; t < 4; ++t) workers.emplace_back([&] {
		while(!stop) {
			const auto v = w.say("Bob alpha beta #5 :fire: " + kTth);
			total += v.ops.size();
		}
	});
	// Meanwhile: settings change, hubs come and go.
	for(int i = 0; i < 60; ++i) {
		w.m.userSetting("keywords", i % 2 ? "alpha;=beta" : "gamma");
		w.m.userSetting("own_nick", i % 3 ? "1" : "0");
		auto& h = w.m.addHub("adc://x" + std::to_string(i) + ".example.org:411", "x", "Nick" + std::to_string(i));
		w.m.emitHubOnline(h);
		if(i % 4 == 0) w.m.emitHubOffline(h);
		std::this_thread::sleep_for(std::chrono::milliseconds(3));
	}
	stop = true;
	for(auto& t: workers) t.join();
	w.m.sync();
	CHECK(total > 0);
	{
		std::lock_guard<std::mutex> lock(w.m.threadMutex);
		CHECK(w.m.interceptThreads.size() >= 4);
		CHECK(w.m.observerThreads.size() == 1);
	}
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(many_hubs_are_remembered_up_to_a_limit) {
	World w;
	w.startOk();
	std::vector<Hub> hubs;
	for(int i = 0; i < 100; ++i) hubs.push_back(w.m.addHub("adc://h" + std::to_string(i) + ".example.org:411", "h", "Nick" + std::to_string(i)));
	for(const auto& h: hubs) w.m.emitHubOnline(h);
	w.m.sync();
	CHECK_EQ(w.m.decorate(hubs[0].id, 1, "A", "hi Nick0").ops.size(), size_t(2));
	CHECK_EQ(w.m.decorate(hubs[99].id, 1, "A", "hi Nick99").ops.size(), size_t(0));     // beyond 64: not remembered, and nothing fails
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_hubs_nick_that_is_unusable_is_not_used) {
	World w;
	w.startOk();
	auto& bad = w.m.addHub("adc://bad.example.org:411", "bad", "");
	w.m.emitHubOnline(bad);
	auto& weird = w.m.addHub("adc://weird.example.org:411", "weird", std::string(300, 'n'));
	w.m.emitHubOnline(weird);
	w.m.sync();
	CHECK_EQ(w.m.decorate(bad.id, 1, "A", "hi").ops.size(), size_t(0));
	CHECK_EQ(w.m.decorate(weird.id, 1, "A", std::string(300, 'n')).ops.size(), size_t(0));
	w.m.stop();
}

TEST(it_can_be_stopped_and_started_again) {
	World w;
	for(int round = 0; round < 3; ++round) {
		w.startOk();
		CHECK_EQ(w.say("hi Bob").ops.size(), size_t(2));
		w.m.stop();
		CHECK_EQ(w.say("hi Bob").ops.size(), size_t(0));
		CHECK_EQ(w.m.subscriptions(), size_t(0));
	}
	CHECK_NO_MISTAKES(w.m);
	CHECK_STOPPED_CLEANLY(w.m);
}

int main(int argc, char** argv) { return runTests(argc, argv); }

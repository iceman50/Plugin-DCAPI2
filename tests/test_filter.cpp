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

struct World {
	Mock m;
	Hub* hub = nullptr;
	explicit World(Options o = options("chat-filter", "chat_filter")) : m(std::move(o)) {
		std::string error;
		if(!m.load(error)) { std::cerr << "load failed: " << error << "\n"; std::exit(3); }
		hub = &m.addHub("adc://hub.example.org:411", "Example Hub", "Me");
	}
	void startOk() { const auto st = m.start(); CHECK_EQ(st, DCAPI2_OK); m.emitUiReady(); m.sync(); }
	Verdict in(const std::string& nick, const std::string& text, uint32_t flags = 0) { return m.chat(DCAPI2_EV_CHAT_IN, hub->id, 7, nick, text, flags); }
	Verdict pm(const std::string& nick, const std::string& text) { return m.chat(DCAPI2_EV_PM_IN, hub->id, 7, nick, text); }
	void set(const std::string& key, const std::string& value) { CHECK_EQ(m.userSetting(key, value), DCAPI2_OK); m.sync(); }
	void tick() { m.emitTimerSecond(1700000000u); m.sync(); }
	std::vector<std::string> list() { tick(); return m.logLinesOf("Chat Filter"); }
	bool listed(const std::string& part) {
		for(const auto& l: m.logLinesOf("Chat Filter")) if(l.find(part) != std::string::npos) return true;
		return false;
	}
};

} // namespace

TEST(describe_and_start) {
	World w;
	CHECK_EQ(w.m.describedName, std::string("Chat Filter"));
	w.startOk();
	CHECK_EQ(w.m.commandNames().size(), size_t(1));
	CHECK_EQ(w.m.openLogs(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(it_does_nothing_until_it_is_told_what_to_do) {
	World w;
	w.startOk();
	CHECK_EQ(w.in("Alice", "buy free money now").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Alice", "buy free money now").answer, DCAPI2_PASS);
	CHECK(w.list().empty());
	w.m.runCommand("/chatfilter status");
	CHECK(w.listed("0 messages hidden"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_message_with_a_listed_phrase_is_hidden) {
	World w;
	w.startOk();
	w.set("hide", "free money; =spam ;x;");
	CHECK_EQ(w.in("Alice", "Get FREE Money today").answer, DCAPI2_CONSUME);
	CHECK_EQ(w.in("Alice", "this is spam!").answer, DCAPI2_CONSUME);
	CHECK_EQ(w.in("Alice", "spammy spam2 antispam").answer, DCAPI2_PASS);          // whole words only for "=spam"
	CHECK_EQ(w.in("Alice", "a perfectly good message").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Alice", "x marks the spot").answer, DCAPI2_PASS);                // a one-character pattern is not used
	const auto lines = w.list();
	CHECK_EQ(lines.size(), size_t(3));                                              // two hidden, and the warning about the short pattern
	CHECK(w.listed("Alice hidden: it contains \"free money\": Get FREE Money today"));
	CHECK(w.listed("Alice hidden: it contains \"spam\": this is spam!"));
	CHECK(w.listed("1 of 3 entries are not used"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(private_messages_only_when_asked) {
	World w;
	w.startOk();
	w.set("hide", "free money");
	CHECK_EQ(w.pm("Mallory", "free money for you").answer, DCAPI2_PASS);
	w.set("private", "1");
	CHECK_EQ(w.pm("Mallory", "free money for you").answer, DCAPI2_CONSUME);
	CHECK(w.list().size() == 1);
	CHECK(w.listed("Mallory (private) hidden"));
	w.m.stop();
}

TEST(words_are_covered_and_the_rest_is_shown) {
	World w;
	w.startOk();
	w.set("mask", "darn;=heck;gr\xC3\xA4m");
	auto v = w.in("Alice", "Oh DARN, what the heck, gr\xC3\xA4m! Checkpoint\tstays\nthe same.");
	CHECK_EQ(v.answer, DCAPI2_REPLACE);
	CHECK_EQ(v.text, std::string("Oh ****, what the ****, ****! Checkpoint\tstays\nthe same."));
	// overlapping and touching patterns are joined
	w.set("mask", "abc;bcd;cde;fgh");
	v = w.in("Alice", "xabcdefghx");
	CHECK_EQ(v.text, std::string("x********x"));
	// nothing to cover: untouched
	CHECK_EQ(w.in("Alice", "nothing here").answer, DCAPI2_PASS);
	CHECK(w.list().size() >= 2);
	CHECK(w.listed("covered 3 words: Oh DARN"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(hide_comes_before_cover) {
	World w;
	w.startOk();
	w.set("hide", "badword");
	w.set("mask", "darn");
	CHECK_EQ(w.in("Alice", "darn badword").answer, DCAPI2_CONSUME);
	CHECK_EQ(w.in("Alice", "darn").answer, DCAPI2_REPLACE);
	w.m.stop();
}

TEST(a_message_that_cannot_be_covered_is_hidden_not_shown) {
	World w;
	w.startOk();
	w.set("mask", "darn");
	CHECK_EQ(w.in("Alice", std::string("darn \xFF\xFE broken")).answer, DCAPI2_CONSUME);          // not UTF-8
	CHECK_EQ(w.in("Alice", std::string("darn \x01 control")).answer, DCAPI2_CONSUME);             // not text the host takes back
	CHECK(w.list().size() == 2);
	CHECK(w.listed("could not be covered"));
	CHECK_NO_MISTAKES(w.m);                     // it did not try the call that cannot work
	w.m.stop();
}

TEST(repeats_are_hidden) {
	World w;
	w.startOk();
	w.set("repeats", "1");
	const std::string text = "Buy my amazing things at the usual place";
	CHECK_EQ(w.in("Spammer", text).answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Spammer", text).answer, DCAPI2_CONSUME);
	CHECK_EQ(w.in("Spammer", "  buy   MY amazing things at the   usual place ").answer, DCAPI2_CONSUME);      // spacing and case do not matter
	CHECK_EQ(w.in("Someone", text).answer, DCAPI2_PASS);                           // another person
	CHECK_EQ(w.in("Spammer", "Something different entirely").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Spammer", text).answer, DCAPI2_CONSUME);                         // still remembered
	CHECK_EQ(w.in("Chatty", "ok ok").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Chatty", "ok ok").answer, DCAPI2_PASS);                          // short: never a repeat
	// only the last four messages of a person are remembered: the first of five is forgotten
	for(int i = 0; i < 5; ++i) CHECK_EQ(w.in("Fresh", "message number " + std::to_string(i) + " is long enough").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Fresh", "message number 0 is long enough").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Fresh", "message number 4 is long enough").answer, DCAPI2_CONSUME);
	CHECK(w.list().size() >= 4);
	CHECK(w.listed("Spammer hidden: it repeats what was just said"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_person_who_posts_too_fast_is_slowed) {
	World w;
	w.startOk();
	w.set("flood", "3");
	for(int i = 0; i < 3; ++i) CHECK_EQ(w.in("Fast", "message " + std::to_string(i)).answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Fast", "message 3").answer, DCAPI2_CONSUME);
	CHECK_EQ(w.in("Fast", "message 4").answer, DCAPI2_CONSUME);
	CHECK_EQ(w.in("Slow", "message").answer, DCAPI2_PASS);                          // not the others
	CHECK_EQ(w.pm("Fast", "message").answer, DCAPI2_PASS);                          // private messages are not filtered
	w.set("private", "1");
	CHECK_EQ(w.pm("Fast", "message").answer, DCAPI2_PASS);                          // and have their own count
	w.tick();
	CHECK(w.listed("Fast hidden: more than 3 messages in ten seconds"));
	std::this_thread::sleep_for(std::chrono::milliseconds(10300));
	CHECK_EQ(w.in("Fast", "message after a pause").answer, DCAPI2_PASS);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_limits_of_the_settings_are_kept_by_the_host) {
	World w;
	w.startOk();
	CHECK_EQ(w.m.userSetting("flood", "61"), DCAPI2_E_ARG);
	CHECK_EQ(w.m.userSetting("flood", "-1"), DCAPI2_E_ARG);
	CHECK_EQ(w.m.userSetting("flood", "60"), DCAPI2_OK);
	w.m.stop();
}

TEST(you_and_your_friends_are_never_filtered) {
	World w;
	w.startOk();
	w.set("hide", "free money");
	w.set("mask", "darn");
	w.set("repeats", "1");
	w.set("flood", "1");
	w.m.emitHubOnline(*w.hub);
	w.m.sync();
	CHECK_EQ(w.in("Me", "free money darn").answer, DCAPI2_PASS);                   // your own nick on that hub
	CHECK_EQ(w.in("ME", "free money darn").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_CONSUME);
	w.set("allow", " alice ; Bob ");
	CHECK_EQ(w.in("Alice", "free money darn").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("bob", "free money darn").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Bobby", "free money").answer, DCAPI2_CONSUME);
	w.set("allow", "");
	CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_CONSUME);
	// what they wrote did not use up their allowance either
	w.set("hide", "");
	w.set("mask", "");
	CHECK_EQ(w.in("Me", "one").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Me", "two").answer, DCAPI2_PASS);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_command_pauses_and_resumes) {
	World w;
	w.startOk();
	w.set("hide", "free money");
	CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_CONSUME);
	CHECK(w.m.runCommand("/chatfilter pause"));
	CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_PASS);
	CHECK(w.m.runCommand("/chatfilter status"));
	CHECK(w.listed("Paused."));
	CHECK(w.m.runCommand("/chatfilter RESUME"));
	CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_CONSUME);
	CHECK(w.m.runCommand("/chatfilter nonsense"));
	CHECK(w.listed("Usage: /chatfilter"));
	CHECK(w.m.runCommand("/chatfilter"));
	CHECK(w.listed("On. 1 words to hide"));
	CHECK(w.m.runCommand("/chatfilter clear"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(answers_to_the_command_leave_room_in_the_notification_allowance) {
	World w;
	w.startOk();
	for(int i = 0; i < 20; ++i) w.m.runCommand("/chatfilter status");
	CHECK(w.m.notices.size() <= 3);
	CHECK_EQ(w.m.countStatus(DCAPI2_E_LIMIT), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(what_is_remembered_about_people_is_bounded) {
	World w;
	w.startOk();
	w.set("flood", "5");
	w.set("repeats", "1");
	for(int i = 0; i < 5000; ++i) w.in("Nick" + std::to_string(i), "a message that is long enough " + std::to_string(i));
	w.m.runCommand("/chatfilter status");
	std::string status;
	for(const auto& l: w.list()) if(l.find("people remembered") != std::string::npos) status = l;
	const auto at = status.find(" people remembered");
	size_t n = 0;
	if(at != std::string::npos) {
		auto from = status.rfind(' ', at - 1);
		n = std::stoul(status.substr(from + 1, at - from - 1));
	}
	CHECK(n <= 1024);
	CHECK(n > 0);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_log_is_bounded_and_written_a_little_at_a_time) {
	World w;
	w.startOk();
	w.set("hide", "free money");
	for(int i = 0; i < 1000; ++i) w.in("Spam" + std::to_string(i), "free money " + std::to_string(i));
	w.tick();
	CHECK_EQ(w.m.logLinesOf("Chat Filter").size(), size_t(40));
	for(int i = 0; i < 10; ++i) w.tick();
	const auto lines = w.m.logLinesOf("Chat Filter");
	CHECK_EQ(lines.size(), size_t(200 + 1));                     // what fitted in the queue, and one line for all that did not
	CHECK_CONTAINS(lines.back(), "800 more messages were filtered than could be listed");
	CHECK_EQ(w.m.countStatus(DCAPI2_E_LIMIT), size_t(0));
	w.m.stop();
}

TEST(listing_can_be_switched_off) {
	World w;
	w.startOk();
	w.set("hide", "free money");
	w.set("record", "0");
	CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_CONSUME);
	CHECK(w.list().empty());
	w.m.stop();
}

TEST(too_many_and_unusable_patterns_are_said) {
	World w;
	w.startOk();
	std::string list;
	for(int i = 0; i < 40; ++i) list += std::string("pat") + char('0' + i / 10) + char('0' + i % 10) + ";";
	list += std::string(49, 'q') + ";z;";
	w.set("hide", list);
	CHECK_EQ(w.in("Alice", "pat31").answer, DCAPI2_CONSUME);
	CHECK_EQ(w.in("Alice", "pat32").answer, DCAPI2_PASS);
	CHECK(w.listed("setting \"hide\""));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(hostile_input_cannot_break_it) {
	World w;
	w.startOk();
	w.set("hide", "evil");
	w.set("mask", "darn;\xC3\xA4");
	w.set("repeats", "1");
	w.set("flood", "50");
	const std::string hostile[] = {
		"", std::string("\0", 1), std::string("darn\0darn", 9), "\xFF\xFE\xFD", "\xC3", "\xC3\xA4\xC3\xA4\xC3\xA4", std::string(300 * 1024, 'a'),
		std::string(200 * 1024, '\n'), std::string(70 * 1024, 'e') + "evil", std::string(1000, '\xC3') + "darn",
	};
	for(const auto& text: hostile) {
		for(const char* nick: { "", "A", "\x01\x02", "a\nb", "\xFF" }) {
			const auto v = w.in(nick, text);
			if(v.answer == DCAPI2_REPLACE) CHECK(v.text.size() <= text.size());
		}
	}
	// words in the first 64 KiB are caught; past it they are not looked at
	CHECK_EQ(w.in("Alice", std::string(70 * 1024, 'e') + " evil").answer, DCAPI2_PASS);
	CHECK_EQ(w.in("Alice", "evil " + std::string(70 * 1024, 'e')).answer, DCAPI2_CONSUME);
	for(int i = 0; i < 5; ++i) w.tick();
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(worst_case_text_takes_linear_time) {
	World w;
	w.startOk();
	std::string hide, mask;
	for(int i = 0; i < 32; ++i) hide += std::string(46, 'a') + "b" + std::string(1, char('c' + i % 20)) + ";";
	for(int i = 0; i < 32; ++i) mask += std::string(40, 'a') + "b" + std::to_string(i) + ";";
	w.set("hide", hide);
	w.set("mask", mask);
	const std::string text(250 * 1024, 'a');
	const auto begin = std::chrono::steady_clock::now();
	for(int i = 0; i < 20; ++i) w.in("Alice", text);
	const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin).count();
	std::cerr << "      20 worst-case messages of 250 KiB: " << ms << " ms\n";
	CHECK(ms < 8000);
	// and a message that is nothing but matches
	w.set("mask", "aa");
	const auto v = w.in("Alice", std::string(250 * 1024, 'a'));
	CHECK_EQ(v.answer, DCAPI2_REPLACE);
	CHECK(v.text.size() == 250 * 1024);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(nothing_leaks_between_threads_and_settings_changes) {
	World w;
	w.startOk();
	w.set("hide", "evil");
	w.set("mask", "darn");
	w.set("repeats", "1");
	w.set("flood", "10");
	std::atomic<bool> stop { false };
	std::atomic<size_t> seen { 0 };
	std::vector<std::thread> workers;
	for(int t = 0; t < 4; ++t) workers.emplace_back([&, t] {
		for(unsigned i = 0; !stop; ++i) {
			const auto v = w.in("Nick" + std::to_string((i + t) % 50), "this is darn message " + std::to_string(i % 7) + (i % 5 == 0 ? " evil" : ""));
			seen += v.answer;
		}
	});
	for(int i = 0; i < 80; ++i) {
		w.m.userSetting("hide", i % 2 ? "evil" : "other");
		w.m.userSetting("flood", i % 3 ? "10" : "0");
		w.m.userSetting("repeats", i % 4 ? "1" : "0");
		if(i % 10 == 0) w.m.runCommand("/chatfilter clear");
		if(i % 15 == 0) w.m.runCommand(i % 2 ? "/chatfilter pause" : "/chatfilter resume");
		std::this_thread::sleep_for(std::chrono::milliseconds(3));
	}
	stop = true;
	for(auto& t: workers) t.join();
	for(int i = 0; i < 8; ++i) w.tick();
	CHECK(seen > 0);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(without_hub_read_it_still_filters) {
	auto o = options("chat-filter", "chat_filter");
	o.deny.insert("hub.read");
	World w(std::move(o));
	w.startOk();
	w.set("hide", "free money");
	CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_CONSUME);
	bool said = false;
	for(const auto& l: w.m.systemLog) if(l.find("hub.read was not granted") != std::string::npos) said = true;
	CHECK(said);
	w.m.stop();
}

TEST(without_the_interface_it_writes_to_the_system_log) {
	auto o = options("chat-filter", "chat_filter");
	o.ui = false;
	World w(std::move(o));
	w.startOk();
	w.set("hide", "free money");
	CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_CONSUME);
	w.tick();
	bool said = false;
	for(const auto& l: w.m.systemLog) if(l.find("Alice hidden: it contains") != std::string::npos) said = true;
	CHECK(said);
	CHECK_EQ(w.m.openLogs(), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(without_ui_view_it_still_filters_and_says_so_in_the_system_log) {
	auto o = options("chat-filter", "chat_filter");
	o.deny.insert("ui.view");
	o.deny.insert("ui.notify");
	World w(std::move(o));
	w.startOk();
	w.set("hide", "free money");
	CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_CONSUME);
	w.tick();
	w.m.runCommand("/chatfilter status");
	CHECK(!w.m.systemLog.empty());
	CHECK(w.m.notices.empty());
	w.m.stop();
}

TEST(it_can_be_stopped_and_started_again) {
	World w;
	for(int round = 0; round < 3; ++round) {
		w.startOk();
		w.set("hide", "free money");
		CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_CONSUME);
		w.m.stop();
		CHECK_EQ(w.in("Alice", "free money").answer, DCAPI2_PASS);
		CHECK_EQ(w.m.subscriptions(), size_t(0));
		CHECK_EQ(w.m.registeredCommands(), size_t(0));
	}
	CHECK_NO_MISTAKES(w.m);
	CHECK_STOPPED_CLEANLY(w.m);
}

int main(int argc, char** argv) { return runTests(argc, argv); }

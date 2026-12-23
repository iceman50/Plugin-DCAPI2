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

#include <chrono>
#include <thread>

using namespace mock;

namespace {

struct World {
	Mock m;
	Hub* hub = nullptr;
	explicit World(Options o = options("buddy-alert", "buddy_alert")) : m(std::move(o)) {
		std::string error;
		if(!m.load(error)) { std::cerr << "load failed: " << error << "\n"; std::exit(3); }
	}
	void startOk() { const auto st = m.start(); CHECK_EQ(st, DCAPI2_OK); }
	void hubUp() { hub = &m.addHub("adc://hub.example.org:411", "Example Hub", "Me"); }
	User& user(const std::string& nick, unsigned n) { return m.addUser(hub->id, nick, cid(n)); }
	void ticks(int n) { for(int i = 0; i < n; ++i) m.emitTimerSecond(1700000000u + i); m.sync(); }
	void addBuddy(const User& u) { CHECK(m.clickMenu(DCAPI2_MENU_USER, "Buddy Alert: add to buddy list", hub->id, u.id)); }
};

// What the plugin last said in the system log: it says every answer there, whether or not a notification had room.
std::string said(const World& w) { return w.m.systemLog.empty() ? std::string() : w.m.systemLog.back(); }

} // namespace

TEST(describe_and_start) {
	World w;
	CHECK_EQ(w.m.describedName, std::string("Buddy Alert"));
	w.startOk();
	CHECK(w.m.subscriptions() >= 3);
	CHECK_EQ(w.m.menuLabels(DCAPI2_MENU_USER).size(), size_t(2));
	CHECK_EQ(w.m.menuLabels(DCAPI2_MENU_PLUGINS).size(), size_t(2));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_EQ(w.m.subscriptions(), size_t(0));
}

TEST(log_tab_opens_when_the_interface_is_ready) {
	World w;
	w.startOk();
	w.m.sync();
	CHECK_EQ(w.m.openLogs(), size_t(0));          // not before UI_READY
	w.m.emitUiReady();
	w.m.sync();
	CHECK_EQ(w.m.openLogs(), size_t(1));
	CHECK_EQ(w.m.logTitles.begin()->second, std::string("Buddies"));
	w.m.emitUiReady();                             // a second time must not open a second tab
	w.m.sync();
	CHECK_EQ(w.m.openLogs(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_plugin_that_starts_after_the_interface_still_gets_the_tab) {
	World w;
	w.m.emitUiReady();                             // the interface was up before the plugin started
	w.startOk();
	w.m.sync();
	CHECK_EQ(w.m.openLogs(), size_t(1));
	w.m.stop();
}

TEST(add_and_remove_a_buddy) {
	World w;
	w.startOk();
	w.m.emitUiReady();
	w.hubUp();
	auto& alice = w.user("Alice", 1);
	w.addBuddy(alice);
	CHECK_EQ(w.m.configText("buddies"), cid(1) + "\tAlice\n");
	CHECK_CONTAINS(said(w), "Alice is on your buddy list now");
	w.addBuddy(alice);
	CHECK_CONTAINS(said(w), "already on your buddy list");
	CHECK_EQ(w.m.configText("buddies"), cid(1) + "\tAlice\n");       // no duplicate
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Buddy Alert: remove from buddy list", w.hub->id, alice.id));
	CHECK_CONTAINS(said(w), "off your buddy list");
	CHECK_EQ(w.m.configText("buddies"), std::string(""));
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Buddy Alert: remove from buddy list", w.hub->id, alice.id));
	CHECK_CONTAINS(said(w), "not on your buddy list");
	// Five answers; the one notification is the first. The rest would take the place of an alert.
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_CONTAINS(w.m.lastNotification(), "Alice is on your buddy list now");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(you_cannot_add_yourself_or_a_user_who_left) {
	World w;
	w.startOk();
	w.hubUp();
	auto& me = w.m.addUser(w.hub->id, "Me", cid(99), DCAPI2_USERF_SELF);
	w.addBuddy(me);
	CHECK_CONTAINS(said(w), "That is you");
	CHECK(!w.m.hasConfig("buddies"));
	auto& gone = w.user("Gone", 5);
	const auto id = gone.id;
	w.m.removeUser(id);
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Buddy Alert: add to buddy list", w.hub->id, id));
	CHECK_CONTAINS(said(w), "not online any more");
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Buddy Alert: add to buddy list", w.hub->id, 0));     // a menu on nothing
	CHECK(!w.m.hasConfig("buddies"));
	w.m.stop();
}

TEST(a_buddy_coming_online_is_announced_once) {
	World w;
	w.startOk();
	w.m.emitUiReady();
	w.hubUp();
	auto& alice = w.user("Alice", 1);
	w.addBuddy(alice);
	w.m.clearOutput();
	w.m.emitUserOnline(alice);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].title, std::string("Buddy online"));
	CHECK_EQ(w.m.notices[0].text, std::string("Alice on adc://hub.example.org:411"));
	CHECK_EQ(w.m.sounds.size(), size_t(1));
	CHECK_EQ(w.m.sounds[0], std::string("buddy.wav"));
	const auto lines = w.m.logLinesOf("Buddies");
	CHECK(!lines.empty());
	CHECK_EQ(lines.back(), std::string("Alice is online on adc://hub.example.org:411"));
	// The same buddy again (a second hub, a reconnect): the quiet time holds.
	w.m.emitUserOnline(alice);
	w.ticks(2);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(strangers_are_ignored_even_by_the_thousand) {
	World w;
	w.startOk();
	w.hubUp();
	auto& alice = w.user("Alice", 1);
	w.addBuddy(alice);
	w.m.clearOutput();
	for(unsigned i = 1000; i < 6000; ++i) {
		User u; u.id = i; u.hub = w.hub->id; u.nick = "user" + std::to_string(i); u.cid = cid(i); u.hub_url = w.hub->url;
		w.m.emitUserOnline(u);
	}
	w.ticks(2);
	CHECK_EQ(w.m.notices.size(), size_t(0));
	CHECK_EQ(w.m.sounds.size(), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(you_yourself_are_never_announced) {
	World w;
	w.m.setConfigRaw("buddies", cid(7) + "\tMe\n", 's');          // even if it got into the list some other way
	w.startOk();
	w.hubUp();
	auto& me = w.m.addUser(w.hub->id, "Me", cid(7), DCAPI2_USERF_SELF);
	w.m.emitUserOnline(me);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(0));
	CHECK_EQ(w.m.sounds.size(), size_t(0));
	w.m.stop();
}

TEST(a_flood_of_arrivals_makes_one_notification_and_one_sound) {
	World w;
	w.startOk();
	w.m.emitUiReady();
	w.hubUp();
	std::vector<User> buddies;
	for(unsigned i = 1; i <= 80; ++i) { auto& u = w.user("Buddy" + std::to_string(i), i); w.addBuddy(u); buddies.push_back(u); }
	w.m.clearOutput();
	std::this_thread::sleep_for(std::chrono::milliseconds(1100));    // (the 80 lines of adding them used up the host's 50 a second of the system log)
	for(const auto& b: buddies) w.m.emitUserOnline(b);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.sounds.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].title, std::string("Buddies online"));
	CHECK_CONTAINS(w.m.notices[0].text, "Buddy1, Buddy2, Buddy3, Buddy4 and 76 more");
	CHECK(w.m.notices[0].text.size() <= 512);
	CHECK_EQ(w.m.countStatus(DCAPI2_E_LIMIT), size_t(0));
	// 50 held individually, the rest counted.
	size_t named = 0;
	for(const auto& l: w.m.logLinesOf("Buddies")) if(l.find(" is online on ") != std::string::npos) ++named;
	CHECK_EQ(named, size_t(50));
	// The system log takes 50 lines a second: of the 80, twenty are written there by name and the rest in one line.
	size_t logged = 0, summaries = 0;
	for(const auto& l: w.m.systemLog) {
		if(l.find(" is online on ") != std::string::npos) ++logged;
		if(l == "60 more buddies came online (see the Buddies tab).") ++summaries;
	}
	CHECK_EQ(logged, size_t(20));
	CHECK_EQ(summaries, size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(arrivals_that_come_too_soon_wait_for_the_next_alert) {
	World w;
	w.startOk();
	w.hubUp();
	auto& a = w.user("Alice", 1);
	auto& b = w.user("Bob", 2);
	w.addBuddy(a);
	w.addBuddy(b);
	w.m.clearOutput();
	w.m.emitUserOnline(a);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	w.m.emitUserOnline(b);
	w.ticks(3);                                    // inside the 6 seconds that notification and sound need to cool
	CHECK_EQ(w.m.notices.size(), size_t(1));
	std::this_thread::sleep_for(std::chrono::milliseconds(6200));
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(2));
	CHECK_EQ(w.m.notices[1].text, std::string("Bob on adc://hub.example.org:411"));
	CHECK_EQ(w.m.countStatus(DCAPI2_E_LIMIT), size_t(0));
	w.m.stop();
}

TEST(hostile_names_cannot_break_the_alert) {
	World w;
	w.startOk();
	w.m.emitUiReady();
	w.hubUp();
	auto& evil = w.user("Evil", 1);
	w.addBuddy(evil);
	w.m.clearOutput();
	User u = evil;
	u.nick = std::string("Ev\x01il\x7F\xE2\x80\xAEreversed\xFF\xC0\x80 tail\n\t") + std::string(5000, 'x');
	u.hub_url = "adc://" + std::string(400, 'h') + "\x02.example";
	w.m.emitUserOnline(u);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(1));       // the mock refuses anything that is not clean text: it got through
	CHECK(w.m.notices[0].text.size() <= 512);
	CHECK_CONTAINS(w.m.notices[0].text, "Ev il");
	CHECK(w.m.notices[0].text.find("\xE2\x80\xAE") == std::string::npos);
	CHECK_EQ(w.m.countStatus(DCAPI2_E_ARG), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_damaged_list_is_read_with_care) {
	Options o = options("buddy-alert", "buddy_alert");
	World w(o);
	std::string list = cid(1) + "\tAlice\n";
	list += "not a cid\tMallory\n";
	list += cid(2) + "\n";                         // no tab
	list += "\n\n";
	list += cid(3) + "\tBo\x01" "b\n";
	list += std::string(39, 'a') + "\tlower\n";     // base32 is upper case here
	w.m.setConfigRaw("buddies", list, 's');
	w.startOk();
	w.hubUp();
	auto& alice = w.user("Alice", 1);
	auto& bob = w.user("Bob", 3);
	auto& stranger = w.user("Mallory", 4);
	w.m.clearOutput();
	w.m.emitUserOnline(alice);
	w.m.emitUserOnline(stranger);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_CONTAINS(w.m.notices[0].text, "Alice");
	(void)bob;
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_list_is_limited) {
	World w;
	std::string list;
	for(unsigned i = 1; i <= 600; ++i) list += cid(i) + "\tn" + std::to_string(i) + "\n";
	w.m.setConfigRaw("buddies", list, 's');
	w.startOk();
	w.hubUp();
	// 500 were kept: the 501st cannot be added.
	auto& extra = w.user("Extra", 100000);
	w.addBuddy(extra);
	CHECK_CONTAINS(w.m.lastNotification(), "full");
	auto& kept = w.user("Kept", 500);
	w.m.clearOutput();
	w.m.emitUserOnline(kept);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	auto& dropped = w.user("Dropped", 501);
	w.m.emitUserOnline(dropped);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(who_is_online) {
	World w;
	w.startOk();
	w.m.emitUiReady();
	w.hubUp();
	auto& a = w.user("Alice", 1);
	auto& b = w.user("Bob", 2);
	w.addBuddy(a);
	w.addBuddy(b);
	w.m.removeUser(b.id);
	w.m.clearOutput();
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Buddy Alert: who is online?"));
	CHECK_CONTAINS(said(w), "1 of 2 buddies are online");
	bool saw = false;
	for(const auto& l: w.m.logLinesOf("Buddies")) if(l == "Alice is online on adc://hub.example.org:411") saw = true;
	CHECK(saw);
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Buddy Alert: show the buddy list"));
	CHECK_CONTAINS(said(w), "2 buddies on the list");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(settings_are_read_and_followed) {
	World w;
	w.startOk();
	w.m.emitUiReady();
	w.hubUp();
	auto& a = w.user("Alice", 1);
	w.addBuddy(a);
	CHECK_EQ(w.m.userSetting("notify", "0"), DCAPI2_OK);
	CHECK_EQ(w.m.userSetting("cooldown", "5"), DCAPI2_E_ARG);          // outside the declared range: the host refuses it
	w.m.sync();
	w.m.clearOutput();
	w.m.emitUserOnline(a);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(0));                            // no notification, no sound
	CHECK_EQ(w.m.sounds.size(), size_t(0));
	CHECK(!w.m.logLinesOf("Buddies").empty());                          // but it is written down
	bool logged = false;
	for(const auto& l: w.m.systemLog) if(l.find("Alice is online") != std::string::npos) logged = true;
	CHECK(logged);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(sound_can_be_switched_off) {
	World w;
	w.startOk();
	w.hubUp();
	auto& a = w.user("Alice", 1);
	w.addBuddy(a);
	w.m.userSetting("sound", "0");
	w.m.sync();
	w.m.clearOutput();
	w.m.emitUserOnline(a);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.sounds.size(), size_t(0));
	w.m.stop();
}

TEST(a_missing_sound_file_is_reported_once_and_does_not_matter) {
	Options o = options("buddy-alert", "buddy_alert");
	o.installDir = tempDir("buddy-empty-install");            // no buddy.wav here
	World w(o);
	w.startOk();
	w.hubUp();
	auto& a = w.user("Alice", 1);
	auto& b = w.user("Bob", 2);
	w.addBuddy(a);
	w.addBuddy(b);
	w.m.clearOutput();
	w.m.emitUserOnline(a);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.sounds.size(), size_t(0));
	size_t warnings = 0;
	for(const auto& l: w.m.systemLog) if(l.find("buddy.wav is missing") != std::string::npos) ++warnings;
	CHECK_EQ(warnings, size_t(1));
	w.m.stop();
}

TEST(lost_events_are_reported) {
	World w;
	w.startOk();
	w.m.emitUiReady();
	w.m.emitDropped(DCAPI2_EV_USER_ONLINE, 123);
	w.m.sync();
	bool said = false;
	for(const auto& l: w.m.systemLog) if(l.find("123 user events were lost") != std::string::npos) said = true;
	CHECK(said);
	CHECK(!w.m.logLinesOf("Buddies").empty());
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(without_hub_read_it_starts_and_says_why) {
	Options o = options("buddy-alert", "buddy_alert");
	o.deny.insert("hub.read");
	World w(o);
	w.startOk();
	bool said = false;
	for(const auto& l: w.m.systemLog) if(l.find("cannot watch users") != std::string::npos && l.find("denied") != std::string::npos) said = true;
	CHECK(said);
	w.hubUp();
	auto& a = w.m.addUser(w.hub->id, "Alice", cid(1));
	w.addBuddy(a);                                               // user() is refused: it says so instead of failing
	CHECK_CONTAINS(w.m.lastNotification(), "not online any more");
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Buddy Alert: who is online?"));
	w.m.stop();
}

TEST(without_the_ui_permissions_it_still_runs) {
	Options o = options("buddy-alert", "buddy_alert");
	o.deny = { "ui.menu", "ui.view", "ui.notify" };
	World w(o);
	w.startOk();
	CHECK_EQ(w.m.registeredMenus(), size_t(0));
	w.hubUp();
	w.m.setConfigRaw("buddies", cid(1) + "\tAlice\n", 's');
	w.m.stop();
	World w2(o);
	w2.m.setConfigRaw("buddies", cid(1) + "\tAlice\n", 's');
	w2.startOk();
	w2.hubUp();
	auto& a = w2.user("Alice", 1);
	w2.m.emitUiReady();
	w2.m.emitUserOnline(a);
	w2.ticks(1);
	CHECK_EQ(w2.m.notices.size(), size_t(0));
	bool logged = false;
	for(const auto& l: w2.m.systemLog) if(l.find("Alice is online") != std::string::npos) logged = true;
	CHECK(logged);
	CHECK_NO_MISTAKES(w2.m);
	w2.m.stop();
}

TEST(in_the_daemon_alerts_go_to_the_system_log) {
	Options o = options("buddy-alert", "buddy_alert");
	o.ui = false;
	World w(o);
	w.m.setConfigRaw("buddies", cid(1) + "\tAlice\n", 's');
	w.startOk();
	CHECK_EQ(w.m.registeredMenus(), size_t(0));
	w.hubUp();
	auto& a = w.user("Alice", 1);
	w.m.emitUiReady();
	w.m.emitUserOnline(a);
	w.ticks(1);
	CHECK_EQ(w.m.notices.size(), size_t(0));
	bool logged = false;
	for(const auto& l: w.m.systemLog) if(l.find("Alice is online on adc://hub.example.org:411") != std::string::npos) logged = true;
	CHECK(logged);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(threads_are_the_ones_the_api_promises) {
	World w;
	w.startOk();
	w.m.emitUiReady();
	w.hubUp();
	auto& a = w.user("Alice", 1);
	w.addBuddy(a);
	w.m.emitUserOnline(a);
	w.ticks(1);
	w.m.stop();
	CHECK_EQ(w.m.observerThreads.size(), size_t(1));
	CHECK_EQ(w.m.uiThreads.size(), size_t(1));
	CHECK(w.m.observerThreads != w.m.uiThreads);
}

TEST(it_can_be_stopped_and_started_again) {
	World w;
	w.m.setConfigRaw("buddies", cid(1) + "\tAlice\n", 's');
	for(int round = 0; round < 3; ++round) {
		w.startOk();
		w.m.emitUiReady();
		w.hubUp();
		auto& a = w.m.addUser(w.hub->id, "Alice", cid(1));
		w.m.clearOutput();
		w.m.emitUserOnline(a);
		w.ticks(1);
		CHECK_EQ(w.m.notices.size(), size_t(1));
		w.m.stop();
		CHECK_EQ(w.m.subscriptions(), size_t(0));
		CHECK_EQ(w.m.registeredMenus(), size_t(0));
		w.m.notices.clear();
		std::this_thread::sleep_for(std::chrono::milliseconds(50));
	}
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(nothing_is_called_after_stop) {
	World w;
	w.startOk();
	w.hubUp();
	auto& a = w.user("Alice", 1);
	w.addBuddy(a);
	w.m.stop();
	w.m.clearOutput();
	CHECK(!w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Buddy Alert: show the buddy list"));     // the menu item is gone
	w.m.emitUserOnline(a);
	w.m.emitTimerSecond(1);
	CHECK(w.m.notices.empty());
}

int main(int argc, char** argv) { return runTests(argc, argv); }

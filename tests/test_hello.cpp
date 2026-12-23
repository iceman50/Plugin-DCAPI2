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

using namespace mock;

namespace {
struct W {
	Mock m;
	Hub* hub = nullptr;
	explicit W(Options o = options("hello", "hello")) : m(std::move(o)) {
		std::string error;
		if(!m.load(error)) { std::cerr << "load failed: " << error << "\n"; std::exit(3); }
		hub = &m.addHub("adc://hub.example.org:411", "Example Hub", "Me");
	}
	W(const W&) = delete;
	std::string lastLocal() { for(auto it = m.sent.rbegin(); it != m.sent.rend(); ++it) if(it->kind == "local") return it->text; return ""; }
};
}

TEST(describe_and_start) {
	W w;
	CHECK_EQ(w.m.describedName, std::string("Hello"));
	CHECK_EQ(w.m.describedUuid, w.m.manifestUuid);
	CHECK_EQ(w.m.describedVersion, w.m.manifestVersion);
	CHECK_EQ(w.m.start(), DCAPI2_OK);
	CHECK_EQ(w.m.commandNames().size(), size_t(1));
	CHECK_EQ(w.m.menuLabels(DCAPI2_MENU_PLUGINS).size(), size_t(1));
	CHECK_EQ(w.m.menuLabels(DCAPI2_MENU_HUB).size(), size_t(1));
	CHECK_EQ(w.m.menuLabels(DCAPI2_MENU_USER).size(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(the_command_greets_in_the_window_it_was_typed_in) {
	W w;
	CHECK_EQ(w.m.start(), DCAPI2_OK);
	CHECK(w.m.runCommand("/hello", w.hub->id));
	CHECK_EQ(w.lastLocal(), std::string("Hello!"));
	CHECK(w.m.runCommand("/hello Alice", w.hub->id));
	CHECK_EQ(w.lastLocal(), std::string("Hello! Alice"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_setting_changes_the_greeting) {
	W w;
	CHECK_EQ(w.m.start(), DCAPI2_OK);
	CHECK_EQ(w.m.userSetting("greeting", "Howdy"), DCAPI2_OK);
	w.m.sync();
	CHECK(w.m.runCommand("/hello Bob", w.hub->id));
	CHECK_EQ(w.lastLocal(), std::string("Howdy Bob"));
	w.m.stop();
}

TEST(chat_is_counted_and_the_menu_reports_it) {
	W w;
	CHECK_EQ(w.m.start(), DCAPI2_OK);
	for(int i = 0; i < 3; ++i) w.m.chat(DCAPI2_EV_CHAT_IN, w.hub->id, 0, "Bob", "hi " + std::to_string(i));
	w.m.sync();
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Hello: how much was said?"));
	CHECK_CONTAINS(w.m.lastNotification(), "3 chat messages");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_log_tab_gets_the_chat_when_asked_to) {
	W w;
	CHECK_EQ(w.m.start(), DCAPI2_OK);
	w.m.emitUiReady();
	w.m.sync();
	CHECK_EQ(w.m.openLogs(), size_t(1));
	w.m.chat(DCAPI2_EV_CHAT_IN, w.hub->id, 0, "Bob", "not logged");
	w.m.sync();
	CHECK(w.m.logLinesOf("Hello").size() <= 1);               // the plugin may say that it started; the chat line is not there
	const size_t before = w.m.logLinesOf("Hello").size();
	CHECK_EQ(w.m.userSetting("log_chat", "1"), DCAPI2_OK);
	w.m.sync();
	w.m.chat(DCAPI2_EV_CHAT_IN, w.hub->id, 0, "Bob", "logged");
	w.m.sync();
	const auto lines = w.m.logLinesOf("Hello");
	CHECK_EQ(lines.size(), before + 1);
	CHECK(!lines.empty() && lines.back() == "Bob: logged");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(the_hub_and_user_menus_answer_in_the_hub_window) {
	W w;
	CHECK_EQ(w.m.start(), DCAPI2_OK);
	auto& alice = w.m.addUser(w.hub->id, "Alice", cid(1));
	CHECK(w.m.clickMenu(DCAPI2_MENU_HUB, "Hello: greet this hub", w.hub->id));
	CHECK_EQ(w.lastLocal(), std::string("Hello! Example Hub"));
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Hello: greet this user", w.hub->id, alice.id));
	CHECK_EQ(w.lastLocal(), std::string("Hello! Alice"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

int main(int argc, char** argv) { return runTests(argc, argv); }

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

/**
 * The example plugin of the DCAPI2 SDK. It shows the parts most plugins use:
 *
 *  - a chat command (/hello [name]) that answers in the window it was typed in;
 *  - an observer that counts the chat messages it sees (and writes them to a log tab when asked to);
 *  - menu items: in the Plugins menu (shows the count in a notification), in the menu of a hub window and in the
 *    menu of a user (both answer in the hub's window);
 *  - settings declared in info.xml, which the program shows on the plugin's settings page, and the event
 *    that tells the plugin one of them changed.
 *
 * Build it with the CMakeLists.txt next to this file, pack it with tools/dcext2-pack.py.
 */

#include <dcapi2.hpp>

#include <atomic>
#include <mutex>
#include <string>

using std::string, std::to_string;
using std::atomic, std::lock_guard, std::mutex;

namespace {

class Hello : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		api = &host;
		readSettings();

		// /hello [name]. Commands run on the interface thread; answer in the window the line was typed in.
		command = host.command("hello", "Say hello (give a name to greet someone)", [this](const dcapi2_command_ctx& ctx) {
			string name(dcapi2::view(ctx.args));
			string text = greeting() + (name.empty() ? string() : " " + name);
			api->chat_local(ctx.hub, text, DCAPI2_LOCAL_CLIENT);
		});
		if(!command)
			host.warning("another plugin already uses /hello");

		// Count what is said in public chat. Observers run on the plugin's own thread: nothing here blocks the hub.
		chat = host.observe<dcapi2_chat_event>(DCAPI2_EV_CHAT_IN, [this](const dcapi2_chat_event& event) {
			++messages;
			if(logChat && logView)
				api->log_append(logView, DCAPI2_SEV_INFO, string(dcapi2::view(event.nick)) + ": " + string(dcapi2::view(event.text)));
		});

		// The user changed a setting on the plugin's page: read them again. (A callback that is not typed is also told when
		// events were lost, with DCAPI2_EV_DROPPED: it looks at which event it was called for.)
		configChanged = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED)
				readSettings();
		});

		// Items in the menus. The daemon has no interface and no menus: the calls fail and the plugin carries on.
		menu = host.menu_add(DCAPI2_MENU_PLUGINS, "Hello: how much was said?", [this](const dcapi2_menu_ctx&) {
			api->notify("Chat count", to_string(messages.load()) + " chat messages seen since the plugin started");
		});
		// In a hub window's menu the context names the hub; in a user's menu it names the user and the hub as well.
		hubMenu = host.menu_add(DCAPI2_MENU_HUB, "Hello: greet this hub", [this](const dcapi2_menu_ctx& ctx) {
			const auto hub = api->hub(ctx.hub);
			api->chat_local(ctx.hub, greeting() + " " + (hub ? hub->name : string("hub")), DCAPI2_LOCAL_CLIENT);
		});
		userMenu = host.menu_add(DCAPI2_MENU_USER, "Hello: greet this user", [this](const dcapi2_menu_ctx& ctx) {
			const auto user = api->user(ctx.user);
			if(user)
				api->chat_local(ctx.hub, greeting() + " " + user->nick, DCAPI2_LOCAL_CLIENT);
		});

		// A tab of its own for the plugin's log. A tab can be opened only once the plugin runs, and the interface may
		// not be up yet: the host tells every plugin when it is (at once, when the plugin starts later).
		ready = host.observe(DCAPI2_EV_UI_READY, [this](int32_t event, const void*) {
			if(event != DCAPI2_EV_UI_READY || logView)
				return;
			logView = api->log_open("Hello");
			if(logView)
				api->log_append(logView, DCAPI2_SEV_INFO, "Hello is running. Chat messages are listed here when \"Log chat messages\" is on.");
		});

		host.info("started");
		return DCAPI2_OK;
	}

	void stop() override {
		// The host takes subscriptions, commands, menu items and logs away on its own; releasing them here, in the
		// order they are wanted gone, only makes the intent plain.
		chat.reset();
		configChanged.reset();
		ready.reset();
		command.reset();
		menu.reset();
		hubMenu.reset();
		userMenu.reset();
		logView.reset();
	}

private:
	void readSettings() {
		auto text = api->get_string("greeting").value_or("Hello!");
		{
			lock_guard<mutex> lock(mtx);
			greetingText = std::move(text);
		}
		logChat = api->get_bool("log_chat").value_or(false);
	}

	string greeting() {
		lock_guard<mutex> lock(mtx);
		return greetingText;
	}

	dcapi2::Host* api = nullptr;   // the host, for the callbacks, which run after start() has returned
	mutex mtx;                     // the greeting is read on the interface thread and written on the dispatcher thread
	string greetingText;
	atomic<bool> logChat { false };
	atomic<uint64_t> messages { 0 };

	dcapi2::Command command;
	dcapi2::Subscription chat, configChanged, ready;
	dcapi2::MenuItem menu, hubMenu, userMenu;
	dcapi2::LogView logView;
};

}

// The UUID is this plugin's identity: it must be the one in info.xml, and a plugin of your own needs a new one.
DCAPI2_PLUGIN(Hello, "{3f5c1b78-6a2e-4d49-9a1f-8c2b7e5d0a14}", "Hello", "1.0.0",
	DCAPI2_CAP_CHAT_READ | DCAPI2_CAP_CHAT_WRITE | DCAPI2_CAP_HUB_READ | DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY,
	0)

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

namespace {

class Hello : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		host_ = &host;
		readSettings();

		// /hello [name]. Commands run on the interface thread; answer in the window the line was typed in.
		command_ = host.command("hello", "Say hello (give a name to greet someone)", [this](const dcapi2_command_ctx& ctx) {
			std::string name(dcapi2::view(ctx.args));
			std::string text = greeting() + (name.empty() ? std::string() : " " + name);
			host_->chat_local(ctx.hub, text, DCAPI2_LOCAL_CLIENT);
		});
		if(!command_)
			host.warning("another plugin already uses /hello");

		// Count what is said in public chat. Observers run on the plugin's own thread: nothing here blocks the hub.
		chat_ = host.observe<dcapi2_chat_event>(DCAPI2_EV_CHAT_IN, [this](const dcapi2_chat_event& event) {
			++messages_;
			if(logChat_ && log_)
				host_->log_append(log_, DCAPI2_SEV_INFO, std::string(dcapi2::view(event.nick)) + ": " + std::string(dcapi2::view(event.text)));
		});

		// The user changed a setting on the plugin's page: read them again. (A callback that is not typed is also told when
		// events were lost, with DCAPI2_EV_DROPPED: it looks at which event it was called for.)
		config_ = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED)
				readSettings();
		});

		// Items in the menus. The daemon has no interface and no menus: the calls fail and the plugin carries on.
		menu_ = host.menu_add(DCAPI2_MENU_PLUGINS, "Hello: how much was said?", [this](const dcapi2_menu_ctx&) {
			host_->notify("Chat count", std::to_string(messages_.load()) + " chat messages seen since the plugin started");
		});
		// In a hub window's menu the context names the hub; in a user's menu it names the user and the hub as well.
		hubMenu_ = host.menu_add(DCAPI2_MENU_HUB, "Hello: greet this hub", [this](const dcapi2_menu_ctx& ctx) {
			const auto hub = host_->hub(ctx.hub);
			host_->chat_local(ctx.hub, greeting() + " " + (hub ? hub->name : std::string("hub")), DCAPI2_LOCAL_CLIENT);
		});
		userMenu_ = host.menu_add(DCAPI2_MENU_USER, "Hello: greet this user", [this](const dcapi2_menu_ctx& ctx) {
			const auto user = host_->user(ctx.user);
			if(user)
				host_->chat_local(ctx.hub, greeting() + " " + user->nick, DCAPI2_LOCAL_CLIENT);
		});

		// A tab of its own for the plugin's log. A tab can be opened only once the plugin runs, and the interface may
		// not be up yet: the host tells every plugin when it is (at once, when the plugin starts later).
		ready_ = host.observe(DCAPI2_EV_UI_READY, [this](int32_t event, const void*) {
			if(event != DCAPI2_EV_UI_READY || log_)
				return;
			log_ = host_->log_open("Hello");
			if(log_)
				host_->log_append(log_, DCAPI2_SEV_INFO, "Hello is running. Chat messages are listed here when \"Log chat messages\" is on.");
		});

		host.info("started");
		return DCAPI2_OK;
	}

	void stop() override {
		// The host takes subscriptions, commands, menu items and logs away on its own; releasing them here, in the
		// order they are wanted gone, only makes the intent plain.
		chat_.reset();
		config_.reset();
		ready_.reset();
		command_.reset();
		menu_.reset();
		hubMenu_.reset();
		userMenu_.reset();
		log_.reset();
	}

private:
	void readSettings() {
		auto text = host_->get_string("greeting").value_or("Hello!");
		{
			std::lock_guard<std::mutex> lock(mutex_);
			greeting_ = std::move(text);
		}
		logChat_ = host_->get_bool("log_chat").value_or(false);
	}

	std::string greeting() {
		std::lock_guard<std::mutex> lock(mutex_);
		return greeting_;
	}

	dcapi2::Host* host_ = nullptr;
	std::mutex mutex_;                     // the greeting is read on the interface thread and written on the dispatcher thread
	std::string greeting_;
	std::atomic<bool> logChat_ { false };
	std::atomic<uint64_t> messages_ { 0 };

	dcapi2::Command command_;
	dcapi2::Subscription chat_, config_, ready_;
	dcapi2::MenuItem menu_, hubMenu_, userMenu_;
	dcapi2::LogView log_;
};

}

// The UUID is this plugin's identity: it must be the one in info.xml, and a plugin of your own needs a new one.
DCAPI2_PLUGIN(Hello, "{3f5c1b78-6a2e-4d49-9a1f-8c2b7e5d0a14}", "Hello", "1.0.0",
	DCAPI2_CAP_CHAT_READ | DCAPI2_CAP_CHAT_WRITE | DCAPI2_CAP_HUB_READ | DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY,
	0)

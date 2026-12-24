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
 * DCAPI2 Workbench: every part of the plugin API at the end of a command, for people who write plugins.
 *
 *     /api help                 the verbs
 *     /api hubs                 hub_list and hub_info, one line a hub
 *     /api watch chat net.hub   observe those events for a while and write each to the Workbench tab
 *     /api intercept chat.in consume
 *     /api cfg set test string hello
 *     /api selftest             about 80 checks that the host answers as the header says it does
 *
 * Each verb is one call of the host table (or a few), and the answer says what the host returned, by the name the header gives
 * it. Nothing is guessed: an ID is a number from an earlier answer, "." is the hub or user of the window, @nick is somebody
 * the plugin saw come online.
 *
 * Threads, as the API has them: commands and menu items run on the interface thread, observers and HTTP answers on the plugin's
 * dispatcher thread, interceptors on whichever thread made the event. An interceptor touches nothing but its own rule (an
 * immutable copy), an atomic count and a short queue of lines, which the dispatcher writes to the tab once a second; it never
 * calls the host. No lock of the plugin's is held while a subscription, command, menu item or tab is given back: the host waits
 * for a callback that is running then, and that callback may want the lock. Nothing that sends is called from start().
 *
 * Watches and interceptors end by themselves (watch_minutes, intercept_minutes), and the Plugins menu has an item that ends them
 * all, so an interceptor that drops what you type cannot keep you from typing for long.
 */

#include <dcapi2.hpp>

#include "plugin_support.hpp"
#include "plugin_util.hpp"
#include "wb_core.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
# ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
# endif
# ifndef NOMINMAX
#  define NOMINMAX
# endif
# include <windows.h>
#endif

namespace {

using std::string, std::string_view, std::to_string;
using std::deque, std::map, std::pair, std::vector;
using std::shared_ptr, std::unique_ptr;
using std::atomic, std::lock_guard, std::memory_order_relaxed, std::mutex;
using std::min, std::max;
namespace this_thread = std::this_thread;
using dcapi2::str, dcapi2::bytes, dcapi2::view;
using dcx::clean, dcx::to_lower, dcx::iequals, dcx::share;
using wb::Args, wb::status_code, wb::status_text, wb::parse_number, wb::parse_in_range;

constexpr const char kUuid[] = "{4fde428b-697f-4ba4-bea6-a075181c6c3b}";
constexpr const char* kTabTitle = "DCAPI2 Workbench";
constexpr uint64_t kCaps = DCAPI2_CAP_CHAT_READ | DCAPI2_CAP_CHAT_WRITE | DCAPI2_CAP_CHAT_INTERCEPT | DCAPI2_CAP_NET_TAP |
	DCAPI2_CAP_NET_INTERCEPT | DCAPI2_CAP_NET_UDP_SEND | DCAPI2_CAP_HUB_READ | DCAPI2_CAP_HUB_CONTROL | DCAPI2_CAP_QUEUE_READ |
	DCAPI2_CAP_QUEUE_WRITE | DCAPI2_CAP_HTTP | DCAPI2_CAP_CORE_STATS | DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY |
	DCAPI2_CAP_UI_NATIVE;

constexpr size_t kMaxTestCommands = 4;
constexpr size_t kMaxTestMenus = 8;
constexpr size_t kMaxTabs = 4;
constexpr size_t kMaxRequests = 4;
constexpr int kMaxPosts = 4;
constexpr size_t kMaxPeople = 10000;
constexpr size_t kMaxPeers = 32;
constexpr size_t kMaxSeen = 200;                         // interceptor lines waiting for the dispatcher
constexpr size_t kMaxReplace = 4096;
constexpr size_t kMaxAnswer = 8000;                      // what is written in the chat window at once

// A root hash the self-test uses in calls that are refused before it is looked at.
constexpr const char* kSomeTth = "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ";

struct Settings {
	uint32_t watchMinutes = 10;
	uint32_t interceptMinutes = 2;
	uint32_t linesPerSecond = 50;
	uint32_t payload = 256;
	bool echoLocal = true;
};

enum class Action { Pass, Consume, Replace, Mark };
struct Rule { int32_t event = 0; Action action = Action::Pass; string replacement; };

struct Watch {
	dcapi2::Subscription sub;
	shared_ptr<atomic<uint64_t>> count;
	uint64_t until = 0, span = 0;                        // host time (UTC seconds); until 0: set at the next tick
};
struct Hook {
	dcapi2::Subscription sub;
	shared_ptr<const Rule> rule;
	shared_ptr<atomic<uint64_t>> count;
	uint64_t until = 0, span = 0;
};
struct Person { dcapi2_id hub = 0; string nick; };
struct Request { string url, file; dcapi2_id hub = 0; };
struct Ctx { dcapi2_id hub = 0, user = 0; };

bool is_chat(int32_t e) { return e >= DCAPI2_EV_CHAT_IN && e <= DCAPI2_EV_PM_OUT; }
bool is_net(int32_t e) { return e >= DCAPI2_EV_NET_HUB_IN && e <= DCAPI2_EV_NET_UDP_OUT; }

const char* answer_name(int32_t answer) {
	return answer == DCAPI2_CONSUME ? "consume" : answer == DCAPI2_REPLACE ? "replace" : "pass";
}

string cap_names(uint64_t mask) {
	static const char* const names[] = { "chat.read", "chat.write", "chat.intercept", "net.tap", "net.tap.credentials", "net.intercept",
		"net.udp.send", "hub.read", "hub.control", "queue.read", "queue.write", "http", "core.stats", "ui.menu", "ui.view", "ui.notify",
		"ui.native" };
	string out;
	for(size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
		if(!(mask & (1ull << i))) continue;
		if(!out.empty()) out += ' ';
		out += names[i];
	}
	return out.empty() ? "(none)" : out;
}

// Callbacks for the self-test's subscriptions and registrations, which it gives back at once (or which the host refuses).
void noop_observer(dcapi2_session*, void*, int32_t, const void*) { }
int32_t noop_interceptor(dcapi2_session*, void*, int32_t, const void*, dcapi2_intercept_ctx*) { return DCAPI2_PASS; }
void noop_command(dcapi2_session*, void*, const dcapi2_command_ctx*) { }
void noop_menu(dcapi2_session*, void*, const dcapi2_menu_ctx*) { }
void noop_http(dcapi2_session*, void*, dcapi2_id, const dcapi2_http_result*) { }

/** The self-test's tally. */
struct Report {
	int passed = 0, failed = 0, skipped = 0;
	vector<string> lines, failures;

	void pass(const string& what) { ++passed; lines.push_back("pass  " + what); }
	void fail(const string& what, const string& why) {
		++failed;
		lines.push_back("FAIL  " + what + ": " + why);
		failures.push_back(what + ": " + why);
	}
	void skip(const string& what, const string& why) { ++skipped; lines.push_back("skip  " + what + ": " + why); }
	void check(const string& what, bool ok, const string& why) { if(ok) pass(what); else fail(what, why); }
	/** The host should have answered `want`. A capability that was not granted, or an interface that is not there, skips the check. */
	void status(const string& what, dcapi2_status got, dcapi2_status want) {
		if(got == want) pass(what + " -> " + status_code(want));
		else if(got == DCAPI2_E_DENIED && want != DCAPI2_E_DENIED) skip(what, "not granted");
		else if(got == DCAPI2_E_UNSUPPORTED && want != DCAPI2_E_UNSUPPORTED) skip(what, "this host has no interface");
		else fail(what, "answered " + status_code(got) + ", the header says " + status_code(want));
	}
};

class Workbench : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		api = &host;
		T = host.table();
		S = host.session();
		logTab.reset(new dcx::LogTab(host, kTabTitle));
		settings.set(readSettings());

		clock = host.observe<dcapi2_timer_event>(DCAPI2_EV_TIMER_SECOND, [this](const dcapi2_timer_event& t) { onSecond(t); });
		configSub = host.observe<dcapi2_config_event>(DCAPI2_EV_CONFIG_CHANGED, [this](const dcapi2_config_event&) { settings.set(readSettings()); });
		uiSub = host.observe<dcapi2_ui_event>(DCAPI2_EV_UI_READY, [this](const dcapi2_ui_event& e) {
			uiFlags.store(e.flags, memory_order_relaxed);
			uiKnown.store(true, memory_order_relaxed);
		});
		// Who is online, for @nick (hub.read; without it @nick knows nobody and the rest works).
		userOn = host.observe<dcapi2_user_info>(DCAPI2_EV_USER_ONLINE, [this](const dcapi2_user_info& u) { rememberUser(u); });
		userOff = host.observe<dcapi2_user_info>(DCAPI2_EV_USER_OFFLINE, [this](const dcapi2_user_info& u) { forgetUser(u.id); });
		hubOff = host.observe<dcapi2_hub_info>(DCAPI2_EV_HUB_OFFLINE, [this](const dcapi2_hub_info& h) { forgetHub(h.id); });

		dcapi2_status status = DCAPI2_OK;
		apiCommand = host.command("api", "DCAPI2 Workbench: /api help lists the verbs, each a call of the plugin API",
			[this](const dcapi2_command_ctx& c) { onCommand(c); }, &status);
		if(!apiCommand) {
			host.error("DCAPI2 Workbench: /api could not be registered (" + status_text(status) + "); another plugin may have it");
			return status;
		}
		menuSelftest = host.menu_add(DCAPI2_MENU_PLUGINS, "Workbench: run the self-test", [this](const dcapi2_menu_ctx&) { reply(Ctx{}, selftest(Args(""), Ctx{})); });
		menuQuiet = host.menu_add(DCAPI2_MENU_PLUGINS, "Workbench: stop watching and intercepting", [this](const dcapi2_menu_ctx&) { reply(Ctx{}, quiet()); });
		return DCAPI2_OK;
	}

	void stop() override {
		// What can call back is given back first, outside the lock; the tab last, as the callbacks write to it.
		map<int32_t, Hook> oldHooks;
		map<int32_t, Watch> oldWatches;
		map<string, dcapi2::Command> oldCommands;
		vector<pair<string, dcapi2::MenuItem>> oldMenus;
		map<int, dcapi2::LogView> oldTabs;
		{
			lock_guard<mutex> lock(mtx);
			oldHooks.swap(hooks);
			oldWatches.swap(watches);
			oldCommands.swap(testCommands);
			oldMenus.swap(testMenus);
			oldTabs.swap(tabs);
			requests.clear();          // (a plugin that stops has its requests canceled without a call)
		}
		oldHooks.clear();
		oldWatches.clear();
		oldCommands.clear();
		oldMenus.clear();
		oldTabs.clear();
		apiCommand.reset();
		menuSelftest.reset();
		menuQuiet.reset();
		clock.reset();
		configSub.reset();
		uiSub.reset();
		userOn.reset();
		userOff.reset();
		hubOff.reset();
		if(logTab) logTab->close();
	}

private:
	using Handler = string (Workbench::*)(const Args&, const Ctx&);
	struct Verb { const char* name; Handler fn; const char* usage; const char* help; };

	static const vector<Verb>& verbs() {
		static const vector<Verb> table = {
			{ "help", &Workbench::help, "help [verb]", "the verbs, or one of them" },
			{ "info", &Workbench::info, "info", "host_info, the extensions and what this plugin holds" },
			{ "caps", &Workbench::caps, "caps", "which capabilities were granted (each probed with a call that changes nothing)" },
			{ "running", &Workbench::running, "running <uuid>", "plugin_running" },
			{ "ext", &Workbench::ext, "ext <name> [version]", "extension" },
			{ "log", &Workbench::log, "log <debug|info|warning|error> <text>", "log: a line in the program's system log" },
			{ "watch", &Workbench::watch, "watch [<event or group> ...|off [...]]", "observe events and write them to the tab" },
			{ "intercept", &Workbench::intercept, "intercept [<event> <pass|consume|mark|replace <text>>|off [event]]", "intercept events" },
			{ "cmd", &Workbench::cmd, "cmd [add <name>|remove <name>]", "register_command and unregister_command" },
			{ "cfg", &Workbench::cfg, "cfg get <key> | set <key> <string|int|bool> <value> | remove <key>", "the plugin's settings" },
			{ "hubs", &Workbench::hubs, "hubs", "hub_list and hub_info" },
			{ "hub", &Workbench::hub, "hub <hub>", "hub_info (a hub: its number, its address, or . for this one)" },
			{ "user", &Workbench::user, "user <user>", "user_info (a user: a number, @nick, a CID, or . in a private chat)" },
			{ "users", &Workbench::users, "users [hub]", "the people this plugin saw come online" },
			{ "connect", &Workbench::connect, "connect <address>", "hub_connect" },
			{ "close", &Workbench::close, "close <hub>", "hub_close" },
			{ "raw", &Workbench::raw, "raw <hub> <line>", "hub_send_raw" },
			{ "emulate", &Workbench::emulate, "emulate <hub> <line>", "hub_emulate" },
			{ "say", &Workbench::say, "say <hub> <text>", "chat_send" },
			{ "me", &Workbench::me, "me <hub> <text>", "chat_send as /me" },
			{ "local", &Workbench::local, "local [client|status|system] <text>", "chat_local in this window" },
			{ "pm", &Workbench::pm, "pm <user> <text>", "pm_send" },
			{ "peer", &Workbench::peer, "peer <id>", "peer_info" },
			{ "peers", &Workbench::peers, "peers", "the connections seen while net.peer was watched or intercepted" },
			{ "peersend", &Workbench::peersend, "peersend <id> <line>", "peer_send" },
			{ "peerclose", &Workbench::peerclose, "peerclose <id> [graceless]", "peer_close" },
			{ "udp", &Workbench::udp, "udp <ip> <port> <text>", "udp_send (public addresses only)" },
			{ "queue", &Workbench::queue, "queue <target>", "queue_info" },
			{ "add", &Workbench::add, "add <tth> <size> <target>", "queue_add_file" },
			{ "addlist", &Workbench::addlist, "addlist <user>", "queue_add_list" },
			{ "remove", &Workbench::remove, "remove <target>", "queue_remove" },
			{ "priority", &Workbench::priority, "priority <0-5> <target>", "queue_set_priority" },
			{ "pause", &Workbench::pause, "pause <on|off> <target>", "queue_pause" },
			{ "stats", &Workbench::stats, "stats", "core_stats" },
			{ "get", &Workbench::get, "get [<url> [file <name>]]", "http_get (the hosts of the manifest), or the requests running" },
			{ "cancel", &Workbench::cancel, "cancel <request>", "http_cancel" },
			{ "notify", &Workbench::notify, "notify <text>", "notify" },
			{ "sound", &Workbench::sound, "sound [file]", "play_sound (chime.wav comes with the plugin)" },
			{ "menu", &Workbench::menu, "menu [add <plugins|hub|user> <label>|remove <label>]", "menu_add and menu_remove" },
			{ "tab", &Workbench::tab, "tab [open <title>|write <n> [info|warning|error] <text>|close <n>]", "log_open, log_append, log_close" },
			{ "native", &Workbench::native, "native", "the dcapi2.ui.win32 extension: main_window and post" },
			{ "selftest", &Workbench::selftest, "selftest", "check that the host answers as the header says" },
		};
		return table;
	}

	// ---- settings and the clock --------------------------------------------------------------------------

	Settings readSettings() const {
		Settings s;
		auto number = [this](const char* key, uint32_t lo, uint32_t hi, uint32_t fallback) {
			const auto value = api->get_int(key);
			return value && *value >= lo && *value <= hi ? static_cast<uint32_t>(*value) : fallback;
		};
		s.watchMinutes = number("watch_minutes", 1, 120, s.watchMinutes);
		s.interceptMinutes = number("intercept_minutes", 1, 60, s.interceptMinutes);
		s.linesPerSecond = number("lines_per_second", 1, 400, s.linesPerSecond);
		s.payload = number("payload", 16, 4096, s.payload);
		s.echoLocal = api->get_bool("echo_local").value_or(true);
		return s;
	}

	void onSecond(const dcapi2_timer_event& t) {
		if(!DCAPI2_HAS(&t, dcapi2_timer_event, utc)) return;
		nowUtc.store(t.utc, memory_order_relaxed);
		dispatcherThread.store(this_thread::get_id(), memory_order_relaxed);
		writeSeen();
		expire(t.utc);
	}

	/** Watches and interceptors whose time is up end; the subscriptions are given back outside the lock. */
	void expire(uint64_t now) {
		vector<dcapi2::Subscription> ended;
		vector<string> notes;
		{
			lock_guard<mutex> lock(mtx);
			for(auto it = watches.begin(); it != watches.end();) {
				auto& w = it->second;
				if(!w.until) w.until = now + w.span;
				if(now < w.until) { ++it; continue; }
				notes.push_back("The watch of " + wb::event_name(it->first) + " ended (" + to_string(w.count->load()) + " events).");
				ended.push_back(std::move(w.sub));
				it = watches.erase(it);
			}
			for(auto it = hooks.begin(); it != hooks.end();) {
				auto& h = it->second;
				if(!h.until) h.until = now + h.span;
				if(now < h.until) { ++it; continue; }
				notes.push_back("Intercepting " + wb::event_name(it->first) + " ended (" + to_string(h.count->load()) + " events).");
				ended.push_back(std::move(h.sub));
				it = hooks.erase(it);
			}
		}
		ended.clear();
		for(const auto& n: notes) logTab->line(DCAPI2_SEV_INFO, n);
	}

	// ---- what is watched and intercepted ------------------------------------------------------------------

	void onWatched(int32_t event, const void* payload) {
		if((event == DCAPI2_EV_NET_PEER_IN || event == DCAPI2_EV_NET_PEER_OUT) && payload) {
			const auto& e = *static_cast<const dcapi2_net_event*>(payload);
			if(DCAPI2_HAS(&e, dcapi2_net_event, peer) && e.peer) rememberPeer(e.peer);
		}
		const auto s = settings.get();
		if(!gate.allow(s->linesPerSecond)) return;
		logTab->line(DCAPI2_SEV_INFO, wb::describe(event, payload, s->payload));
	}

	/** On the thread that made the event: the rule, the context, a line for later. No host call, no wait. */
	int32_t onIntercept(const Rule& rule, int32_t event, const void* payload, dcapi2_intercept_ctx* ctx) {
		int32_t answer = DCAPI2_PASS;
		const bool usable = ctx && payload;
		switch(rule.action) {
		case Action::Pass:
			break;
		case Action::Consume:
			if(event != DCAPI2_EV_CHAT_DECORATE) answer = DCAPI2_CONSUME;
			break;
		case Action::Replace:
			if(!usable) break;
			if(is_chat(event) && DCAPI2_HAS(ctx, dcapi2_intercept_ctx, set_text) && ctx->set_text) {
				if(ctx->set_text(ctx, str(rule.replacement)) == DCAPI2_OK) answer = DCAPI2_REPLACE;
			} else if(is_net(event) && DCAPI2_HAS(ctx, dcapi2_intercept_ctx, set_bytes) && ctx->set_bytes) {
				if(ctx->set_bytes(ctx, bytes(rule.replacement)) == DCAPI2_OK) answer = DCAPI2_REPLACE;
			}
			break;
		case Action::Mark:
			if(usable && event == DCAPI2_EV_CHAT_DECORATE && DCAPI2_HAS(ctx, dcapi2_intercept_ctx, style) && ctx->style) {
				const auto& d = *static_cast<const dcapi2_decorate_event*>(payload);
				if(DCAPI2_HAS(&d, dcapi2_decorate_event, text) && d.text.len > 0 && d.text.len <= UINT32_MAX) {
					const auto end = static_cast<uint32_t>(d.text.len);
					ctx->style(ctx, 0, end, DCAPI2_STYLE_BOLD, 0);
					ctx->style(ctx, 0, end, DCAPI2_STYLE_COLOR, 0xC0392B);
				}
			}
			break;
		}
		if(event == DCAPI2_EV_NET_PEER_IN || event == DCAPI2_EV_NET_PEER_OUT) {
			const auto* e = static_cast<const dcapi2_net_event*>(payload);
			if(e && DCAPI2_HAS(e, dcapi2_net_event, peer) && e->peer) rememberPeer(e->peer);
		}
		const auto s = settings.get();
		string line = "intercepted " + wb::describe(event, payload, s->payload) + " -> " + answer_name(answer);
		{
			lock_guard<mutex> lock(seenMutex);
			if(seen.size() < kMaxSeen) seen.push_back(std::move(line));
			else ++seenLost;
		}
		return answer;
	}

	/** Once a second, on the dispatcher: the interceptors' lines, then how many were held back. */
	void writeSeen() {
		deque<string> lines;
		uint64_t lost = 0;
		{
			lock_guard<mutex> lock(seenMutex);
			lines.swap(seen);
			lost = seenLost;
			seenLost = 0;
		}
		const auto s = settings.get();
		for(auto& l: lines) {
			if(gate.allow(s->linesPerSecond)) logTab->line(DCAPI2_SEV_INFO, l);
		}
		const uint64_t held = gate.take_held() + lost;
		if(held) logTab->line(DCAPI2_SEV_WARNING, to_string(held) + " lines were not written (more than lines_per_second, or too many at once).");
	}

	// ---- people and connections, for @nick and /api peers ----------------------------------------------------

	void rememberUser(const dcapi2_user_info& u) {
		if(!DCAPI2_HAS(&u, dcapi2_user_info, nick)) return;
		const auto nick = view(u.nick);
		if(nick.empty() || nick.size() > 128) return;
		lock_guard<mutex> lock(peopleMutex);
		if(people.size() >= kMaxPeople && !people.count(u.id)) return;
		people[u.id] = Person { u.hub, string(nick) };
	}
	void forgetUser(dcapi2_id id) {
		lock_guard<mutex> lock(peopleMutex);
		people.erase(id);
	}
	void forgetHub(dcapi2_id hub) {
		lock_guard<mutex> lock(peopleMutex);
		for(auto it = people.begin(); it != people.end();) it = it->second.hub == hub ? people.erase(it) : std::next(it);
	}
	void rememberPeer(dcapi2_id id) {
		lock_guard<mutex> lock(peopleMutex);
		if(std::find(recentPeers.begin(), recentPeers.end(), id) != recentPeers.end()) return;
		recentPeers.push_back(id);
		if(recentPeers.size() > kMaxPeers) recentPeers.pop_front();
	}

	// ---- commands ---------------------------------------------------------------------------------------------

	void onCommand(const dcapi2_command_ctx& c) {
		const string line(view(c.args));                 // (the context is valid while the call lasts; the words point into this)
		const Ctx ctx { c.hub, c.user };
		logTab->line(DCAPI2_SEV_INFO, "> /api " + line);
		const Args args(line);
		if(args.empty()) { reply(ctx, help(args, ctx)); return; }
		const string verb = to_lower(args[0]);
		for(const auto& v: verbs()) {
			if(verb == v.name) { reply(ctx, (this->*v.fn)(args, ctx)); return; }
		}
		reply(ctx, "No verb \"" + clean(args[0], 32) + "\". /api help lists them.");
	}

	/** The answer goes to the tab and, if wanted, to the window the command was typed in; where neither can be had (no ui.view
	 and no chat.write, or the daemon), to the program's system log, which needs no capability. */
	void reply(const Ctx& ctx, const string& text) {
		for(const auto line: dcx::split(text, '\n')) logTab->line(DCAPI2_SEV_INFO, line);
		bool shown = logTab->is_open();
		if(ctx.hub && settings.get()->echoLocal) {
			if(T->chat_local(S, ctx.hub, str(clean(text, kMaxAnswer, false)), DCAPI2_LOCAL_CLIENT) == DCAPI2_OK) shown = true;
		}
		if(!shown) api->log(DCAPI2_LOG_INFO, clean(text, 4000, false));
	}

	string usage(const char* name) const {
		for(const auto& v: verbs()) if(string_view(name) == v.name) return string("Usage: /api ") + v.usage;
		return "Usage: /api help";
	}

	static string said(const char* call, dcapi2_status status) { return string(call) + ": " + status_text(status); }

	// ---- reading what was typed ----------------------------------------------------------------------------

	bool hubOf(string_view word, const Ctx& ctx, dcapi2_id& out, string& why) const {
		if(word == ".") {
			if(!ctx.hub) { why = "There is no hub here: type it in a hub window, or give the hub's number (/api hubs)."; return false; }
			out = ctx.hub;
			return true;
		}
		uint64_t n = 0;
		if(parse_number(word, n) && n) { out = n; return true; }
		if(word.find("://") != string_view::npos) {
			dcapi2_id id = 0;
			const auto st = T->hub_find(S, str(word), &id);
			if(st != DCAPI2_OK) { why = said("hub_find", st); return false; }
			out = id;
			return true;
		}
		why = "\"" + clean(word, 64) + "\" is not a hub: give its number (/api hubs), its address, or . for this one.";
		return false;
	}

	bool userOf(string_view word, const Ctx& ctx, dcapi2_id& out, string& why) const {
		if(word == ".") {
			if(!ctx.user) { why = "There is no user here: type it in a private chat, or give the user's number, @nick or CID."; return false; }
			out = ctx.user;
			return true;
		}
		uint64_t n = 0;
		if(parse_number(word, n) && n) { out = n; return true; }
		if(word.size() > 1 && word.front() == '@') {
			const auto nick = word.substr(1);
			dcapi2_id found = 0;
			lock_guard<mutex> lock(peopleMutex);
			for(const auto& p: people) {
				if(!iequals(p.second.nick, nick)) continue;
				if(!found || p.second.hub == ctx.hub) found = p.first;      // this hub's first
			}
			if(!found) { why = "Nobody called " + clean(nick, 64) + " was seen coming online (/api users)."; return false; }
			out = found;
			return true;
		}
		if(dcx::is_base32_id(word)) {
			string url;
			if(ctx.hub) if(const auto h = api->hub(ctx.hub)) url = h->url;
			dcapi2_id id = 0;
			const auto st = T->user_find(S, str(word), str(url), &id);
			if(st != DCAPI2_OK) { why = said("user_find", st); return false; }
			out = id;
			return true;
		}
		why = "\"" + clean(word, 64) + "\" is not a user: give a number, @nick, a CID, or . in a private chat.";
		return false;
	}

	/** A record the host packs into the caller's buffer (hub_info, user_info, peer_info, queue_info): asked for its size, then
	 filled. The buffer is 8-byte aligned and never smaller than the struct, so its fields can be read whatever the host says. */
	template<class Fill> static dcapi2_status packed(Fill fill, size_t minimum, vector<uint64_t>& buffer) {
		size_t needed = 0;
		auto st = fill(nullptr, 0, &needed);
		for(int attempt = 0; attempt < 3 && st == DCAPI2_E_BUFFER; ++attempt) {
			if(needed > (1u << 20)) return DCAPI2_E_LIMIT;
			buffer.assign((max(needed, minimum) + 7) / 8, 0);
			st = fill(buffer.data(), buffer.size() * 8, &needed);
		}
		if(st == DCAPI2_OK && buffer.size() * 8 < minimum) return DCAPI2_E_FAIL;     // "OK" without a buffer: not a record
		return st;
	}
	string hubLine(dcapi2_id id) const {
		vector<uint64_t> b;
		const auto st = packed([&](void* p, size_t cap, size_t* n) { return T->hub_info(S, id, p, cap, n); }, sizeof(dcapi2_hub_info), b);
		return st ? "hub " + to_string(id) + ": " + said("hub_info", st) : wb::describe_hub(*reinterpret_cast<const dcapi2_hub_info*>(b.data()));
	}
	string userLine(dcapi2_id id) const {
		vector<uint64_t> b;
		const auto st = packed([&](void* p, size_t cap, size_t* n) { return T->user_info(S, id, p, cap, n); }, sizeof(dcapi2_user_info), b);
		return st ? "user " + to_string(id) + ": " + said("user_info", st) : wb::describe_user(*reinterpret_cast<const dcapi2_user_info*>(b.data()));
	}
	string peerLine(dcapi2_id id) const {
		vector<uint64_t> b;
		const auto st = packed([&](void* p, size_t cap, size_t* n) { return T->peer_info(S, id, p, cap, n); }, sizeof(dcapi2_peer_info), b);
		return st ? "peer " + to_string(id) + ": " + said("peer_info", st) : wb::describe_peer(*reinterpret_cast<const dcapi2_peer_info*>(b.data()));
	}

	// ---- the verbs: general -------------------------------------------------------------------------------

	string help(const Args& a, const Ctx&) {
		if(a.size() > 1) {
			const string verb = to_lower(a[1]);
			for(const auto& v: verbs()) if(verb == v.name) return string("/api ") + v.usage + ": " + v.help + ".";
			return "No verb \"" + clean(a[1], 32) + "\".";
		}
		string out = "DCAPI2 Workbench: each verb calls the plugin API and says what the host answered.";
		for(const auto& v: verbs()) out += string("\n/api ") + v.usage + ": " + v.help;
		out += "\nEvents: " + eventList(false) + ". Interceptable: " + eventList(true) + ".";
		return out;
	}

	string info(const Args&, const Ctx&) {
		dcapi2_host_info h {};
		h.size = sizeof(h);
		const auto st = T->host_info(S, &h);
		if(st) return said("host_info", st);
		string out = "Host: " + clean(view(h.host_name), 64) + " " + clean(view(h.host_version), 64) + " on " + clean(view(h.platform), 32) +
			", locale " + clean(view(h.locale), 32) + ", DCAPI2 " + to_string(h.api_major) + "." + to_string(h.api_minor) +
			" (this plugin was built with " + to_string(DCAPI2_MAJOR) + "." + to_string(DCAPI2_MINOR) + ").";
		out += "\nIts function table: " + to_string(T->size) + " bytes (this plugin knows " + to_string(sizeof(dcapi2_host)) + ").";
		out += (h.flags & DCAPI2_HOSTF_DAEMON) ? string("\nNo interface (the daemon).") : string("\nAn interface");
		if(!(h.flags & DCAPI2_HOSTF_DAEMON)) {
			if(!uiKnown.load(memory_order_relaxed)) out += ", not ready yet.";
			else {
				const auto f = uiFlags.load(memory_order_relaxed);
				out += string(", ready; native: ") + ((f & DCAPI2_UIF_WIN32) ? "win32 " : "") + ((f & DCAPI2_UIF_QT6) ? "qt6 " : "") +
					((f & (DCAPI2_UIF_WIN32 | DCAPI2_UIF_QT6)) ? "" : "none ");
				out.pop_back();
				out += ".";
			}
		}
		out += string("\nExtensions: dcapi2.ui ") + (api->ui() ? "offered" : "not offered") + ", dcapi2.ui.win32 " +
			(api->extension<dcapi2_ui_win32>(DCAPI2_EXT_UI_WIN32) ? "offered" : "not offered") + ".";
		out += "\nInstall folder: " + clean(view(h.install_dir), 300) + "\nData folder: " + clean(view(h.data_dir), 300);
		size_t w = 0, i = 0, c = 0, m = 0, t = 0, r = 0;
		{
			lock_guard<mutex> lock(mtx);
			w = watches.size(); i = hooks.size(); c = testCommands.size(); m = testMenus.size(); t = tabs.size(); r = requests.size();
		}
		out += "\nThis plugin: " + to_string(w) + " watches, " + to_string(i) + " interceptors, " + to_string(c) + " test commands, " +
			to_string(m) + " test menu items, " + to_string(t) + " tabs of its own, " + to_string(r) + " requests running.";
		return out;
	}

	/** One call each that changes nothing: a refusal for the argument (E_ARG, E_STALE, E_NOTFOUND) means the capability was granted. */
	string caps(const Args&, const Ctx&) {
		string out = "Asked for: " + cap_names(kCaps) + ".";
		auto line = [&out](const char* name, dcapi2_status st) {
			out += string("\n") + name + ": ";
			if(st == DCAPI2_E_DENIED) out += "not granted";
			else if(st == DCAPI2_E_UNSUPPORTED) out += "granted, but this host has no interface for it";
			else out += "granted (the probe was answered " + status_code(st) + ")";
		};
		dcapi2_id id = 0;
		size_t n = 0;
		auto st = T->observe(S, DCAPI2_EV_CHAT_IN, nullptr, &noop_observer, nullptr, &id);
		if(st == DCAPI2_OK) T->unsubscribe(S, id);
		line("chat.read", st);
		line("chat.write", T->chat_send(S, 0, str("x"), 2));                       // reserved flag bit: refused, nothing sent
		id = 0;
		st = T->intercept(S, DCAPI2_EV_CHAT_DECORATE, &noop_interceptor, nullptr, &id);
		if(st == DCAPI2_OK) T->unsubscribe(S, id);
		line("chat.intercept", st);
		line("net.tap", T->peer_info(S, 0, nullptr, 0, &n));
		out += "\nnet.tap.credentials: not asked for (this plugin never sees passwords on the wire)";
		line("net.intercept", T->peer_close(S, 0, 0));
		line("net.udp.send", T->udp_send(S, str(""), 0, dcapi2_bytes { nullptr, 0 }));
		line("hub.read", T->hub_list(S, nullptr, 0, &n));
		line("hub.control", T->hub_close(S, 0));
		line("queue.read", T->queue_info(S, str("wb-probe/none"), nullptr, 0, &n));
		line("queue.write", T->queue_remove(S, str("wb-probe/none")));
		line("http", T->http_cancel(S, 0));
		dcapi2_core_stats cs {};
		cs.size = sizeof(cs);
		line("core.stats", T->core_stats(S, &cs));
		if(const auto* ui = api->ui()) {
			line("ui.menu", ui->menu_add(S, nullptr, &id));
			line("ui.view", ui->log_append(S, 0, DCAPI2_SEV_INFO, str("")));
			line("ui.notify", ui->play_sound(S, str("")));
		} else {
			out += "\nui.menu, ui.view, ui.notify: no dcapi2.ui table (no interface, or none of the three granted)";
		}
		out += string("\nui.native: ") + (api->extension<dcapi2_ui_win32>(DCAPI2_EXT_UI_WIN32) ? "granted" :
			"no dcapi2.ui.win32 table (not granted, or not the Windows interface)");
		return out;
	}

	string running(const Args& a, const Ctx&) {
		if(a.size() < 2) return usage("running");
		int32_t on = 0;
		const auto st = T->plugin_running(S, str(a[1]), &on);
		if(st) return said("plugin_running", st);
		return clean(a[1], 64) + (on ? " is running." : " is not running.");
	}

	string ext(const Args& a, const Ctx&) {
		if(a.size() < 2) return usage("ext");
		const string name(a[1]);
		if(name.size() > 64) return "That is not the name of an extension (at most 64 characters).";
		uint64_t version = 1;
		if(a.size() > 2 && !parse_in_range(a[2], 0, UINT32_MAX, version)) return "The version is a number.";
		const void* table = T->extension(S, name.c_str(), static_cast<uint32_t>(version));
		string out = "extension(\"" + clean(name, 64) + "\", " + to_string(version) + "): " + (table ? "offered" : "not offered (NULL)");
		// The layout of a table is known only for the extensions of the header.
		if(table && name == DCAPI2_EXT_UI) {
			const auto* t = static_cast<const dcapi2_ui*>(table);
			out += ", " + to_string(t->size) + " bytes, version " + to_string(t->version);
		} else if(table && name == DCAPI2_EXT_UI_WIN32) {
			const auto* t = static_cast<const dcapi2_ui_win32*>(table);
			out += ", " + to_string(t->size) + " bytes, version " + to_string(t->version);
		}
		return out + ".";
	}

	string log(const Args& a, const Ctx&) {
		if(a.size() < 3) return usage("log");
		const string level = to_lower(a[1]);
		int32_t l = 0;
		if(level == "debug") l = DCAPI2_LOG_DEBUG;
		else if(level == "info") l = DCAPI2_LOG_INFO;
		else if(level == "warning") l = DCAPI2_LOG_WARNING;
		else if(level == "error") l = DCAPI2_LOG_ERROR;
		else return usage("log");
		api->log(l, a.rest(2));
		return "Given to log (which answers nothing; past 50 lines a second, or text that is not plain UTF-8, the host drops the line).";
	}

	// ---- the verbs: events -----------------------------------------------------------------------------

	static string eventList(bool intercept) {
		string out;
		for(const auto& e: wb::kEvents) {
			if(!(intercept ? e.intercept : e.observe)) continue;
			if(!out.empty()) out += ' ';
			out += e.name;
		}
		return out + (intercept ? "; groups: chat pm net net.hub net.peer net.udp all" : "; groups: chat pm net net.hub hub user queue timer all");
	}

	string watch(const Args& a, const Ctx&) {
		if(a.size() == 1) return watchList();
		if(iequals(a[1], "off")) return unwatch(a);
		vector<int32_t> events;
		for(size_t i = 1; i < a.size(); ++i) {
			const auto found = wb::match_events(a[i], false);
			if(found.empty()) return "\"" + clean(a[i], 32) + "\" names no event that can be watched. Events: " + eventList(false) + ".";
			for(const auto e: found) if(std::find(events.begin(), events.end(), e) == events.end()) events.push_back(e);
		}
		const auto s = settings.get();
		dcapi2_observe_opts opts {};
		opts.size = sizeof(opts);
		opts.max_payload = s->payload;
		vector<string> started, failed, already;
		for(const auto event: events) {
			const string name = wb::event_name(event);
			{
				lock_guard<mutex> lock(mtx);
				if(watches.count(event)) { already.push_back(name); continue; }
			}
			auto count = share<atomic<uint64_t>>(uint64_t(0));
			dcapi2_status st = DCAPI2_OK;
			auto sub = api->observe(event, [this, count](int32_t received, const void* payload) {
				count->fetch_add(1, memory_order_relaxed);
				onWatched(received, payload);
			}, &opts, &st);
			if(!sub) { failed.push_back(name + " (" + status_code(st) + ")"); continue; }
			Watch w;
			w.sub = std::move(sub);
			w.count = count;
			w.span = uint64_t(s->watchMinutes) * 60;
			const auto now = nowUtc.load(memory_order_relaxed);
			w.until = now ? now + w.span : 0;
			dcapi2::Subscription replaced;                  // (given back after the lock, should there be one)
			{
				lock_guard<mutex> lock(mtx);
				auto& slot = watches[event];
				replaced = std::move(slot.sub);
				slot = std::move(w);
			}
			started.push_back(name);
		}
		string out;
		if(!started.empty()) out += "Watching " + join(started) + " for " + to_string(s->watchMinutes) + " minutes; what comes is written to the " + kTabTitle + " tab.";
		if(!already.empty()) out += string(out.empty() ? "" : "\n") + "Watched already: " + join(already) + ".";
		if(!failed.empty()) out += string(out.empty() ? "" : "\n") + "observe refused: " + join(failed) + ".";
		return out;
	}

	string unwatch(const Args& a) {
		vector<int32_t> events;
		for(size_t i = 2; i < a.size(); ++i) {
			const auto found = wb::match_events(a[i], false);
			if(found.empty()) return "\"" + clean(a[i], 32) + "\" names no event.";
			events.insert(events.end(), found.begin(), found.end());
		}
		vector<pair<string, dcapi2::Subscription>> ended;
		{
			lock_guard<mutex> lock(mtx);
			for(auto it = watches.begin(); it != watches.end();) {
				if(events.empty() || std::find(events.begin(), events.end(), it->first) != events.end()) {
					ended.emplace_back(wb::event_name(it->first), std::move(it->second.sub));
					it = watches.erase(it);
				} else ++it;
			}
		}
		if(ended.empty()) return "Nothing of that is watched.";
		vector<string> parts;
		for(auto& e: ended) parts.push_back(e.first + " (" + status_code(release(e.second)) + ")");
		return "Stopped watching: " + join(parts) + ".";
	}

	string watchList() {
		const uint64_t now = nowUtc.load(memory_order_relaxed);
		vector<string> parts;
		{
			lock_guard<mutex> lock(mtx);
			for(const auto& w: watches) parts.push_back(wb::event_name(w.first) + " (" + to_string(w.second.count->load()) + " events, " + left(w.second.until, now) + ")");
		}
		if(parts.empty()) return "Nothing is watched. /api watch <events>: " + eventList(false) + ".";
		return "Watching: " + join(parts) + ".";
	}

	static string left(uint64_t until, uint64_t now) {
		if(!until || !now) return "just begun";
		return until > now ? dcx::format_duration(until - now) + " left" : "ending";
	}

	string intercept(const Args& a, const Ctx&) {
		if(a.size() == 1) return hookList();
		if(iequals(a[1], "off")) return unhook(a);
		if(a.size() < 3) return usage("intercept");
		const auto events = wb::match_events(a[1], true);
		if(events.empty()) return "\"" + clean(a[1], 32) + "\" names no event that can be intercepted: " + eventList(true) + ".";
		Rule base;
		const string action = to_lower(a[2]);
		if(action == "pass") base.action = Action::Pass;
		else if(action == "consume") base.action = Action::Consume;
		else if(action == "mark") base.action = Action::Mark;
		else if(action == "replace") {
			base.action = Action::Replace;
			base.replacement = string(a.rest(3));
			if(base.replacement.empty()) return "replace needs the text to put in place.";
			if(base.replacement.size() > kMaxReplace) return "The text is too long (at most 4096 bytes).";
		} else {
			return usage("intercept");
		}
		for(const auto e: events) {
			const string name = wb::event_name(e);
			if(base.action == Action::Mark && e != DCAPI2_EV_CHAT_DECORATE) return "mark is for chat.decorate, which styles what is shown; " + name + " is not that.";
			if(e == DCAPI2_EV_CHAT_DECORATE && (base.action == Action::Consume || base.action == Action::Replace))
				return "chat.decorate only styles what is shown: the host ignores its answer. Use pass or mark.";
			if(base.action == Action::Replace && is_chat(e) && !dcx::valid_plugin_text(base.replacement))
				return "The text is not something the host takes (UTF-8 without control characters).";
			if(base.action == Action::Replace && is_net(e) && base.replacement.find_first_of("\r\n|") != string::npos)
				return "A protocol line is one line: no line break, and no | (NMDC's end of line).";
		}
		const auto s = settings.get();
		vector<string> started, failed;
		for(const auto event: events) {
			const string name = wb::event_name(event);
			auto rule = share<Rule>(base);
			rule->event = event;
			shared_ptr<const Rule> fixed = rule;
			auto count = share<atomic<uint64_t>>(uint64_t(0));
			dcapi2_status st = DCAPI2_OK;
			auto sub = api->intercept(event, [this, fixed, count](int32_t received, const void* payload, dcapi2_intercept_ctx* ctx) -> int32_t {
				count->fetch_add(1, memory_order_relaxed);
				return onIntercept(*fixed, received, payload, ctx);
			}, &st);
			if(!sub) { failed.push_back(name + " (" + status_code(st) + ")"); continue; }
			Hook h;
			h.sub = std::move(sub);
			h.rule = fixed;
			h.count = count;
			h.span = uint64_t(s->interceptMinutes) * 60;
			const auto now = nowUtc.load(memory_order_relaxed);
			h.until = now ? now + h.span : 0;
			dcapi2::Subscription replaced;                  // the earlier rule for the event, given back after the lock
			{
				lock_guard<mutex> lock(mtx);
				auto& slot = hooks[event];
				replaced = std::move(slot.sub);
				slot = std::move(h);
			}
			started.push_back(name);
		}
		string out;
		if(!started.empty()) out = "Intercepting " + join(started) + ": " + action + (base.action == Action::Replace ? " with \"" + clean(base.replacement, 64) + "\"" : "") +
			", for " + to_string(s->interceptMinutes) + " minutes. /api intercept off, or the Plugins menu, ends it.";
		if(!failed.empty()) out += string(out.empty() ? "" : "\n") + "intercept refused: " + join(failed) + ".";
		return out;
	}

	string unhook(const Args& a) {
		vector<int32_t> events;
		for(size_t i = 2; i < a.size(); ++i) {
			const auto found = wb::match_events(a[i], true);
			if(found.empty()) return "\"" + clean(a[i], 32) + "\" names no event that can be intercepted.";
			events.insert(events.end(), found.begin(), found.end());
		}
		vector<pair<string, dcapi2::Subscription>> ended;
		{
			lock_guard<mutex> lock(mtx);
			for(auto it = hooks.begin(); it != hooks.end();) {
				if(events.empty() || std::find(events.begin(), events.end(), it->first) != events.end()) {
					ended.emplace_back(wb::event_name(it->first), std::move(it->second.sub));
					it = hooks.erase(it);
				} else ++it;
			}
		}
		if(ended.empty()) return "Nothing of that is intercepted.";
		vector<string> parts;
		for(auto& e: ended) parts.push_back(e.first + " (" + status_code(release(e.second)) + ")");
		return "Stopped intercepting: " + join(parts) + ".";
	}

	string hookList() {
		static const char* const actions[] = { "pass", "consume", "replace", "mark" };
		const uint64_t now = nowUtc.load(memory_order_relaxed);
		vector<string> parts;
		{
			lock_guard<mutex> lock(mtx);
			for(const auto& h: hooks) parts.push_back(wb::event_name(h.first) + " " + actions[static_cast<int>(h.second.rule->action)] + " (" +
				to_string(h.second.count->load()) + " events, " + left(h.second.until, now) + ")");
		}
		if(parts.empty()) return "Nothing is intercepted. /api intercept <event> <pass|consume|mark|replace text>: " + eventList(true) + ".";
		return "Intercepting: " + join(parts) + ".";
	}

	/** Every watch and interceptor ends (the menu item, for when what you type is being dropped). */
	string quiet() {
		map<int32_t, Watch> w;
		map<int32_t, Hook> h;
		{
			lock_guard<mutex> lock(mtx);
			w.swap(watches);
			h.swap(hooks);
		}
		const size_t n = w.size() + h.size();
		h.clear();
		w.clear();
		return n ? "Every watch and interceptor ended (" + to_string(n) + ")." : "Nothing was watched or intercepted.";
	}

	dcapi2_status release(dcapi2::Subscription& sub) {
		if(!sub) return DCAPI2_OK;
		const auto st = T->unsubscribe(S, sub.id());
		sub.forget();                                    // (the host calls it no more: unsubscribe waited for a call that was running)
		return st;
	}

	static string join(const vector<string>& parts) {
		string out;
		for(const auto& p: parts) { if(!out.empty()) out += ", "; out += p; }
		return out;
	}

	// ---- the verbs: commands, settings -------------------------------------------------------------------

	string cmd(const Args& a, const Ctx&) {
		if(a.size() == 1) {
			vector<string> names;
			{
				lock_guard<mutex> lock(mtx);
				for(const auto& c: testCommands) names.push_back("/" + c.first);
			}
			return names.empty() ? "No test commands. /api cmd add <name> registers one." : "Test commands: " + join(names) + ".";
		}
		if(a.size() < 3) return usage("cmd");
		const string verb = to_lower(a[1]);
		const string name(a[2]);
		if(name.size() > 32) return "A command's name is at most 32 characters.";
		const string key = to_lower(name);
		if(verb == "add") {
			{
				lock_guard<mutex> lock(mtx);
				if(testCommands.size() >= kMaxTestCommands) return "At most 4 test commands.";
				if(testCommands.count(key)) return "/" + clean(key, 32) + " is registered already.";
			}
			dcapi2_status st = DCAPI2_OK;
			auto c = api->command(name, "A test command of the DCAPI2 Workbench: it writes what it was given to the Workbench tab",
				[this, key](const dcapi2_command_ctx& x) { onTestCommand(key, x); }, &st);
			if(!c) return "register_command(\"" + clean(name, 32) + "\"): " + status_text(st);
			{
				lock_guard<mutex> lock(mtx);
				testCommands.emplace(key, std::move(c));
			}
			return "register_command: ok. Type /" + clean(key, 32) + " with anything after it.";
		}
		if(verb == "remove") {
			dcapi2::Command c;
			{
				lock_guard<mutex> lock(mtx);
				const auto it = testCommands.find(key);
				if(it == testCommands.end()) return "No test command /" + clean(key, 32) + ".";
				c = std::move(it->second);
				testCommands.erase(it);
			}
			const auto st = T->unregister_command(S, c.id());
			c.forget();
			return said("unregister_command", st);
		}
		return usage("cmd");
	}

	void onTestCommand(const string& name, const dcapi2_command_ctx& x) {
		const string line = "/" + name + " was typed: hub " + to_string(x.hub) + ", user " + to_string(x.user) + ", name \"" +
			clean(view(x.name), 32) + "\", arguments \"" + clean(view(x.args), 500) + "\".";
		reply(Ctx { x.hub, x.user }, line);
	}

	string cfg(const Args& a, const Ctx&) {
		if(a.size() < 3) return usage("cfg");
		const string verb = to_lower(a[1]);
		const string key(a[2]);
		if(verb == "get") {
			size_t needed = 0;
			auto st = T->cfg_get_str(S, str(key), nullptr, 0, &needed);
			if(st == DCAPI2_E_BUFFER && needed > 0 && needed <= (64u << 10) + 1) {
				string value(needed, '\0');
				st = T->cfg_get_str(S, str(key), value.data(), value.size(), &needed);
				if(st == DCAPI2_OK) {
					value.resize(needed ? min(needed - 1, value.size()) : 0);
					return clean(key, 64) + " = \"" + clean(value, 2000) + "\" (string, " + to_string(value.size()) + " bytes)";
				}
			}
			if(st != DCAPI2_E_TYPE) return said("cfg_get_str", st);
			int64_t number = 0;
			st = T->cfg_get_i64(S, str(key), &number);
			if(st == DCAPI2_OK) return clean(key, 64) + " = " + to_string(number) + " (int)";
			int32_t flag = 0;
			st = T->cfg_get_bool(S, str(key), &flag);
			if(st == DCAPI2_OK) return clean(key, 64) + " = " + (flag ? "true" : "false") + " (bool)";
			return said("cfg_get_bool", st);
		}
		if(verb == "set") {
			if(a.size() < 4) return usage("cfg");
			const string type = to_lower(a[3]);
			const auto value = a.rest(4);
			if(type == "string") return said("cfg_set_str", T->cfg_set_str(S, str(key), str(value)));
			if(type == "int") {
				int64_t n = 0;
				if(!dcx::parse_i64(value, n)) return "Not a whole number.";
				return said("cfg_set_i64", T->cfg_set_i64(S, str(key), n));
			}
			if(type == "bool") {
				const string v = to_lower(value);
				if(v == "1" || v == "true" || v == "on" || v == "yes") return said("cfg_set_bool", T->cfg_set_bool(S, str(key), 1));
				if(v == "0" || v == "false" || v == "off" || v == "no") return said("cfg_set_bool", T->cfg_set_bool(S, str(key), 0));
				return "A bool is on or off (1, 0, true, false).";
			}
			return usage("cfg");
		}
		if(verb == "remove") return said("cfg_remove", T->cfg_remove(S, str(key)));
		return usage("cfg");
	}

	// ---- the verbs: hubs and users ---------------------------------------------------------------------

	string hubs(const Args&, const Ctx&) {
		size_t count = 0;
		auto st = T->hub_list(S, nullptr, 0, &count);
		if(st != DCAPI2_OK && st != DCAPI2_E_BUFFER) return said("hub_list", st);
		vector<dcapi2_id> ids(min<size_t>(count + 8, 1024));
		st = T->hub_list(S, ids.data(), ids.size(), &count);
		if(st != DCAPI2_OK && st != DCAPI2_E_BUFFER) return said("hub_list", st);
		ids.resize(min(count, ids.size()));            // (E_BUFFER: more came meanwhile; the first ones are filled in)
		if(ids.empty()) return "hub_list: no hubs.";
		string out = "hub_list: " + to_string(count) + (count == 1 ? " hub" : " hubs");
		size_t shown = 0;
		for(const auto id: ids) {
			if(++shown > 50) { out += "\n(and " + to_string(ids.size() - 50) + " more)"; break; }
			out += "\n" + hubLine(id);
		}
		return out;
	}

	string hub(const Args& a, const Ctx& ctx) {
		if(a.size() < 2) return usage("hub");
		dcapi2_id id = 0;
		string why;
		if(!hubOf(a[1], ctx, id, why)) return why;
		return hubLine(id);
	}

	string user(const Args& a, const Ctx& ctx) {
		if(a.size() < 2) return usage("user");
		dcapi2_id id = 0;
		string why;
		if(!userOf(a[1], ctx, id, why)) return why;
		return userLine(id);
	}

	string users(const Args& a, const Ctx& ctx) {
		dcapi2_id hub = 0;
		string why;
		if(a.size() > 1 && !hubOf(a[1], ctx, hub, why)) return why;
		vector<string> lines;
		size_t total = 0;
		{
			lock_guard<mutex> lock(peopleMutex);
			for(const auto& p: people) {
				if(hub && p.second.hub != hub) continue;
				if(++total <= 40) lines.push_back(to_string(p.first) + " <" + clean(p.second.nick, 64) + "> on hub " + to_string(p.second.hub));
			}
		}
		if(!total) return "Nobody was seen coming online" + string(hub ? " on that hub." : ".") + " (Users who were online before the plugin started are not known.)";
		string out = to_string(total) + (total == 1 ? " user" : " users") + " seen coming online:";
		for(const auto& l: lines) out += "\n" + l;
		if(total > lines.size()) out += "\n(and " + to_string(total - lines.size()) + " more)";
		return out;
	}

	string connect(const Args& a, const Ctx&) {
		if(a.size() < 2) return usage("connect");
		dcapi2_id id = 0;
		const auto st = T->hub_connect(S, str(a[1]), str(""), &id);
		if(st) return said("hub_connect", st);
		return "hub_connect: ok. The hub window opens, and the hub comes with hub.online (watch hub to see it).";
	}

	string close(const Args& a, const Ctx& ctx) {
		if(a.size() < 2) return usage("close");
		dcapi2_id id = 0;
		string why;
		if(!hubOf(a[1], ctx, id, why)) return why;
		return said("hub_close", T->hub_close(S, id));
	}

	string raw(const Args& a, const Ctx& ctx) { return hubLineCall(a, ctx, "raw", false); }
	string emulate(const Args& a, const Ctx& ctx) { return hubLineCall(a, ctx, "emulate", true); }
	string hubLineCall(const Args& a, const Ctx& ctx, const char* verb, bool emulated) {
		if(a.size() < 3) return usage(verb);
		dcapi2_id id = 0;
		string why;
		if(!hubOf(a[1], ctx, id, why)) return why;
		const auto line = a.rest(2);
		return emulated ? said("hub_emulate", T->hub_emulate(S, id, bytes(line))) : said("hub_send_raw", T->hub_send_raw(S, id, bytes(line)));
	}

	string say(const Args& a, const Ctx& ctx) { return chatCall(a, ctx, "say", 0); }
	string me(const Args& a, const Ctx& ctx) { return chatCall(a, ctx, "me", DCAPI2_CHAT_FLAG_THIRD_PERSON); }
	string chatCall(const Args& a, const Ctx& ctx, const char* verb, uint32_t flags) {
		if(a.size() < 3) return usage(verb);
		dcapi2_id id = 0;
		string why;
		if(!hubOf(a[1], ctx, id, why)) return why;
		return said("chat_send", T->chat_send(S, id, str(a.rest(2)), flags));
	}

	string local(const Args& a, const Ctx& ctx) {
		if(a.size() < 2) return usage("local");
		if(!ctx.hub) return "There is no hub window here to write in.";
		const string first = to_lower(a[1]);
		int32_t kind = DCAPI2_LOCAL_CLIENT;
		size_t from = 1;
		if(first == "client" || first == "status" || first == "system") {
			kind = first == "status" ? DCAPI2_LOCAL_STATUS : first == "system" ? DCAPI2_LOCAL_SYSTEM : DCAPI2_LOCAL_CLIENT;
			from = 2;
		}
		if(a.rest(from).empty()) return usage("local");
		return said("chat_local", T->chat_local(S, ctx.hub, str(a.rest(from)), kind));
	}

	string pm(const Args& a, const Ctx& ctx) {
		if(a.size() < 3) return usage("pm");
		dcapi2_id id = 0;
		string why;
		if(!userOf(a[1], ctx, id, why)) return why;
		return said("pm_send", T->pm_send(S, id, str(a.rest(2)), 0));
	}

	// ---- the verbs: connections and UDP ------------------------------------------------------------------

	string peer(const Args& a, const Ctx&) {
		uint64_t id = 0;
		if(a.size() < 2 || !parse_number(a[1], id)) return usage("peer");
		return peerLine(id);
	}

	string peers(const Args&, const Ctx&) {
		vector<dcapi2_id> ids;
		{
			lock_guard<mutex> lock(peopleMutex);
			ids.assign(recentPeers.begin(), recentPeers.end());
		}
		if(ids.empty()) return "No connections seen. /api watch net.peer shows them as they talk.";
		string out = "Connections seen (the last " + to_string(kMaxPeers) + "):";
		for(const auto id: ids) out += "\n" + peerLine(id);
		return out;
	}

	string peersend(const Args& a, const Ctx&) {
		uint64_t id = 0;
		if(a.size() < 3 || !parse_number(a[1], id)) return usage("peersend");
		return said("peer_send", T->peer_send(S, id, bytes(a.rest(2))));
	}

	string peerclose(const Args& a, const Ctx&) {
		uint64_t id = 0;
		if(a.size() < 2 || !parse_number(a[1], id)) return usage("peerclose");
		const bool graceless = a.size() > 2 && iequals(a[2], "graceless");
		return said("peer_close", T->peer_close(S, id, graceless ? 1 : 0));
	}

	string udp(const Args& a, const Ctx&) {
		uint64_t port = 0;
		if(a.size() < 4 || !parse_in_range(a[2], 1, 65535, port)) return usage("udp");
		return said("udp_send", T->udp_send(S, str(a[1]), static_cast<uint32_t>(port), bytes(a.rest(3))));
	}

	// ---- the verbs: the queue ---------------------------------------------------------------------------

	string queue(const Args& a, const Ctx&) {
		if(a.size() < 2) return usage("queue");
		const auto target = a.rest(1);
		vector<uint64_t> b;
		const auto st = packed([&](void* p, size_t cap, size_t* n) { return T->queue_info(S, str(target), p, cap, n); }, sizeof(dcapi2_queue_info), b);
		if(st) return said("queue_info", st);
		return "queue_info: " + wb::describe_queue(*reinterpret_cast<const dcapi2_queue_info*>(b.data()));
	}

	string add(const Args& a, const Ctx&) {
		uint64_t size = 0;
		if(a.size() < 4 || !parse_number(a[2], size)) return usage("add");
		return said("queue_add_file", T->queue_add_file(S, str(a[1]), size, str(a.rest(3))));
	}

	string addlist(const Args& a, const Ctx& ctx) {
		if(a.size() < 2) return usage("addlist");
		dcapi2_id id = 0;
		string why;
		if(!userOf(a[1], ctx, id, why)) return why;
		return said("queue_add_list", T->queue_add_list(S, id, 0));
	}

	string remove(const Args& a, const Ctx&) {
		if(a.size() < 2) return usage("remove");
		return said("queue_remove", T->queue_remove(S, str(a.rest(1))));
	}

	string priority(const Args& a, const Ctx&) {
		uint64_t p = 0;
		if(a.size() < 3 || !parse_in_range(a[1], 0, 5, p)) return usage("priority");
		return said("queue_set_priority", T->queue_set_priority(S, str(a.rest(2)), static_cast<int32_t>(p)));
	}

	string pause(const Args& a, const Ctx&) {
		if(a.size() < 3) return usage("pause");
		const string how = to_lower(a[1]);
		if(how != "on" && how != "off") return usage("pause");
		int32_t paused = how == "on" ? 1 : 0;
		const auto st = T->queue_pause(S, str(a.rest(2)), &paused);
		if(st) return said("queue_pause", st);
		return string("queue_pause: ok; the item is ") + (paused ? "paused." : "not paused.");
	}

	// ---- the verbs: statistics and the web ---------------------------------------------------------------

	string stats(const Args&, const Ctx&) {
		dcapi2_core_stats s {};
		s.size = sizeof(s);
		const auto st = T->core_stats(S, &s);
		if(st) return said("core_stats", st);
		using dcx::format_bytes, dcx::format_rate, dcx::format_count;
		return "core_stats: up " + dcx::format_duration(s.uptime_s) + "; sharing " + format_bytes(s.share_bytes) + " in " + format_count(s.share_files) +
			" files; downloaded " + format_bytes(s.total_downloaded) + " (now " + format_rate(s.download_speed) + "), uploaded " +
			format_bytes(s.total_uploaded) + " (now " + format_rate(s.upload_speed) + "); " + to_string(s.hubs) + " hubs (" + to_string(s.hubs_op) +
			" as operator); " + to_string(s.downloads_running) + " downloads and " + to_string(s.uploads_running) + " uploads running; slots " +
			to_string(s.upload_slots_used) + " of " + to_string(s.upload_slots_total) + "; " + to_string(s.queue_items) + " items in the queue.";
	}

	string get(const Args& a, const Ctx& ctx) {
		if(a.size() == 1) {
			vector<string> parts;
			{
				lock_guard<mutex> lock(mtx);
				for(const auto& r: requests) parts.push_back(to_string(r.first) + " " + clean(r.second.url, 200));
			}
			return parts.empty() ? "No requests are running. /api get <https url> asks for one (on the hosts of the manifest)." : "Running: " + join(parts) + ".";
		}
		Request r;
		r.url = string(a[1]);
		r.hub = ctx.hub;
		if(a.size() > 2) {
			if(a.size() != 4 || !iequals(a[2], "file")) return usage("get");
			if(!wb::plain_file_name(a[3])) return "A file name in the data folder: letters, digits, . _ and -, not beginning with a dot.";
			r.file = string(a[3]);
		}
		if(r.url.size() > 2048) return "That address is too long.";
		{
			lock_guard<mutex> lock(mtx);
			if(requests.size() >= kMaxRequests) return "At most 4 requests at once (/api get lists them, /api cancel ends one).";
		}
		dcapi2_http_request q {};
		q.size = sizeof(q);
		q.url = str(r.url);
		q.save_path = str(r.file);
		q.max_bytes = 4u << 20;
		q.done = &Workbench::httpDone;
		q.user = this;                                   // (no heap object is handed over: a stopped plugin's requests end without a call)
		dcapi2_id id = 0;
		// The lock is held over the call so that the answer, which may come on the dispatcher at once, finds the request listed.
		dcapi2_status st;
		{
			lock_guard<mutex> lock(mtx);
			st = T->http_get(S, &q, &id);
			if(st == DCAPI2_OK) requests[id] = r;
		}
		if(st) return said("http_get", st);
		return "http_get: ok, request " + to_string(id) + ". The answer is written to the tab when it comes.";
	}

	// A plain C callback, not one of dcapi2.hpp's: nothing may be thrown into the host from here.
	static void httpDone(dcapi2_session*, void* user, dcapi2_id id, const dcapi2_http_result* result) {
		try { if(user && result) static_cast<Workbench*>(user)->onHttp(id, *result); } catch(...) { }
	}

	void onHttp(dcapi2_id id, const dcapi2_http_result& r) {
		Request q;
		{
			lock_guard<mutex> lock(mtx);
			const auto it = requests.find(id);
			if(it != requests.end()) { q = std::move(it->second); requests.erase(it); }
		}
		string out = "Request " + to_string(id) + (q.url.empty() ? string() : " (" + clean(q.url, 200) + ")") + ": ";
		if(!DCAPI2_HAS(&r, dcapi2_http_result, body)) {
			out += "a result record too small to read.";
		} else {
			out += r.error ? status_text(r.error) : "HTTP " + to_string(r.status);
			out += ", " + dcx::format_bytes(r.total);
			const auto message = view(r.message);
			if(!message.empty()) out += " (" + clean(message, 200) + ")";
			const auto body = view(r.body);
			if(!q.file.empty() && !r.error) out += ", saved as " + q.file + " in the data folder";
			else if(!body.empty()) out += ": " + (body.substr(0, 300).find('\0') == string_view::npos ? clean(body, 300) : wb::hex(body, 48));   // (NUL: binary)
		}
		reply(Ctx { q.hub, 0 }, out);
	}

	string cancel(const Args& a, const Ctx&) {
		uint64_t id = 0;
		if(a.size() < 2 || !parse_number(a[1], id)) return usage("cancel");
		const auto st = T->http_cancel(S, id);
		return said("http_cancel", st) + (st == DCAPI2_OK ? " (its answer comes with an error)" : "");
	}

	// ---- the verbs: the interface ------------------------------------------------------------------------

	string notify(const Args& a, const Ctx&) {
		if(a.size() < 2) return usage("notify");
		return said("notify", dcx::notify(*api, "Workbench", a.rest(1)));
	}

	string sound(const Args& a, const Ctx&) {
		const string file = a.size() > 1 ? string(a[1]) : string("chime.wav");
		return said("play_sound", api->play_sound(file));
	}

	string menu(const Args& a, const Ctx&) {
		if(a.size() == 1) {
			vector<string> labels;
			{
				lock_guard<mutex> lock(mtx);
				for(const auto& m: testMenus) labels.push_back("\"" + clean(m.first, 64) + "\"");
			}
			return labels.empty() ? "No test menu items. /api menu add <plugins|hub|user> <label> adds one." : "Test menu items: " + join(labels) + ".";
		}
		const string verb = to_lower(a[1]);
		if(verb == "add") {
			if(a.size() < 4) return usage("menu");
			const string where = to_lower(a[2]);
			const int32_t which = where == "plugins" ? DCAPI2_MENU_PLUGINS : where == "hub" ? DCAPI2_MENU_HUB : where == "user" ? DCAPI2_MENU_USER : 0;
			if(!which) return usage("menu");
			const string label(a.rest(3));
			if(label.size() > 64) return "A label is at most 64 bytes.";
			{
				lock_guard<mutex> lock(mtx);
				if(testMenus.size() >= kMaxTestMenus) return "At most 8 test menu items.";
				for(const auto& m: testMenus) if(m.first == label) return "There is an item with that label already.";
			}
			dcapi2_status st = DCAPI2_OK;
			auto item = api->menu_add(which, label, [this, label](const dcapi2_menu_ctx& m) { onTestMenu(label, m); }, {}, &st);
			if(!item) return said("menu_add", st);
			const dcapi2_id id = item.id();
			{
				lock_guard<mutex> lock(mtx);
				testMenus.emplace_back(label, std::move(item));
			}
			return "menu_add: ok, item " + to_string(id) + ".";
		}
		if(verb == "remove") {
			if(a.size() < 3) return usage("menu");
			const string label(a.rest(2));
			dcapi2::MenuItem item;
			{
				lock_guard<mutex> lock(mtx);
				const auto it = std::find_if(testMenus.begin(), testMenus.end(), [&](const auto& m) { return m.first == label; });
				if(it == testMenus.end()) return "No test menu item \"" + clean(label, 64) + "\".";
				item = std::move(it->second);
				testMenus.erase(it);
			}
			const auto* ui = api->ui();
			const auto st = ui ? ui->menu_remove(S, item.id()) : DCAPI2_E_UNSUPPORTED;
			item.forget();
			return said("menu_remove", st);
		}
		return usage("menu");
	}

	void onTestMenu(const string& label, const dcapi2_menu_ctx& m) {
		string line = "The menu item \"" + clean(label, 64) + "\" was clicked: item " + to_string(m.item) + ", hub " + to_string(m.hub) + ", user " + to_string(m.user);
		if(m.user) line += "\n" + userLine(m.user);
		reply(Ctx { m.hub, m.user }, line + (m.user ? "" : "."));
	}

	string tab(const Args& a, const Ctx&) {
		const auto* ui = api->ui();
		if(a.size() == 1) {
			vector<string> parts;
			{
				lock_guard<mutex> lock(mtx);
				for(const auto& t: tabs) parts.push_back(to_string(t.first) + " (view " + to_string(t.second.id()) + ")");
			}
			return parts.empty() ? "No tabs of the Workbench's own besides its log. /api tab open <title> opens one." : "Tabs: " + join(parts) + ".";
		}
		const string verb = to_lower(a[1]);
		if(verb == "open") {
			const auto title = a.rest(2);
			if(title.empty()) return usage("tab");
			{
				lock_guard<mutex> lock(mtx);
				if(tabs.size() >= kMaxTabs) return "At most 4 tabs.";
			}
			dcapi2_status st = DCAPI2_OK;
			auto view = api->log_open(title, &st);
			if(!view) return said("log_open", st);
			int number = 0;
			{
				lock_guard<mutex> lock(mtx);
				number = nextTab++;
				tabs.emplace(number, std::move(view));
			}
			return "log_open: ok; it is tab " + to_string(number) + ".";
		}
		uint64_t n = 0;
		if(a.size() < 3 || !parse_in_range(a[2], 1, 1u << 30, n)) return usage("tab");
		if(verb == "write") {
			int32_t severity = DCAPI2_SEV_INFO;
			size_t from = 3;
			const string level = to_lower(a[3]);
			if(level == "info" || level == "warning" || level == "error") {
				severity = level == "warning" ? DCAPI2_SEV_WARNING : level == "error" ? DCAPI2_SEV_ERROR : DCAPI2_SEV_INFO;
				from = 4;
			}
			if(a.rest(from).empty()) return usage("tab");
			dcapi2_id id = 0;
			{
				lock_guard<mutex> lock(mtx);
				const auto it = tabs.find(static_cast<int>(n));
				if(it == tabs.end()) return "No tab " + to_string(n) + ".";
				id = it->second.id();
			}
			return said("log_append", ui ? ui->log_append(S, id, severity, str(a.rest(from))) : DCAPI2_E_UNSUPPORTED);
		}
		if(verb == "close") {
			dcapi2::LogView v;
			{
				lock_guard<mutex> lock(mtx);
				const auto it = tabs.find(static_cast<int>(n));
				if(it == tabs.end()) return "No tab " + to_string(n) + ".";
				v = std::move(it->second);
				tabs.erase(it);
			}
			const auto st = ui ? ui->log_close(S, v.id()) : DCAPI2_E_UNSUPPORTED;
			v.forget();
			return said("log_close", st);
		}
		return usage("tab");
	}

	string native(const Args&, const Ctx&) {
		string out = "UI_READY: ";
		if(!uiKnown.load(memory_order_relaxed)) out += "not yet.";
		else {
			const auto f = uiFlags.load(memory_order_relaxed);
			out += string((f & DCAPI2_UIF_WIN32) ? "win32 " : "") + ((f & DCAPI2_UIF_QT6) ? "qt6 " : "") + "(flags " + to_string(f) + ").";
		}
		const auto* w = api->extension<dcapi2_ui_win32>(DCAPI2_EXT_UI_WIN32);
		if(!w) return out + "\ndcapi2.ui.win32: not offered (not the Windows interface, or ui.native was not granted).";
		out += "\ndcapi2.ui.win32: " + to_string(w->size) + " bytes, version " + to_string(w->version) + ".";
		void* window = (DCAPI2_HAS(w, dcapi2_ui_win32, main_window) && w->main_window) ? w->main_window(S) : nullptr;
		out += string("\nmain_window: ") + (window ? "a handle" : "NULL");
#ifdef _WIN32
		// A handle is checked before it is used: IsWindow is safe on any value.
		if(window) out += IsWindow(static_cast<HWND>(window)) ? " (IsWindow: a window)" : " (IsWindow: not a window)";
#endif
		out += ".";
		if(DCAPI2_HAS(w, dcapi2_ui_win32, post) && w->post) {
			if(postsWaiting.fetch_add(1) >= kMaxPosts) {
				postsWaiting.fetch_sub(1);
				out += "\npost: four calls are waiting already.";
			} else {
				const auto st = w->post(S, &Workbench::posted, this);
				if(st) postsWaiting.fetch_sub(1);
				out += "\npost: " + status_text(st) + (st == DCAPI2_OK ? " (the tab says when the call runs)." : ".");
			}
		}
		return out;
	}

	static void posted(void* user) { static_cast<Workbench*>(user)->onPosted(); }
	void onPosted() noexcept {
		postsWaiting.fetch_sub(1);
		try { logTab->line(DCAPI2_SEV_INFO, "A call given to post() ran on the interface thread."); } catch(...) { }
	}

	// ---- the self-test --------------------------------------------------------------------------------------

	string selftest(const Args&, const Ctx&) {
		Report r;
		testGeneral(r);
		testSettings(r);
		testEvents(r);
		testRegistrations(r);
		testHubs(r);
		testChat(r);
		testNet(r);
		testQueue(r);
		testStats(r);
		testHttp(r);
		testUi(r);
		testThreads(r);
		for(const auto& l: r.lines) logTab->line(l.compare(0, 4, "FAIL") == 0 ? DCAPI2_SEV_ERROR : DCAPI2_SEV_INFO, "self-test: " + l);
		string out = "Self-test: " + to_string(r.passed) + " passed, " + to_string(r.failed) + " failed, " + to_string(r.skipped) +
			" skipped (each check is in the " + kTabTitle + " tab).";
		size_t shown = 0;
		for(const auto& f: r.failures) {
			if(++shown > 20) { out += "\n(and more in the tab)"; break; }
			out += "\nFAIL " + f;
		}
		return out;
	}

	void testGeneral(Report& r) {
		dcapi2_host_info h {};
		h.size = sizeof(h);
		const auto st = T->host_info(S, &h);
		r.status("host_info", st, DCAPI2_OK);
		if(st == DCAPI2_OK) {
			r.check("host_info: api_major is " + to_string(DCAPI2_MAJOR), h.api_major == DCAPI2_MAJOR, "it is " + to_string(h.api_major));
			r.check("host_info: a host name", !view(h.host_name).empty(), "empty");
			const auto ends = [](string_view s) { return !s.empty() && (s.back() == '/' || s.back() == '\\'); };
			r.check("host_info: install_dir ends with a separator", ends(view(h.install_dir)), "\"" + clean(view(h.install_dir), 100) + "\"");
			r.check("host_info: data_dir ends with a separator", ends(view(h.data_dir)), "\"" + clean(view(h.data_dir), 100) + "\"");
		}
		r.status("host_info(NULL)", T->host_info(S, nullptr), DCAPI2_E_ARG);
		{
			// A record of 8 bytes, as a plugin built against an older header would give: the host writes no more than that.
			alignas(8) unsigned char raw[sizeof(dcapi2_host_info)];
			memset(raw, 0xAB, sizeof(raw));
			const uint32_t shortSize = 8;
			memcpy(raw, &shortSize, sizeof(shortSize));
			const auto s8 = T->host_info(S, reinterpret_cast<dcapi2_host_info*>(raw));
			r.status("host_info with an 8-byte record", s8, DCAPI2_OK);
			bool untouched = true;
			for(size_t i = 8; i < sizeof(raw); ++i) if(raw[i] != 0xAB) untouched = false;
			if(s8 == DCAPI2_OK) r.check("host_info writes nothing past the size it is given", untouched, "it wrote past byte 8");
		}
		r.check("extension(an unknown name) is NULL", T->extension(S, "dcapi2.wb-no-such-extension", 1) == nullptr, "a table came back");
		r.check("extension(dcapi2.ui, version 2) is NULL", T->extension(S, DCAPI2_EXT_UI, 2) == nullptr, "a table came back for a version that does not exist");
		int32_t on = 0;
		const auto own = T->plugin_running(S, str(kUuid), &on);
		r.status("plugin_running(this plugin)", own, DCAPI2_OK);
		if(own == DCAPI2_OK) r.check("plugin_running: this plugin runs", on == 1, "it says not");
		r.status("plugin_running(\"not a uuid\")", T->plugin_running(S, str("not a uuid"), &on), DCAPI2_E_ARG);
		r.status("plugin_running(..., NULL)", T->plugin_running(S, str(kUuid), nullptr), DCAPI2_E_ARG);
	}

	void testSettings(Report& r) {
		const auto key = str("wb.selftest");
		const string value = "self-test value";
		r.status("cfg_set_str", T->cfg_set_str(S, key, str(value)), DCAPI2_OK);
		char buffer[64] = {};
		size_t needed = 0;
		auto st = T->cfg_get_str(S, key, buffer, sizeof(buffer), &needed);
		r.status("cfg_get_str", st, DCAPI2_OK);
		if(st == DCAPI2_OK) {
			// Read no further than the buffer, whatever the host wrote into it.
			const bool same = needed == value.size() + 1 && string_view(buffer, value.size()) == value && buffer[value.size()] == '\0';
			r.check("cfg_get_str: the value", same, "\"" + clean(string_view(buffer, min(needed, sizeof(buffer))), 64) + "\"");
		}
		needed = 0;
		st = T->cfg_get_str(S, key, buffer, 2, &needed);
		r.status("cfg_get_str into 2 bytes", st, DCAPI2_E_BUFFER);
		if(st == DCAPI2_E_BUFFER) r.check("cfg_get_str: needed counts the NUL", needed == value.size() + 1, to_string(needed));
		int64_t number = 0;
		r.status("cfg_get_i64 of a string", T->cfg_get_i64(S, key, &number), DCAPI2_E_TYPE);
		r.status("cfg_set_i64 (the type may change)", T->cfg_set_i64(S, key, -5), DCAPI2_OK);
		st = T->cfg_get_i64(S, key, &number);
		r.status("cfg_get_i64", st, DCAPI2_OK);
		if(st == DCAPI2_OK) r.check("cfg_get_i64: the value", number == -5, to_string(number));
		r.status("cfg_get_str of an int", T->cfg_get_str(S, key, buffer, sizeof(buffer), &needed), DCAPI2_E_TYPE);
		r.status("cfg_set_bool", T->cfg_set_bool(S, key, 1), DCAPI2_OK);
		int32_t flag = 0;
		st = T->cfg_get_bool(S, key, &flag);
		r.status("cfg_get_bool", st, DCAPI2_OK);
		if(st == DCAPI2_OK) r.check("cfg_get_bool: the value", flag == 1, to_string(flag));
		r.status("cfg_remove", T->cfg_remove(S, key), DCAPI2_OK);
		r.status("cfg_get_str after cfg_remove", T->cfg_get_str(S, key, buffer, sizeof(buffer), &needed), DCAPI2_E_NOTFOUND);
		r.status("cfg_remove again", T->cfg_remove(S, key), DCAPI2_E_NOTFOUND);
		r.status("cfg_set_str(\"Not A Key!\")", T->cfg_set_str(S, str("Not A Key!"), str("x")), DCAPI2_E_ARG);
		// The settings of the manifest have a type and a range, which the host keeps to.
		r.status("cfg_set_str(payload), an int of the manifest", T->cfg_set_str(S, str("payload"), str("x")), DCAPI2_E_TYPE);
		r.status("cfg_set_i64(payload, 1), under its Min", T->cfg_set_i64(S, str("payload"), 1), DCAPI2_E_ARG);
	}

	void testEvents(Report& r) {
		dcapi2_id id = 0;
		auto st = T->observe(S, DCAPI2_EV_TIMER_MINUTE, nullptr, &noop_observer, nullptr, &id);
		r.status("observe(timer.minute)", st, DCAPI2_OK);
		if(st == DCAPI2_OK) {
			r.check("observe: an ID", id != 0, "0");
			r.status("unsubscribe", T->unsubscribe(S, id), DCAPI2_OK);
			r.status("unsubscribe again", T->unsubscribe(S, id), DCAPI2_E_STALE);
		}
		r.status("observe(dropped), which cannot be subscribed to", T->observe(S, DCAPI2_EV_DROPPED, nullptr, &noop_observer, nullptr, &id), DCAPI2_E_ARG);
		r.status("observe(event 9999)", T->observe(S, 9999, nullptr, &noop_observer, nullptr, &id), DCAPI2_E_ARG);
		r.status("observe(timer.minute) without a callback", T->observe(S, DCAPI2_EV_TIMER_MINUTE, nullptr, nullptr, nullptr, &id), DCAPI2_E_ARG);
		r.status("observe(chat.decorate), intercept only", T->observe(S, DCAPI2_EV_CHAT_DECORATE, nullptr, &noop_observer, nullptr, &id), DCAPI2_E_UNSUPPORTED);
		r.status("intercept(timer.second), observe only", T->intercept(S, DCAPI2_EV_TIMER_SECOND, &noop_interceptor, nullptr, &id), DCAPI2_E_UNSUPPORTED);
		r.status("intercept(hub.online), observe only", T->intercept(S, DCAPI2_EV_HUB_ONLINE, &noop_interceptor, nullptr, &id), DCAPI2_E_UNSUPPORTED);
		r.status("unsubscribe(0)", T->unsubscribe(S, 0), DCAPI2_E_STALE);
	}

	void testRegistrations(Report& r) {
		dcapi2_id id = 0;
		r.status("register_command(\"api\"), taken by this plugin", T->register_command(S, str("api"), str(""), &noop_command, nullptr, &id), DCAPI2_E_EXISTS);
		r.status("register_command(\"Not valid!\")", T->register_command(S, str("Not valid!"), str(""), &noop_command, nullptr, &id), DCAPI2_E_ARG);
		r.status("unregister_command(0)", T->unregister_command(S, 0), DCAPI2_E_STALE);
	}

	void testHubs(Report& r) {
		size_t count = 0;
		const auto st = T->hub_list(S, nullptr, 0, &count);
		r.status("hub_list(NULL, 0)", st, count ? DCAPI2_E_BUFFER : DCAPI2_OK);
		if(st == DCAPI2_E_DENIED) return;
		size_t needed = 0;
		r.status("hub_info(0)", T->hub_info(S, 0, nullptr, 0, &needed), DCAPI2_E_STALE);
		r.status("user_info(0)", T->user_info(S, 0, nullptr, 0, &needed), DCAPI2_E_STALE);
		dcapi2_id id = 0;
		r.status("hub_find(an address of no hub)", T->hub_find(S, str("adc://wb-selftest.invalid:1"), &id), DCAPI2_E_NOTFOUND);
		r.status("user_find(\"TOO SHORT\")", T->user_find(S, str("TOO SHORT"), str(""), &id), DCAPI2_E_ARG);
		if(count == 0) { r.skip("hub_info of a hub", "no hub is open"); return; }
		dcapi2_id first = 0;
		size_t one = 0;
		const auto listed = T->hub_list(S, &first, 1, &one);
		if((listed != DCAPI2_OK && listed != DCAPI2_E_BUFFER) || !first) { r.fail("hub_list(1)", "answered " + status_code(listed)); return; }
		needed = 0;
		const auto sized = T->hub_info(S, first, nullptr, 0, &needed);
		r.status("hub_info(hub, NULL, 0)", sized, DCAPI2_E_BUFFER);
		if(sized != DCAPI2_E_BUFFER) return;
		r.check("hub_info: needed holds the record", needed >= sizeof(dcapi2_hub_info) && needed < (1u << 20), to_string(needed));
		if(needed < sizeof(dcapi2_hub_info) || needed >= (1u << 20)) return;
		vector<uint64_t> b((needed + 7) / 8 + 2, 0);
		const auto filled = T->hub_info(S, first, b.data(), b.size() * 8, &needed);
		r.status("hub_info into an aligned buffer", filled, DCAPI2_OK);
		if(filled == DCAPI2_OK) {
			const auto* h = reinterpret_cast<const dcapi2_hub_info*>(b.data());
			r.check("hub_info: the record is of that hub", h->id == first, "id " + to_string(h->id));
			r.check("hub_info: its text is UTF-8", dcx::valid_utf8(view(h->url)) && dcx::valid_utf8(view(h->name)) && dcx::valid_utf8(view(h->nick)), "it is not");
		}
		// One byte off the alignment the header asks for, with room enough: refused, nothing written.
		r.status("hub_info into a misaligned buffer", T->hub_info(S, first, reinterpret_cast<char*>(b.data()) + 1, b.size() * 8 - 8, &needed), DCAPI2_E_ARG);
	}

	void testChat(Report& r) {
		// Each is refused before anything is sent or shown.
		r.status("chat_local(text that is not UTF-8)", T->chat_local(S, 0, str("\xff\xfe"), DCAPI2_LOCAL_CLIENT), DCAPI2_E_ARG);
		r.status("chat_local(kind 7)", T->chat_local(S, 0, str("x"), 7), DCAPI2_E_ARG);
		r.status("chat_local(hub 0)", T->chat_local(S, 0, str("x"), DCAPI2_LOCAL_CLIENT), DCAPI2_E_STALE);
		r.status("chat_send(a reserved flag bit)", T->chat_send(S, 0, str("x"), 2), DCAPI2_E_ARG);
		r.status("chat_send(\"\")", T->chat_send(S, 0, str(""), 0), DCAPI2_E_ARG);
		r.status("pm_send(user 0)", T->pm_send(S, 0, str("x"), 0), DCAPI2_E_STALE);
		r.status("hub_send_raw(hub 0)", T->hub_send_raw(S, 0, bytes("x")), DCAPI2_E_STALE);
		r.status("hub_emulate(\"\")", T->hub_emulate(S, 0, bytes("")), DCAPI2_E_ARG);
		r.status("hub_close(hub 0)", T->hub_close(S, 0), DCAPI2_E_STALE);
		dcapi2_id id = 0;
		r.status("hub_connect(an http address)", T->hub_connect(S, str("http://wb-selftest.invalid"), str(""), &id), DCAPI2_E_ARG);
	}

	void testNet(Report& r) {
		size_t needed = 0;
		r.status("peer_info(0)", T->peer_info(S, 0, nullptr, 0, &needed), DCAPI2_E_STALE);
		r.status("peer_send(0)", T->peer_send(S, 0, bytes("x")), DCAPI2_E_STALE);
		r.status("peer_close(0)", T->peer_close(S, 0, 0), DCAPI2_E_STALE);
		// Refused before anything is sent: an address that is not public, and port 0. Loopback and the discard port, so that a host
		// that let it through would send to nobody.
		r.status("udp_send(127.0.0.1), not a public address", T->udp_send(S, str("127.0.0.1"), 9, bytes("x")), DCAPI2_E_ARG);
		r.status("udp_send(port 0)", T->udp_send(S, str("8.8.8.8"), 0, bytes("x")), DCAPI2_E_ARG);
	}

	void testQueue(Report& r) {
		const auto none = str("wb-selftest/no such item");
		size_t needed = 0;
		r.status("queue_info(no such item)", T->queue_info(S, none, nullptr, 0, &needed), DCAPI2_E_NOTFOUND);
		r.status("queue_remove(no such item)", T->queue_remove(S, none), DCAPI2_E_NOTFOUND);
		r.status("queue_set_priority(priority 9)", T->queue_set_priority(S, none, 9), DCAPI2_E_ARG);
		r.status("queue_set_priority(no such item)", T->queue_set_priority(S, none, 3), DCAPI2_E_NOTFOUND);
		int32_t paused = 1;
		r.status("queue_pause(no such item)", T->queue_pause(S, none, &paused), DCAPI2_E_NOTFOUND);
		r.status("queue_add_file(a target outside the download folder)", T->queue_add_file(S, str(kSomeTth), 1, str("../wb-selftest")), DCAPI2_E_ARG);
		r.status("queue_add_file(a root that is not one)", T->queue_add_file(S, str("NOT A TTH"), 1, str("wb-selftest")), DCAPI2_E_ARG);
		r.status("queue_add_list(reserved flags)", T->queue_add_list(S, 0, 1), DCAPI2_E_ARG);
		r.status("queue_add_list(user 0)", T->queue_add_list(S, 0, 0), DCAPI2_E_STALE);
	}

	void testStats(Report& r) {
		dcapi2_core_stats s {};
		s.size = 4;
		r.status("core_stats(a 4-byte record)", T->core_stats(S, &s), DCAPI2_E_ARG);
		alignas(8) unsigned char raw[sizeof(dcapi2_core_stats)];
		memset(raw, 0xAB, sizeof(raw));
		const uint32_t shortSize = 16;
		memcpy(raw, &shortSize, sizeof(shortSize));
		const auto st = T->core_stats(S, reinterpret_cast<dcapi2_core_stats*>(raw));
		r.status("core_stats(a 16-byte record)", st, DCAPI2_OK);
		if(st == DCAPI2_OK) {
			bool untouched = true;
			for(size_t i = 16; i < sizeof(raw); ++i) if(raw[i] != 0xAB) untouched = false;
			r.check("core_stats writes nothing past the size it is given", untouched, "it wrote past byte 16");
		}
		s = dcapi2_core_stats {};
		s.size = sizeof(s);
		const auto full = T->core_stats(S, &s);
		r.status("core_stats", full, DCAPI2_OK);
		if(full == DCAPI2_OK) r.check("core_stats: size says what was written", s.size >= 8 && s.size <= sizeof(s), to_string(s.size));
	}

	void testHttp(Report& r) {
		const auto granted = T->http_cancel(S, 0);
		r.status("http_cancel(0)", granted, DCAPI2_E_STALE);
		if(granted == DCAPI2_E_DENIED) { r.skip("http_get", "not granted"); return; }
		dcapi2_id id = 0;
		r.status("http_get(NULL)", T->http_get(S, nullptr, &id), DCAPI2_E_ARG);
		dcapi2_http_request q {};
		q.size = sizeof(q);
		q.done = &noop_http;
		q.url = str("http://example.com/");
		r.status("http_get(an http address)", T->http_get(S, &q, &id), DCAPI2_E_ARG);
		q.url = str("https://wb-selftest.invalid/");
		r.status("http_get(a host the manifest does not list)", T->http_get(S, &q, &id), DCAPI2_E_DENIED);
		q.url = str("https://example.com/");
		q.done = nullptr;
		r.status("http_get without a callback", T->http_get(S, &q, &id), DCAPI2_E_ARG);
		q.done = &noop_http;
		q.save_path = str("../escape");
		r.status("http_get(save_path outside the data folder)", T->http_get(S, &q, &id), DCAPI2_E_ARG);
		q.save_path = str("");
		q.size = 8;
		r.status("http_get(an 8-byte request)", T->http_get(S, &q, &id), DCAPI2_E_ARG);
	}

	void testUi(Report& r) {
		const auto* ui = api->ui();
		if(!ui) { r.skip("dcapi2.ui", "not offered (no interface, or none of ui.menu, ui.view, ui.notify granted)"); return; }
		r.check("dcapi2.ui: version 1 or later", ui->version >= 1, to_string(ui->version));
		dcapi2_id id = 0;
		r.status("menu_add(NULL)", ui->menu_add(S, nullptr, &id), DCAPI2_E_ARG);
		dcapi2_menu_item item {};
		item.size = sizeof(item);
		item.menu = 9;
		item.label = str("x");
		item.fn = &noop_menu;
		r.status("menu_add(menu 9)", ui->menu_add(S, &item, &id), DCAPI2_E_ARG);
		item.menu = DCAPI2_MENU_PLUGINS;
		item.label = str("");
		r.status("menu_add(an empty label)", ui->menu_add(S, &item, &id), DCAPI2_E_ARG);
		r.status("menu_remove(0)", ui->menu_remove(S, 0), DCAPI2_E_STALE);
		r.status("log_append(view 0)", ui->log_append(S, 0, DCAPI2_SEV_INFO, str("x")), DCAPI2_E_STALE);
		r.status("play_sound(\"../x\")", ui->play_sound(S, str("../x")), DCAPI2_E_ARG);
		// A tab's life: opened, written to, closed, and gone.
		dcapi2_id view = 0;
		const auto opened = ui->log_open(S, str("Workbench self-test"), &view);
		r.status("log_open", opened, DCAPI2_OK);
		if(opened == DCAPI2_OK) {
			r.status("log_append(severity 7)", ui->log_append(S, view, 7, str("x")), DCAPI2_E_ARG);
			r.status("log_append", ui->log_append(S, view, DCAPI2_SEV_INFO, str("The self-test opened this tab, and closes it again.")), DCAPI2_OK);
			r.status("log_close", ui->log_close(S, view), DCAPI2_OK);
			r.status("log_close again", ui->log_close(S, view), DCAPI2_E_STALE);
			r.status("log_append after log_close", ui->log_append(S, view, DCAPI2_SEV_INFO, str("x")), DCAPI2_E_STALE);
		}
		r.skip("notify", "left out: it would show a notification");
		const auto* w = api->extension<dcapi2_ui_win32>(DCAPI2_EXT_UI_WIN32);
		if(!w) { r.skip("dcapi2.ui.win32", "not offered"); return; }
		if(!DCAPI2_HAS(w, dcapi2_ui_win32, post) || !w->post) { r.fail("dcapi2.ui.win32", "the table has no post"); return; }
		r.status("post(NULL)", w->post(S, nullptr, this), DCAPI2_E_ARG);
		if(postsWaiting.fetch_add(1) < kMaxPosts) {
			const auto st = w->post(S, &Workbench::posted, this);
			if(st) postsWaiting.fetch_sub(1);
			r.status("post (the tab says when it runs)", st, DCAPI2_OK);
		} else {
			postsWaiting.fetch_sub(1);
			r.skip("post", "four calls are waiting already");
		}
	}

	void testThreads(Report& r) {
		const auto dispatcher = dispatcherThread.load(memory_order_relaxed);
		if(dispatcher == std::thread::id()) { r.skip("threads", "no timer event yet"); return; }
		r.check("observers run on another thread than commands", dispatcher != this_thread::get_id(), "the same thread");
	}

	// ---- state ------------------------------------------------------------------------------------------

	dcapi2::Host* api = nullptr;
	const dcapi2_host* T = nullptr;
	dcapi2_session* S = nullptr;
	dcx::Snapshot<Settings> settings;
	unique_ptr<dcx::LogTab> logTab;
	wb::LineGate gate;
	atomic<uint64_t> nowUtc { 0 };
	atomic<uint32_t> uiFlags { 0 };
	atomic<bool> uiKnown { false };
	atomic<std::thread::id> dispatcherThread { std::thread::id() };
	atomic<int> postsWaiting { 0 };

	mutable mutex mtx;                                   // the six below; never held over a call that gives a handle back
	map<int32_t, Watch> watches;
	map<int32_t, Hook> hooks;
	map<string, dcapi2::Command> testCommands;
	vector<pair<string, dcapi2::MenuItem>> testMenus;
	map<int, dcapi2::LogView> tabs;
	map<dcapi2_id, Request> requests;
	int nextTab = 1;

	mutex seenMutex;                                     // interceptors' lines, for the dispatcher to write
	deque<string> seen;
	uint64_t seenLost = 0;

	mutable mutex peopleMutex;                           // @nick and /api peers
	map<dcapi2_id, Person> people;
	deque<dcapi2_id> recentPeers;

	dcapi2::Command apiCommand;
	dcapi2::MenuItem menuSelftest, menuQuiet;
	dcapi2::Subscription clock, configSub, uiSub, userOn, userOff, hubOff;
};

} // namespace

DCAPI2_PLUGIN(Workbench, kUuid, "DCAPI2 Workbench", "1.0.0", kCaps, 0)

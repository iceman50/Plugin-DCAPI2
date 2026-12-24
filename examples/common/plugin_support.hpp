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
 * The few things nearly every example plugin does the same way, written once on top of dcapi2.hpp:
 *
 *  - Snapshot<T>  settings that are read on one thread and used on another. A plugin's callbacks run on three kinds of thread
 *                 (its dispatcher, the interface, and whichever thread produced an event an interceptor sees), so a setting
 *                 is read into one immutable struct, and a callback takes a pointer to the struct that was current when it began.
 *  - LogTab       a log tab the plugin may write to from any thread. It opens when the interface is ready (a tab cannot be opened
 *                 in start), does nothing where there is no interface, and cleans every line it is given.
 *  - notify()     a notification whose text is cleaned and cut to what the host accepts.
 *  - NotifyBudget keeps count of the host's allowance of notifications and sounds, so that an alert is not crowded out.
 *  - OwnNicks     your nick on each hub, for code (an interceptor) that must not ask the host.
 */

#ifndef DCX_PLUGIN_SUPPORT_HPP
#define DCX_PLUGIN_SUPPORT_HPP

#include <dcapi2.hpp>

#include "plugin_util.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace dcx {

using std::string, std::string_view;
using std::deque, std::map;
using std::shared_ptr;
using std::atomic, std::lock_guard, std::memory_order_acquire, std::memory_order_release, std::mutex;
namespace chrono = std::chrono;

/**
 * A shared_ptr made with `new`. std::make_shared would do, but in libstdc++ it leaves a template's static object in the plugin
 * with a symbol that is exported whatever -fvisibility says (and that makes a Linux library one that dlclose never unloads). A
 * plugin's only exports are the three dcapi2_plugin_* functions.
 */
template<class T, class... Args> shared_ptr<T> share(Args&&... args) {
	return shared_ptr<T>(new T(std::forward<Args>(args)...));
}

/** An immutable value that one thread replaces and any thread reads. get() is a pointer copy under a lock held for that long only. */
template<class T> class Snapshot {
public:
	shared_ptr<const T> get() const {
		lock_guard<mutex> lock(mtx);
		return held;
	}
	void set(T value) {
		auto fresh = share<const T>(std::move(value));
		lock_guard<mutex> lock(mtx);
		held = std::move(fresh);
	}

private:
	mutable mutex mtx;
	shared_ptr<const T> held = share<const T>();
};

/** The longest title and text the host takes for a notification are 128 and 512 bytes; text over a limit is refused, not cut. */
inline dcapi2_status notify(const dcapi2::Host& host, string_view title, string_view text) {
	return host.notify(clean(title, 120), clean(text, 500));
}

/**
 * The host lets a plugin make five notifications and sounds, together, in any ten seconds, and refuses the rest with E_LIMIT. A plugin
 * that has an alert it must not lose keeps count here, so that the things it merely may say (the answer to a menu click) leave room.
 * Thread-safe. The window is a little over ten seconds, so a count that fits here also fits the host's, whichever way it measures.
 */
class NotifyBudget {
public:
	static constexpr size_t kLimit = 5;

	/** Is there room for `cost` more uses, with `keep` of the five left free for something more important? */
	bool room(size_t cost, size_t keep = 0) {
		lock_guard<mutex> lock(mtx);
		prune(chrono::steady_clock::now());
		return uses.size() + cost + keep <= kLimit;
	}
	/** Count `cost` uses as made now. */
	void spend(size_t cost) {
		lock_guard<mutex> lock(mtx);
		const auto now = chrono::steady_clock::now();
		prune(now);
		for(size_t i = 0; i < cost && uses.size() < 2 * kLimit; ++i) uses.push_back(now);
	}
	/** room() and spend() in one step. */
	bool take(size_t cost, size_t keep = 0) {
		lock_guard<mutex> lock(mtx);
		const auto now = chrono::steady_clock::now();
		prune(now);
		if(uses.size() + cost + keep > kLimit) return false;
		for(size_t i = 0; i < cost; ++i) uses.push_back(now);
		return true;
	}

private:
	void prune(chrono::steady_clock::time_point now) {
		while(!uses.empty() && now - uses.front() >= chrono::milliseconds(10500)) uses.pop_front();
	}
	mutex mtx;
	deque<chrono::steady_clock::time_point> uses;
};

/**
 * Your own nick on each hub you are in, kept ready for code that must not ask the host (an interceptor runs inside the program's
 * own chat code, on whichever thread made the message). Observers keep it current: start() reads the hubs that are up, and
 * the events of hubs coming and going do the rest. It needs hub.read; without it nothing is known and get() answers null.
 * Thread-safe. At most 64 hubs are remembered.
 */
class OwnNicks {
public:
	struct Nick {
		string text;
		Needle needle;       // whole word, ignoring case: look for it in text that was lower-cased
	};

	/** Returns false if the host refused to tell about hubs (hub.read was not granted). */
	bool start(const dcapi2::Host& host) {
		online = host.observe<dcapi2_hub_info>(DCAPI2_EV_HUB_ONLINE, [this](const dcapi2_hub_info& hub) { set(hub.id, dcapi2::view(hub.nick)); });
		offline = host.observe<dcapi2_hub_info>(DCAPI2_EV_HUB_OFFLINE, [this](const dcapi2_hub_info& hub) { forget(hub.id); });
		// The hubs that were up before the plugin started. (An event that comes meanwhile says the same, or newer.)
		for(const auto id: host.hubs()) {
			if(const auto hub = host.hub(id)) set(id, hub->nick);
		}
		return static_cast<bool>(online);
	}

	/** Give the subscriptions back. */
	void stop() {
		online.reset();
		offline.reset();
	}

	/** Your nick on that hub, or null if it is not known. */
	shared_ptr<const Nick> get(dcapi2_id hub) const {
		lock_guard<mutex> lock(mtx);
		const auto it = nicks.find(hub);
		return it == nicks.end() ? nullptr : it->second;
	}

	/** Is `nick` yours on that hub? (Ignoring case; false if yours is not known.) */
	bool is_mine(dcapi2_id hub, string_view nick) const {
		const auto mine = get(hub);
		return mine && iequals(mine->text, nick);
	}

private:
	void set(dcapi2_id hub, string_view nick) {
		bool usable = !nick.empty() && nick.size() <= 128 && valid_utf8(nick);
		for(const char c: nick) if(static_cast<unsigned char>(c) < 0x20 || c == 0x7F) usable = false;
		shared_ptr<const Nick> value;
		if(usable) value = share<const Nick>(Nick { string(nick), Needle(nick, true) });
		lock_guard<mutex> lock(mtx);
		if(!usable) { nicks.erase(hub); return; }
		if(nicks.size() >= 64 && nicks.find(hub) == nicks.end()) return;
		nicks[hub] = std::move(value);
	}
	void forget(dcapi2_id hub) {
		lock_guard<mutex> lock(mtx);
		nicks.erase(hub);
	}

	mutable mutex mtx;
	map<dcapi2_id, shared_ptr<const Nick>> nicks;
	dcapi2::Subscription online, offline;
};

/**
 * A read-only tab of the plugin's own. Make one in start(); lines written before the tab is open (or where there is no
 * interface, as in the daemon) are dropped quietly, so the caller does not need to know which it is.
 */
class LogTab {
public:
	LogTab(const dcapi2::Host& host, string title) : api(host), tabTitle(std::move(title)) {
		// A tab can be opened only once the plugin runs and the interface is up: UI_READY says so, at once if it already is.
		ready = api.observe(DCAPI2_EV_UI_READY, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_UI_READY) open();
		});
	}

	/** Write one line (from any thread). `severity` is DCAPI2_SEV_INFO, _WARNING or _ERROR. The text is cleaned first: it may
	 hold what a stranger typed. Lines past the host's rate limit (500 a second) are dropped by the host. */
	void line(int32_t severity, string_view text) {
		const dcapi2_id id = viewId.load(memory_order_acquire);
		if(!id) return;
		if(const auto* ui = api.ui()) ui->log_append(api.session(), id, severity, dcapi2::str(clean(text, 4000)));
	}

	bool is_open() const { return viewId.load(memory_order_acquire) != 0; }

	/** Give the tab back (also done by the host when the plugin stops). Call it from stop(), after the callbacks that write to it. */
	void close() {
		viewId.store(0, memory_order_release);
		ready.reset();
		logView.reset();
	}

private:
	void open() {
		if(logView) return;
		auto view = api.log_open(tabTitle);
		if(!view) return;
		viewId.store(view.id(), memory_order_release);
		logView = std::move(view);
	}

	const dcapi2::Host& api;
	const string tabTitle;
	atomic<dcapi2_id> viewId { 0 };
	dcapi2::LogView logView;                 // only touched by open() (the dispatcher thread) and close() (after the callbacks have ended)
	dcapi2::Subscription ready;
};

} // namespace dcx

#endif // DCX_PLUGIN_SUPPORT_HPP

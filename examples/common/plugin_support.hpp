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

/**
 * A shared_ptr made with `new`. std::make_shared would do, but in libstdc++ it leaves a template's static object in the plugin
 * with a symbol that is exported whatever -fvisibility says (and that makes a Linux library one that dlclose never unloads). A
 * plugin's only exports are the three dcapi2_plugin_* functions.
 */
template<class T, class... Args> std::shared_ptr<T> share(Args&&... args) {
	return std::shared_ptr<T>(new T(std::forward<Args>(args)...));
}

/** An immutable value that one thread replaces and any thread reads. get() is a pointer copy under a lock held for that long only. */
template<class T> class Snapshot {
public:
	std::shared_ptr<const T> get() const {
		std::lock_guard<std::mutex> lock(mutex_);
		return value_;
	}
	void set(T value) {
		auto fresh = share<const T>(std::move(value));
		std::lock_guard<std::mutex> lock(mutex_);
		value_ = std::move(fresh);
	}

private:
	mutable std::mutex mutex_;
	std::shared_ptr<const T> value_ = share<const T>();
};

/** The longest title and text the host takes for a notification are 128 and 512 bytes; text over a limit is refused, not cut. */
inline dcapi2_status notify(const dcapi2::Host& host, std::string_view title, std::string_view text) {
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
		std::lock_guard<std::mutex> lock(mutex_);
		prune(std::chrono::steady_clock::now());
		return uses_.size() + cost + keep <= kLimit;
	}
	/** Count `cost` uses as made now. */
	void spend(size_t cost) {
		std::lock_guard<std::mutex> lock(mutex_);
		const auto now = std::chrono::steady_clock::now();
		prune(now);
		for(size_t i = 0; i < cost && uses_.size() < 2 * kLimit; ++i) uses_.push_back(now);
	}
	/** room() and spend() in one step. */
	bool take(size_t cost, size_t keep = 0) {
		std::lock_guard<std::mutex> lock(mutex_);
		const auto now = std::chrono::steady_clock::now();
		prune(now);
		if(uses_.size() + cost + keep > kLimit) return false;
		for(size_t i = 0; i < cost; ++i) uses_.push_back(now);
		return true;
	}

private:
	void prune(std::chrono::steady_clock::time_point now) {
		while(!uses_.empty() && now - uses_.front() >= std::chrono::milliseconds(10500)) uses_.pop_front();
	}
	std::mutex mutex_;
	std::deque<std::chrono::steady_clock::time_point> uses_;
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
		std::string text;
		Needle needle;       // whole word, ignoring case: look for it in text that was lower-cased
	};

	/** Returns false if the host refused to tell about hubs (hub.read was not granted). */
	bool start(const dcapi2::Host& host) {
		online_ = host.observe<dcapi2_hub_info>(DCAPI2_EV_HUB_ONLINE, [this](const dcapi2_hub_info& hub) { set(hub.id, dcapi2::view(hub.nick)); });
		offline_ = host.observe<dcapi2_hub_info>(DCAPI2_EV_HUB_OFFLINE, [this](const dcapi2_hub_info& hub) { forget(hub.id); });
		// The hubs that were up before the plugin started. (An event that comes meanwhile says the same, or newer.)
		for(const auto id: host.hubs()) {
			if(const auto hub = host.hub(id)) set(id, hub->nick);
		}
		return static_cast<bool>(online_);
	}

	/** Give the subscriptions back. */
	void stop() {
		online_.reset();
		offline_.reset();
	}

	/** Your nick on that hub, or null if it is not known. */
	std::shared_ptr<const Nick> get(dcapi2_id hub) const {
		std::lock_guard<std::mutex> lock(mutex_);
		const auto it = nicks_.find(hub);
		return it == nicks_.end() ? nullptr : it->second;
	}

	/** Is `nick` yours on that hub? (Ignoring case; false if yours is not known.) */
	bool is_mine(dcapi2_id hub, std::string_view nick) const {
		const auto mine = get(hub);
		return mine && iequals(mine->text, nick);
	}

private:
	void set(dcapi2_id hub, std::string_view nick) {
		bool usable = !nick.empty() && nick.size() <= 128 && valid_utf8(nick);
		for(const char c: nick) if(static_cast<unsigned char>(c) < 0x20 || c == 0x7F) usable = false;
		std::shared_ptr<const Nick> value;
		if(usable) value = share<const Nick>(Nick { std::string(nick), Needle(nick, true) });
		std::lock_guard<std::mutex> lock(mutex_);
		if(!usable) { nicks_.erase(hub); return; }
		if(nicks_.size() >= 64 && nicks_.find(hub) == nicks_.end()) return;
		nicks_[hub] = std::move(value);
	}
	void forget(dcapi2_id hub) {
		std::lock_guard<std::mutex> lock(mutex_);
		nicks_.erase(hub);
	}

	mutable std::mutex mutex_;
	std::map<dcapi2_id, std::shared_ptr<const Nick>> nicks_;
	dcapi2::Subscription online_, offline_;
};

/**
 * A read-only tab of the plugin's own. Make one in start(); lines written before the tab is open (or where there is no
 * interface, as in the daemon) are dropped quietly, so the caller does not need to know which it is.
 */
class LogTab {
public:
	LogTab(const dcapi2::Host& host, std::string title) : host_(host), title_(std::move(title)) {
		// A tab can be opened only once the plugin runs and the interface is up: UI_READY says so, at once if it already is.
		ready_ = host_.observe(DCAPI2_EV_UI_READY, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_UI_READY) open();
		});
	}

	/** Write one line (from any thread). `severity` is DCAPI2_SEV_INFO, _WARNING or _ERROR. The text is cleaned first: it may
	 hold what a stranger typed. Lines past the host's rate limit (500 a second) are dropped by the host. */
	void line(int32_t severity, std::string_view text) {
		const dcapi2_id id = id_.load(std::memory_order_acquire);
		if(!id) return;
		if(const auto* ui = host_.ui()) ui->log_append(host_.session(), id, severity, dcapi2::str(clean(text, 4000)));
	}

	bool is_open() const { return id_.load(std::memory_order_acquire) != 0; }

	/** Give the tab back (also done by the host when the plugin stops). Call it from stop(), after the callbacks that write to it. */
	void close() {
		id_.store(0, std::memory_order_release);
		ready_.reset();
		view_.reset();
	}

private:
	void open() {
		if(view_) return;
		auto view = host_.log_open(title_);
		if(!view) return;
		id_.store(view.id(), std::memory_order_release);
		view_ = std::move(view);
	}

	const dcapi2::Host& host_;
	const std::string title_;
	std::atomic<dcapi2_id> id_ { 0 };
	dcapi2::LogView view_;                 // only touched by open() (the dispatcher thread) and close() (after the callbacks have ended)
	dcapi2::Subscription ready_;
};

} // namespace dcx

#endif // DCX_PLUGIN_SUPPORT_HPP

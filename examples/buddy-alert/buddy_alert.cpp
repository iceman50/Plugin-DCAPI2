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
 * Buddy Alert: tells you when someone on your buddy list comes online, in any hub you are in.
 *
 * What it shows of the API:
 *
 *  - an observer of DCAPI2_EV_USER_ONLINE (hub.read), and how to cope with the volume: joining a hub reports every user in it, so
 *    the observer does a map lookup and nothing else for the thousands who are not buddies;
 *  - a menu item in the context menu of a user (ui.menu): the callback is told which user, and the plugin keeps the user's CID,
 *    the one stable name of a person across hubs and nicks;
 *  - values the plugin keeps itself (cfg_set_str), as opposed to the settings the manifest declares;
 *  - a timer (DCAPI2_EV_TIMER_SECOND, no capability) used to batch alerts: a hub that reconnects brings back a dozen buddies at
 *    once, and the host allows five notifications and sounds in ten seconds, so the plugin makes one of each for the batch;
 *  - a notification, a sound shipped in the package (ui.notify, <Files> in the manifest) and a log tab (ui.view);
 *  - what a plugin must do with names that strangers chose: clean them before they are shown (see plugin_util.hpp).
 *
 * It works where there is no interface (noxdcppd) too: alerts then go to the system log only.
 */

#include <dcapi2.hpp>

#include "plugin_support.hpp"
#include "plugin_util.hpp"

#include <chrono>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace {

constexpr size_t kMaxBuddies = 500;       // 500 entries of at most 90 bytes stay under the 64 KiB a stored value may have
constexpr size_t kMaxNick = 48;
constexpr size_t kMaxHub = 80;
constexpr size_t kMaxPending = 50;        // arrivals held for the next alert; more are only counted
constexpr size_t kNamesInAlert = 4;
constexpr size_t kLogLinesPerAlert = 20;  // lines of one alert that go to the system log (the rest are counted); the tab has them all
constexpr size_t kAlertCost = 2;                              // a notification and a sound
constexpr auto kAlertSpacing = std::chrono::seconds(6);   // a notification and a sound together use 2 of the 5 the host allows in 10 s
constexpr char kBuddiesKey[] = "buddies";
constexpr char kSoundFile[] = "buddy.wav";

struct Settings {
	bool notify = true;
	bool sound = true;
	std::chrono::seconds cooldown { 120 };
};

struct Arrival {
	std::string nick, hub;
};

class BuddyAlert : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		host_ = &host;
		tab_ = std::make_unique<dcx::LogTab>(host, "Buddies");
		readSettings();
		loadBuddies();

		// Users arriving. An observer runs on the plugin's own thread, so the work below never slows the hub down; it may fall
		// behind on a very large hub, in which case the host tells it (DCAPI2_EV_DROPPED) and the plugin says so.
		dcapi2_status status = DCAPI2_OK;
		online_ = host.observe(DCAPI2_EV_USER_ONLINE, [this](int32_t event, const void* payload) {
			if(event == DCAPI2_EV_USER_ONLINE) onUserOnline(*static_cast<const dcapi2_user_info*>(payload));
			else if(event == DCAPI2_EV_DROPPED) onDropped(*static_cast<const dcapi2_dropped_event*>(payload));
		}, nullptr, &status);
		if(!online_) host.warning(std::string("cannot watch users, so no alerts will come: ") + dcapi2::status_name(status));

		timer_ = host.observe(DCAPI2_EV_TIMER_SECOND, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_TIMER_SECOND) flush();
		});

		config_ = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED) readSettings();
		});

		// Menus. Without an interface (the daemon) these fail with DCAPI2_E_UNSUPPORTED and the plugin carries on.
		userAdd_ = host.menu_add(DCAPI2_MENU_USER, "Buddy Alert: add to buddy list", [this](const dcapi2_menu_ctx& ctx) { addBuddy(ctx.user); });
		userRemove_ = host.menu_add(DCAPI2_MENU_USER, "Buddy Alert: remove from buddy list", [this](const dcapi2_menu_ctx& ctx) { removeBuddy(ctx.user); });
		who_ = host.menu_add(DCAPI2_MENU_PLUGINS, "Buddy Alert: who is online?", [this](const dcapi2_menu_ctx&) { whoIsOnline(); });
		list_ = host.menu_add(DCAPI2_MENU_PLUGINS, "Buddy Alert: show the buddy list", [this](const dcapi2_menu_ctx&) { showList(); });

		lastToast_ = std::chrono::steady_clock::now() - kAlertSpacing;      // the first alert need not wait
		host.info("started with " + std::to_string(buddyCount()) + " buddies");
		return DCAPI2_OK;
	}

	void stop() override {
		online_.reset();
		timer_.reset();
		config_.reset();
		userAdd_.reset();
		userRemove_.reset();
		who_.reset();
		list_.reset();
		tab_->close();
	}

private:
	// ---- settings and the list ---------------------------------------------------------------------------

	void readSettings() {
		Settings settings;
		settings.notify = host_->get_bool("notify").value_or(true);
		settings.sound = host_->get_bool("sound").value_or(true);
		const int64_t seconds = host_->get_int("cooldown").value_or(120);
		settings.cooldown = std::chrono::seconds(std::min<int64_t>(3600, std::max<int64_t>(10, seconds)));
		settings_.set(settings);
	}

	/** The list is stored as one line per buddy, "CID<TAB>nick". Anything that does not look right is skipped, not trusted. */
	void loadBuddies() {
		const auto text = host_->get_string(kBuddiesKey);
		if(!text) return;
		std::lock_guard<std::mutex> lock(mutex_);
		for(const auto line: dcx::split(*text, '\n')) {
			const auto tab = line.find('\t');
			if(tab == std::string_view::npos || buddies_.size() >= kMaxBuddies) continue;
			const auto cid = line.substr(0, tab);
			if(!dcx::is_base32_id(cid)) continue;
			buddies_[std::string(cid)] = dcx::clean(line.substr(tab + 1), kMaxNick);
		}
	}

	/** The stored form of the list. Call with mutex_ held; the call to the host is made after the lock is released. */
	std::string serializeLocked() const {
		std::string text;
		for(const auto& buddy: buddies_) {
			text += buddy.first;
			text += '\t';
			text += buddy.second;
			text += '\n';
		}
		return text;
	}

	void save(const std::string& text) {
		const auto status = host_->set_string(kBuddiesKey, text);
		if(status != DCAPI2_OK) host_->warning(std::string("the buddy list could not be saved: ") + dcapi2::status_name(status));
	}

	size_t buddyCount() {
		std::lock_guard<std::mutex> lock(mutex_);
		return buddies_.size();
	}

	/**
	 * Say something to the user: the system log always (it is all there is in the daemon), the log tab, and a notification
	 * when there is room for one. The answer to a menu click is not worth an alert's place, so it takes the host's allowance of
	 * five in ten seconds only when two alerts, which is all that the spacing lets through in that time, would still fit.
	 */
	void tell(std::string_view title, std::string_view text) {
		const std::string line = dcx::clean(title, 100) + ": " + dcx::clean(text, 380);
		host_->info(line);
		tab_->line(DCAPI2_SEV_INFO, line);
		if(settings_.get()->notify && budget_.take(1, 2 * kAlertCost)) dcx::notify(*host_, title, text);
	}

	// ---- menu items (the interface thread) ---------------------------------------------------------------

	// Only the interface thread changes the list, one menu callback at a time, so a change and its save cannot interleave with
	// another. The lock is for the dispatcher thread, which reads the list; nothing here calls the host while it is held.

	void addBuddy(dcapi2_id id) {
		const auto user = host_->user(id);
		if(!user) return tell("Buddy Alert", "That user is not online any more.");
		if(user->flags & DCAPI2_USERF_SELF) return tell("Buddy Alert", "That is you.");
		if(!dcx::is_base32_id(user->cid)) return tell("Buddy Alert", "That user has no usable ID.");
		const std::string nick = dcx::clean(user->nick, kMaxNick);
		std::string stored;
		bool added = false, full = false;
		{
			std::lock_guard<std::mutex> lock(mutex_);
			added = buddies_.find(user->cid) == buddies_.end();
			full = added && buddies_.size() >= kMaxBuddies;
			if(!full) {
				buddies_[user->cid] = nick;
				stored = serializeLocked();
			}
		}
		if(full) return tell("Buddy Alert", "The buddy list is full (" + std::to_string(kMaxBuddies) + ").");
		save(stored);
		tell("Buddy Alert", nick + (added ? " is on your buddy list now." : " was already on your buddy list."));
	}

	void removeBuddy(dcapi2_id id) {
		const auto user = host_->user(id);
		if(!user) return tell("Buddy Alert", "That user is not online any more.");
		std::string nick, stored;
		bool removed = false;
		{
			std::lock_guard<std::mutex> lock(mutex_);
			const auto known = buddies_.find(user->cid);
			if(known != buddies_.end()) {
				nick = known->second;
				buddies_.erase(known);
				stored = serializeLocked();
				removed = true;
			}
		}
		if(!removed) return tell("Buddy Alert", dcx::clean(user->nick, kMaxNick) + " is not on your buddy list.");
		save(stored);
		tell("Buddy Alert", nick + " is off your buddy list.");
	}

	void showList() {
		std::vector<std::pair<std::string, std::string>> buddies;
		{
			std::lock_guard<std::mutex> lock(mutex_);
			buddies.assign(buddies_.begin(), buddies_.end());
		}
		tab_->line(DCAPI2_SEV_INFO, "---- " + std::to_string(buddies.size()) + " buddies");
		for(const auto& buddy: buddies) tab_->line(DCAPI2_SEV_INFO, buddy.second + "  (" + buddy.first + ")");
		tell("Buddy Alert", std::to_string(buddies.size()) + " buddies on the list" + (tab_->is_open() ? " (see the Buddies tab)." : "."));
	}

	void whoIsOnline() {
		std::vector<std::pair<std::string, std::string>> buddies;
		{
			std::lock_guard<std::mutex> lock(mutex_);
			buddies.assign(buddies_.begin(), buddies_.end());
		}
		size_t online = 0;
		tab_->line(DCAPI2_SEV_INFO, "---- who is online");
		for(const auto& buddy: buddies) {
			// The raw call, because "not found" (offline) and "denied" (hub.read was refused) must not look the same.
			dcapi2_id id = 0;
			const auto status = host_->table()->user_find(host_->session(), dcapi2::str(buddy.first), dcapi2::str({}), &id);
			if(status == DCAPI2_E_DENIED) return tell("Buddy Alert", "Looking users up needs the hub.read permission, which was not granted.");
			if(status != DCAPI2_OK) continue;
			++online;
			const auto info = host_->user(id);
			tab_->line(DCAPI2_SEV_INFO, buddy.second + " is online" + (info ? " on " + info->hub_url : std::string()));
		}
		tell("Buddy Alert", std::to_string(online) + " of " + std::to_string(buddies.size()) + " buddies are online.");
	}

	// ---- events (the dispatcher thread: pending_, lastAlert_ and the counters below belong to it alone) -----

	void onUserOnline(const dcapi2_user_info& user) {
		if(user.flags & DCAPI2_USERF_SELF) return;
		const std::string_view cid = dcapi2::view(user.cid);
		std::string stored;
		{
			std::lock_guard<std::mutex> lock(mutex_);
			const auto found = buddies_.find(cid);
			if(found == buddies_.end()) return;           // nearly always: one lookup, no allocation
			stored = found->second;
		}
		// A buddy who is in three hubs arrives three times; one who keeps reconnecting should not keep ringing.
		const auto now = std::chrono::steady_clock::now();
		const auto seen = lastAlert_.find(cid);
		if(seen != lastAlert_.end()) {
			if(now - seen->second < settings_.get()->cooldown) return;
			seen->second = now;
		} else {
			if(lastAlert_.size() >= 2 * kMaxBuddies) lastAlert_.clear();
			lastAlert_.emplace(std::string(cid), now);
		}
		if(pending_.size() >= kMaxPending) {
			++overflow_;
			return;
		}
		std::string nick = dcx::clean(dcapi2::view(user.nick), kMaxNick);
		pending_.push_back({ nick.empty() ? stored : nick, dcx::clean(dcapi2::view(user.hub_url), kMaxHub) });
	}

	void onDropped(const dcapi2_dropped_event& lost) {
		const std::string text = std::to_string(lost.dropped) + " user events were lost because the plugin fell behind: a buddy may have been missed.";
		host_->warning(text);
		tab_->line(DCAPI2_SEV_WARNING, text);
	}

	/** Once a second: turn what has arrived into one alert. */
	void flush() {
		if(pending_.empty()) return;
		const auto settings = settings_.get();
		const auto now = std::chrono::steady_clock::now();
		// The notification and the sound share the host's budget of five in ten seconds. Held arrivals wait for the next second.
		if(settings->notify && (now - lastToast_ < kAlertSpacing || !budget_.room(kAlertCost))) return;
		lastToast_ = now;

		std::vector<Arrival> batch;
		batch.swap(pending_);
		const size_t extra = overflow_;
		overflow_ = 0;

		std::string names;
		for(size_t i = 0; i < batch.size() && i < kNamesInAlert; ++i) names += (i ? ", " : "") + batch[i].nick;
		const size_t more = batch.size() + extra - std::min(batch.size(), kNamesInAlert);
		if(more) names += " and " + std::to_string(more) + " more";

		size_t logged = 0;
		for(const auto& arrival: batch) {
			const std::string line = arrival.nick + " is online" + (arrival.hub.empty() ? std::string() : " on " + arrival.hub);
			if(logged < kLogLinesPerAlert) { host_->info(line); ++logged; }      // (the host takes 50 lines a second into the system log)
			tab_->line(DCAPI2_SEV_INFO, line);
		}
		if(extra) tab_->line(DCAPI2_SEV_INFO, std::to_string(extra) + " more buddies came online.");
		if(batch.size() + extra > logged) host_->info(std::to_string(batch.size() + extra - logged) + " more buddies came online" + (tab_->is_open() ? " (see the Buddies tab)." : "."));
		if(!settings->notify) return;

		const bool single = batch.size() == 1 && extra == 0;
		budget_.spend(1);
		dcx::notify(*host_, single ? "Buddy online" : "Buddies online", single && !batch[0].hub.empty() ? batch[0].nick + " on " + batch[0].hub : names);
		if(settings->sound) {
			budget_.spend(1);
			const auto status = host_->play_sound(kSoundFile);
			if(status == DCAPI2_E_NOTFOUND && !warnedSound_) {
				warnedSound_ = true;
				host_->warning(std::string(kSoundFile) + " is missing from the plugin's folder: no sound");
			}
		}
	}

	dcapi2::Host* host_ = nullptr;
	std::unique_ptr<dcx::LogTab> tab_;
	dcx::Snapshot<Settings> settings_;

	std::mutex mutex_;                                                  // the list: the interface thread changes it, the dispatcher reads it
	std::map<std::string, std::string, std::less<>> buddies_;           // CID -> the nick it had when it was added

	std::map<std::string, std::chrono::steady_clock::time_point, std::less<>> lastAlert_;
	std::vector<Arrival> pending_;
	size_t overflow_ = 0;
	std::chrono::steady_clock::time_point lastToast_;
	dcx::NotifyBudget budget_;
	bool warnedSound_ = false;

	dcapi2::Subscription online_, timer_, config_;
	dcapi2::MenuItem userAdd_, userRemove_, who_, list_;
};

} // namespace

DCAPI2_PLUGIN(BuddyAlert, "{6dff9936-8c34-4eee-b098-fc4520149ada}", "Buddy Alert", "1.0.0",
	DCAPI2_CAP_HUB_READ | DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY,
	0)

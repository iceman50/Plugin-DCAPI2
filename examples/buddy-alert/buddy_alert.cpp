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

using std::string, std::string_view, std::to_string;
using std::less, std::map, std::pair, std::vector;
using std::make_unique, std::unique_ptr;
using std::lock_guard, std::mutex;
using std::max, std::min;
namespace chrono = std::chrono;

namespace {

constexpr size_t kMaxBuddies = 500;                           // 500 entries of at most 90 bytes stay under the 64 KiB a stored value may have
constexpr size_t kMaxNick = 48;
constexpr size_t kMaxHub = 80;
constexpr size_t kMaxPending = 50;                            // arrivals held for the next alert; more are only counted
constexpr size_t kNamesInAlert = 4;
constexpr size_t kLogLinesPerAlert = 20;  // lines of one alert that go to the system log (the rest are counted); the tab has them all
constexpr size_t kAlertCost = 2;                              // a notification and a sound
constexpr auto kAlertSpacing = chrono::seconds(6);            // a notification and a sound together use 2 of the 5 the host allows in 10 s
constexpr char kBuddiesKey[] = "buddies";
constexpr char kSoundFile[] = "buddy.wav";

struct Settings {
	bool notify = true;
	bool sound = true;
	chrono::seconds cooldown { 120 };
};

struct Arrival {
	string nick, hub;
};

class BuddyAlert : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		api = &host;
		logTab = make_unique<dcx::LogTab>(host, "Buddies");
		readSettings();
		loadBuddies();

		// Users arriving. An observer runs on the plugin's own thread, so the work below never slows the hub down; it may fall
		// behind on a very large hub, in which case the host tells it (DCAPI2_EV_DROPPED) and the plugin says so.
		dcapi2_status status = DCAPI2_OK;
		userOnline = host.observe(DCAPI2_EV_USER_ONLINE, [this](int32_t event, const void* payload) {
			if(event == DCAPI2_EV_USER_ONLINE) onUserOnline(*static_cast<const dcapi2_user_info*>(payload));
			else if(event == DCAPI2_EV_DROPPED) onDropped(*static_cast<const dcapi2_dropped_event*>(payload));
		}, nullptr, &status);
		if(!userOnline) host.warning(string("cannot watch users, so no alerts will come: ") + dcapi2::status_name(status));

		timer = host.observe(DCAPI2_EV_TIMER_SECOND, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_TIMER_SECOND) flush();
		});

		configChanged = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED) readSettings();
		});

		// Menus. Without an interface (the daemon) these fail with DCAPI2_E_UNSUPPORTED and the plugin carries on.
		userAddItem = host.menu_add(DCAPI2_MENU_USER, "Buddy Alert: add to buddy list", [this](const dcapi2_menu_ctx& ctx) { addBuddy(ctx.user); });
		userRemoveItem = host.menu_add(DCAPI2_MENU_USER, "Buddy Alert: remove from buddy list", [this](const dcapi2_menu_ctx& ctx) { removeBuddy(ctx.user); });
		whoItem = host.menu_add(DCAPI2_MENU_PLUGINS, "Buddy Alert: who is online?", [this](const dcapi2_menu_ctx&) { whoIsOnline(); });
		listItem = host.menu_add(DCAPI2_MENU_PLUGINS, "Buddy Alert: show the buddy list", [this](const dcapi2_menu_ctx&) { showList(); });

		lastToast = chrono::steady_clock::now() - kAlertSpacing;      // the first alert need not wait
		host.info("started with " + to_string(buddyCount()) + " buddies");
		return DCAPI2_OK;
	}

	void stop() override {
		userOnline.reset();
		timer.reset();
		configChanged.reset();
		userAddItem.reset();
		userRemoveItem.reset();
		whoItem.reset();
		listItem.reset();
		logTab->close();
	}

private:
	// ---- settings and the list ---------------------------------------------------------------------------

	void readSettings() {
		Settings settings;
		settings.notify = api->get_bool("notify").value_or(true);
		settings.sound = api->get_bool("sound").value_or(true);
		const int64_t seconds = api->get_int("cooldown").value_or(120);
		settings.cooldown = chrono::seconds(min<int64_t>(3600, max<int64_t>(10, seconds)));
		live.set(settings);
	}

	/** The list is stored as one line per buddy, "CID<TAB>nick". Anything that does not look right is skipped, not trusted. */
	void loadBuddies() {
		const auto text = api->get_string(kBuddiesKey);
		if(!text) return;
		lock_guard<mutex> lock(mtx);
		for(const auto line: dcx::split(*text, '\n')) {
			const auto tab = line.find('\t');
			if(tab == string_view::npos || buddies.size() >= kMaxBuddies) continue;
			const auto cid = line.substr(0, tab);
			if(!dcx::is_base32_id(cid)) continue;
			buddies[string(cid)] = dcx::clean(line.substr(tab + 1), kMaxNick);
		}
	}

	/** The stored form of the list. Call with mtx held; the call to the host is made after the lock is released. */
	string serializeLocked() const {
		string text;
		for(const auto& buddy: buddies) {
			text += buddy.first;
			text += '\t';
			text += buddy.second;
			text += '\n';
		}
		return text;
	}

	void save(const string& text) {
		const auto status = api->set_string(kBuddiesKey, text);
		if(status != DCAPI2_OK) api->warning(string("the buddy list could not be saved: ") + dcapi2::status_name(status));
	}

	size_t buddyCount() {
		lock_guard<mutex> lock(mtx);
		return buddies.size();
	}

	/**
	 * Say something to the user: the system log always (it is all there is in the daemon), the log tab, and a notification
	 * when there is room for one. The answer to a menu click is not worth an alert's place, so it takes the host's allowance of
	 * five in ten seconds only when two alerts, which is all that the spacing lets through in that time, would still fit.
	 */
	void tell(string_view title, string_view text) {
		const string line = dcx::clean(title, 100) + ": " + dcx::clean(text, 380);
		api->info(line);
		logTab->line(DCAPI2_SEV_INFO, line);
		if(live.get()->notify && budget.take(1, 2 * kAlertCost)) dcx::notify(*api, title, text);
	}

	// ---- menu items (the interface thread) ---------------------------------------------------------------

	// Only the interface thread changes the list, one menu callback at a time, so a change and its save cannot interleave with
	// another. The lock is for the dispatcher thread, which reads the list; nothing here calls the host while it is held.

	void addBuddy(dcapi2_id id) {
		const auto user = api->user(id);
		if(!user) return tell("Buddy Alert", "That user is not online any more.");
		if(user->flags & DCAPI2_USERF_SELF) return tell("Buddy Alert", "That is you.");
		if(!dcx::is_base32_id(user->cid)) return tell("Buddy Alert", "That user has no usable ID.");
		const string nick = dcx::clean(user->nick, kMaxNick);
		string stored;
		bool added = false, full = false;
		{
			lock_guard<mutex> lock(mtx);
			added = buddies.find(user->cid) == buddies.end();
			full = added && buddies.size() >= kMaxBuddies;
			if(!full) {
				buddies[user->cid] = nick;
				stored = serializeLocked();
			}
		}
		if(full) return tell("Buddy Alert", "The buddy list is full (" + to_string(kMaxBuddies) + ").");
		save(stored);
		tell("Buddy Alert", nick + (added ? " is on your buddy list now." : " was already on your buddy list."));
	}

	void removeBuddy(dcapi2_id id) {
		const auto user = api->user(id);
		if(!user) return tell("Buddy Alert", "That user is not online any more.");
		string nick, stored;
		bool removed = false;
		{
			lock_guard<mutex> lock(mtx);
			const auto known = buddies.find(user->cid);
			if(known != buddies.end()) {
				nick = known->second;
				buddies.erase(known);
				stored = serializeLocked();
				removed = true;
			}
		}
		if(!removed) return tell("Buddy Alert", dcx::clean(user->nick, kMaxNick) + " is not on your buddy list.");
		save(stored);
		tell("Buddy Alert", nick + " is off your buddy list.");
	}

	void showList() {
		vector<pair<string, string>> rows;
		{
			lock_guard<mutex> lock(mtx);
			rows.assign(buddies.begin(), buddies.end());
		}
		logTab->line(DCAPI2_SEV_INFO, "---- " + to_string(rows.size()) + " buddies");
		for(const auto& buddy: rows) logTab->line(DCAPI2_SEV_INFO, buddy.second + "  (" + buddy.first + ")");
		tell("Buddy Alert", to_string(rows.size()) + " buddies on the list" + (logTab->is_open() ? " (see the Buddies tab)." : "."));
	}

	void whoIsOnline() {
		vector<pair<string, string>> rows;
		{
			lock_guard<mutex> lock(mtx);
			rows.assign(buddies.begin(), buddies.end());
		}
		size_t online = 0;
		logTab->line(DCAPI2_SEV_INFO, "---- who is online");
		for(const auto& buddy: rows) {
			// The raw call, because "not found" (offline) and "denied" (hub.read was refused) must not look the same.
			dcapi2_id id = 0;
			const auto status = api->table()->user_find(api->session(), dcapi2::str(buddy.first), dcapi2::str({}), &id);
			if(status == DCAPI2_E_DENIED) return tell("Buddy Alert", "Looking users up needs the hub.read permission, which was not granted.");
			if(status != DCAPI2_OK) continue;
			++online;
			const auto info = api->user(id);
			logTab->line(DCAPI2_SEV_INFO, buddy.second + " is online" + (info ? " on " + info->hub_url : string()));
		}
		tell("Buddy Alert", to_string(online) + " of " + to_string(rows.size()) + " buddies are online.");
	}

	// ---- events (the dispatcher thread: pending, lastAlert and the counters below belong to it alone) -----

	void onUserOnline(const dcapi2_user_info& user) {
		if(user.flags & DCAPI2_USERF_SELF) return;
		const string_view cid = dcapi2::view(user.cid);
		string stored;
		{
			lock_guard<mutex> lock(mtx);
			const auto found = buddies.find(cid);
			if(found == buddies.end()) return;           // nearly always: one lookup, no allocation
			stored = found->second;
		}
		// A buddy who is in three hubs arrives three times; one who keeps reconnecting should not keep ringing.
		const auto now = chrono::steady_clock::now();
		const auto seen = lastAlert.find(cid);
		if(seen != lastAlert.end()) {
			if(now - seen->second < live.get()->cooldown) return;
			seen->second = now;
		} else {
			if(lastAlert.size() >= 2 * kMaxBuddies) lastAlert.clear();
			lastAlert.emplace(string(cid), now);
		}
		if(pending.size() >= kMaxPending) {
			++overflow;
			return;
		}
		string nick = dcx::clean(dcapi2::view(user.nick), kMaxNick);
		pending.push_back({ nick.empty() ? stored : nick, dcx::clean(dcapi2::view(user.hub_url), kMaxHub) });
	}

	void onDropped(const dcapi2_dropped_event& lost) {
		const string text = to_string(lost.dropped) + " user events were lost because the plugin fell behind: a buddy may have been missed.";
		api->warning(text);
		logTab->line(DCAPI2_SEV_WARNING, text);
	}

	/** Once a second: turn what has arrived into one alert. */
	void flush() {
		if(pending.empty()) return;
		const auto settings = live.get();
		const auto now = chrono::steady_clock::now();
		// The notification and the sound share the host's budget of five in ten seconds. Held arrivals wait for the next second.
		if(settings->notify && (now - lastToast < kAlertSpacing || !budget.room(kAlertCost))) return;
		lastToast = now;

		vector<Arrival> batch;
		batch.swap(pending);
		const size_t extra = overflow;
		overflow = 0;

		string names;
		for(size_t i = 0; i < batch.size() && i < kNamesInAlert; ++i) names += (i ? ", " : "") + batch[i].nick;
		const size_t more = batch.size() + extra - min(batch.size(), kNamesInAlert);
		if(more) names += " and " + to_string(more) + " more";

		size_t logged = 0;
		for(const auto& arrival: batch) {
			const string line = arrival.nick + " is online" + (arrival.hub.empty() ? string() : " on " + arrival.hub);
			if(logged < kLogLinesPerAlert) { api->info(line); ++logged; }      // (the host takes 50 lines a second into the system log)
			logTab->line(DCAPI2_SEV_INFO, line);
		}
		if(extra) logTab->line(DCAPI2_SEV_INFO, to_string(extra) + " more buddies came online.");
		if(batch.size() + extra > logged) api->info(to_string(batch.size() + extra - logged) + " more buddies came online" + (logTab->is_open() ? " (see the Buddies tab)." : "."));
		if(!settings->notify) return;

		const bool single = batch.size() == 1 && extra == 0;
		budget.spend(1);
		dcx::notify(*api, single ? "Buddy online" : "Buddies online", single && !batch[0].hub.empty() ? batch[0].nick + " on " + batch[0].hub : names);
		if(settings->sound) {
			budget.spend(1);
			const auto status = api->play_sound(kSoundFile);
			if(status == DCAPI2_E_NOTFOUND && !warnedSound) {
				warnedSound = true;
				api->warning(string(kSoundFile) + " is missing from the plugin's folder: no sound");
			}
		}
	}

	dcapi2::Host* api = nullptr;
	unique_ptr<dcx::LogTab> logTab;
	dcx::Snapshot<Settings> live;

	mutex mtx;                                                  // the list: the interface thread changes it, the dispatcher reads it
	map<string, string, less<>> buddies;                        // CID -> the nick it had when it was added

	map<string, chrono::steady_clock::time_point, less<>> lastAlert;
	vector<Arrival> pending;
	size_t overflow = 0;
	chrono::steady_clock::time_point lastToast;
	dcx::NotifyBudget budget;
	bool warnedSound = false;

	dcapi2::Subscription userOnline, timer, configChanged;
	dcapi2::MenuItem userAddItem, userRemoveItem, whoItem, listItem;
};

} // namespace

DCAPI2_PLUGIN(BuddyAlert, "{6dff9936-8c34-4eee-b098-fc4520149ada}", "Buddy Alert", "1.0.0",
	DCAPI2_CAP_HUB_READ | DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY,
	0)

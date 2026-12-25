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
 * Download Butler: looks after the download queue so that you do not have to.
 *
 *  - gives each download a priority by what it is: small text files first, disk images last (the rules are yours to write);
 *  - can put very big files behind everything else;
 *  - tells you, once, when downloads have finished (one notification and one sound for any number that finish together);
 *  - tells you about a download that has not moved for a long time, and what you could do about it. It never removes one.
 *
 * What it shows of the API:
 *
 *  - the queue events (queue.read): added, moved, removed, finished; each carries a snapshot of the item, and the snapshot
 *    may be old by the time the plugin gets it, so the plugin asks again (queue_info) before it acts on it;
 *  - changing the queue (queue.write): queue_set_priority, with NOTFOUND as an ordinary answer (the item may be gone by now),
 *    and respect for what the user chose: an item whose priority is not the normal one has been given its priority by a person;
 *  - that there is no call to list the queue, so the plugin follows it by the events and, once a minute, asks about the
 *    items it follows (bounded: at most 1000), and forgets the ones the host no longer knows;
 *  - volume: a folder of ten thousand files arrives as ten thousand events, so the plugin summarizes what it did, once a
 *    second, in a line for each priority, and does not write a line for each file;
 *  - a notification and a sound shipped in the package, with the host's shared allowance for them (see NotifyBudget).
 *
 * Items that were in the queue before the plugin started are not followed for stalls: the events are the only way to learn of them.
 */

#include <dcapi2.hpp>

#include "plugin_support.hpp"
#include "plugin_util.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

using std::string, std::string_view, std::to_string;
using std::map, std::unordered_map, std::vector;
using std::make_unique, std::unique_ptr;
using std::atomic;
using std::max, std::min;
namespace chrono = std::chrono;

namespace {

constexpr size_t kMaxTracked = 1000;
constexpr size_t kMaxRules = 64;              // extensions in the rules
constexpr size_t kMaxExtension = 12;
constexpr size_t kMaxFinishedNames = 50;      // names kept for the next notification; more are only counted
constexpr size_t kNamesInAlert = 4;
constexpr size_t kAlertCost = 2;              // a notification and a sound
constexpr size_t kMaxStallLines = 20;         // lines written for stalled downloads in one minute
constexpr int kNormalPriority = 3;
constexpr auto kAlertSpacing = chrono::seconds(6);
constexpr char kSoundFile[] = "done.wav";

const char* priorityName(int priority) {
	switch(priority) {
	case 0: return "paused";
	case 1: return "lowest";
	case 2: return "low";
	case 3: return "normal";
	case 4: return "high";
	case 5: return "highest";
	default: return "?";
	}
}

/** "highest", "high", "normal", "low", "lowest", "paused" or 0 to 5. */
bool parsePriority(string_view text, int& out) {
	const string word = dcx::to_lower(dcx::trim(text));
	for(int p = 0; p <= 5; ++p) {
		if(word == priorityName(p) || word == to_string(p)) { out = p; return true; }
	}
	return false;
}

struct Rules {
	unordered_map<string, int> byExtension;
	vector<string> order;                   // the extensions as they were written, for showing the rules
	uint64_t bigBytes = 0;                  // 0: no rule for big files
	int rejected = 0;                       // parts of the setting that could not be used
};

/** "nfo,txt=highest; iso, img=1": groups of extensions, and the priority each group gets. The first rule for an extension wins. */
Rules parseRules(string_view text) {
	Rules rules;
	for(const auto group: dcx::split(text, ';')) {
		if(dcx::trim(group).empty()) continue;
		const auto equals = group.find('=');
		int priority = 0;
		if(equals == string_view::npos || group.find('=', equals + 1) != string_view::npos || !parsePriority(group.substr(equals + 1), priority)) {
			++rules.rejected;
			continue;
		}
		for(auto extension: dcx::split(group.substr(0, equals), ',')) {
			extension = dcx::trim(extension);
			if(!extension.empty() && extension.front() == '.') extension.remove_prefix(1);
			bool ok = !extension.empty() && extension.size() <= kMaxExtension;
			for(const char c: extension) ok = ok && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'));
			if(!ok || rules.byExtension.size() >= kMaxRules) { ++rules.rejected; continue; }
			if(rules.byExtension.emplace(dcx::to_lower(extension), priority).second) rules.order.push_back(dcx::to_lower(extension));
		}
	}
	return rules;
}

/** The extension of a file name, lower case, if it looks like one ("a.tar.gz" has "gz"; ".profile" and "name." have none). */
string extensionOf(string_view path) {
	const auto slash = path.find_last_of("/\\");
	const auto name = slash == string_view::npos ? path : path.substr(slash + 1);
	const auto dot = name.rfind('.');
	if(dot == string_view::npos || dot == 0 || dot + 1 >= name.size()) return string();
	const auto extension = name.substr(dot + 1);
	if(extension.size() > kMaxExtension) return string();
	for(const char c: extension) {
		if(!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return string();
	}
	return dcx::to_lower(extension);
}

/** The host names an item by its path and takes a path of 1024 bytes, as text, at most. An item with any other (a file name can be
 anything on some systems) cannot be asked about, so it is left alone. */
bool addressable(string_view target) {
	return !target.empty() && target.size() <= 1024 && dcx::valid_plugin_text(target);
}

string nameOf(string_view path) {
	const auto slash = path.find_last_of("/\\");
	return dcx::clean(slash == string_view::npos ? path : path.substr(slash + 1), 80);
}

struct Settings {
	Rules rules;
	bool notify = true, sound = true;
	int stallMinutes = 30;
};

struct Tracked {
	uint64_t downloaded = 0;
	uint64_t since = 0;            // when it was last seen to move (the utc of a timer event); 0 until the first look
	bool reported = false;
};

class DownloadButler : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		api = &host;
		logTab = make_unique<dcx::LogTab>(host, "Download Butler");
		readSettings();

		dcapi2_status status = DCAPI2_OK;
		added = host.observe(DCAPI2_EV_QUEUE_ADDED, [this](int32_t event, const void* payload) {
			if(event == DCAPI2_EV_QUEUE_ADDED) onAdded(*static_cast<const dcapi2_queue_info*>(payload));
			else if(event == DCAPI2_EV_DROPPED) onDropped(*static_cast<const dcapi2_dropped_event*>(payload), "added to the queue");
		}, nullptr, &status);
		if(!added) {
			host.error(string("cannot watch the queue, so there is nothing to do: ") + dcapi2::status_name(status));
			return status == DCAPI2_OK ? DCAPI2_E_FAIL : status;
		}
		finished = host.observe(DCAPI2_EV_QUEUE_FINISHED, [this](int32_t event, const void* payload) {
			if(event == DCAPI2_EV_QUEUE_FINISHED) onFinished(*static_cast<const dcapi2_queue_info*>(payload));
			else if(event == DCAPI2_EV_DROPPED) onDropped(*static_cast<const dcapi2_dropped_event*>(payload), "finished");
		});
		// A lost removal or move is put right by itself: the once-a-minute look finds that the item is gone.
		removed = host.observe<dcapi2_queue_info>(DCAPI2_EV_QUEUE_REMOVED, [this](const dcapi2_queue_info& item) { forget(dcapi2::view(item.target)); });
		moved = host.observe<dcapi2_queue_info>(DCAPI2_EV_QUEUE_MOVED, [this](const dcapi2_queue_info& item) { onMoved(item); });
		secondTick = host.observe(DCAPI2_EV_TIMER_SECOND, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_TIMER_SECOND) flush();
		});
		minuteTick = host.observe(DCAPI2_EV_TIMER_MINUTE, [this](int32_t event, const void* payload) {
			if(event == DCAPI2_EV_TIMER_MINUTE) checkStalls(static_cast<const dcapi2_timer_event*>(payload)->utc);
		});
		configChanged = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED) readSettings();
		});
		command = host.command("butler", "Download Butler: /butler status | rules",
			[this](const dcapi2_command_ctx& ctx) { onCommand(dcx::to_lower(dcx::trim(dcapi2::view(ctx.args)))); }, &status);
		if(!command) host.warning(string("the /butler command is not available: ") + dcapi2::status_name(status));

		lastToast = chrono::steady_clock::now() - kAlertSpacing;
		host.info("started");
		return DCAPI2_OK;
	}

	void stop() override {
		added.reset();
		finished.reset();
		removed.reset();
		moved.reset();
		secondTick.reset();
		minuteTick.reset();
		configChanged.reset();
		command.reset();
		logTab->close();
	}

private:
	// ---- settings ----------------------------------------------------------------------------------------------

	void readSettings() {
		Settings settings;
		settings.rules = parseRules(api->get_string("rules").value_or(""));
		const int64_t gigabytes = min<int64_t>(4096, max<int64_t>(0, api->get_int("big_gb").value_or(0)));
		settings.rules.bigBytes = static_cast<uint64_t>(gigabytes) << 30;
		settings.notify = api->get_bool("notify").value_or(true);
		settings.sound = api->get_bool("sound").value_or(true);
		settings.stallMinutes = static_cast<int>(min<int64_t>(1440, max<int64_t>(0, api->get_int("stall_minutes").value_or(30))));
		if(settings.rules.rejected) {
			say(DCAPI2_SEV_WARNING, to_string(settings.rules.rejected) + " parts of the rules were not understood and are left out. Write them like: nfo,txt=highest; iso,img=lowest");
		}
		live.set(std::move(settings));
	}

	// ---- the queue ---------------------------------------------------------------------------------------------

	void onAdded(const dcapi2_queue_info& item) {
		if(item.flags & DCAPI2_QUEUEF_FILE_LIST) return;                     // lists are the program's own business
		const string target(dcapi2::view(item.target));
		if(!addressable(target)) return;
		track(target);

		const auto settings = live.get();
		int want = -1;
		const string extension = extensionOf(target);
		if(!extension.empty()) {
			const auto rule = settings->rules.byExtension.find(extension);
			if(rule != settings->rules.byExtension.end()) want = rule->second;
		}
		if(want < 0 && settings->rules.bigBytes && item.file_size >= settings->rules.bigBytes) want = 1;
		if(want < 0) return;

		// The snapshot in the event may be old, and a person may have chosen a priority since: look at the item as it is now. Only
		// an item at the normal priority is the plugin's to change.
		const auto now = api->queue_item(target);
		if(!now) return;                                                          // gone already
		if(now->priority == want) return;
		if(now->priority != kNormalPriority) { ++respected; return; }

		const auto status = api->queue_set_priority(target, want);
		if(status == DCAPI2_OK) {
			++changed;
			auto& entry = applied[want];
			if(entry.count++ == 0) entry.example = nameOf(target);
		} else if(status != DCAPI2_E_NOTFOUND && !warnedPriority) {
			warnedPriority = true;
			say(DCAPI2_SEV_WARNING, string("cannot set a priority: ") + dcapi2::status_name(status));
		}
	}

	void onMoved(const dcapi2_queue_info& item) {
		const string from(dcapi2::view(item.source)), to(dcapi2::view(item.target));
		const auto found = tracked.find(from);
		if(found == tracked.end() || from == to) return;
		if(!addressable(to) || tracked.count(to)) { forget(from); return; }
		Tracked relocated = found->second;
		tracked.erase(found);
		tracked.emplace(to, relocated);
	}

	void onFinished(const dcapi2_queue_info& item) {
		forget(dcapi2::view(item.target));
		if(item.flags & DCAPI2_QUEUEF_FILE_LIST) return;
		++finishedTotal;
		if(finishedNames.size() < kMaxFinishedNames) finishedNames.push_back(nameOf(dcapi2::view(item.target)));
	}

	void onDropped(const dcapi2_dropped_event& lost, const char* what) {
		say(DCAPI2_SEV_WARNING, to_string(lost.dropped) + " events of downloads " + what + " were lost because the plugin fell behind: "
			"some downloads may have been missed.");
	}

	void track(const string& target) {
		if(tracked.count(target)) return;
		if(tracked.size() >= kMaxTracked) {
			if(!warnedTracked) {
				warnedTracked = true;
				say(DCAPI2_SEV_WARNING, "more than " + to_string(kMaxTracked) + " downloads are queued: the ones after those are not watched for stalling.");
			}
			return;
		}
		tracked.emplace(target, Tracked());
		trackedCount = tracked.size();
	}

	void forget(string_view target) {
		const auto found = tracked.find(string(target));
		if(found != tracked.end()) tracked.erase(found);
		trackedCount = tracked.size();
		if(tracked.size() < kMaxTracked) warnedTracked = false;
	}

	// ---- once a second: say what was done, and announce what finished ---------------------------------------------

	void flush() {
		for(const auto& entry: applied) {
			say(DCAPI2_SEV_INFO, to_string(entry.second.count) + (entry.second.count == 1 ? " download was" : " downloads were") + " set to priority " +
				priorityName(entry.first) + (entry.second.count == 1 ? ": " : ", for example: ") + entry.second.example);
		}
		applied.clear();
		if(finishedTotal == 0) return;

		const auto settings = live.get();
		const auto now = chrono::steady_clock::now();
		// Not more than the host allows (five notifications and sounds in ten seconds, together): what finishes meanwhile waits.
		if(settings->notify && (now - lastToast < kAlertSpacing || !budget.room(kAlertCost))) return;
		lastToast = now;

		const size_t total = finishedTotal;
		vector<string> names;
		names.swap(finishedNames);
		finishedTotal = 0;

		string list;
		for(size_t i = 0; i < names.size() && i < kNamesInAlert; ++i) list += (i ? ", " : "") + names[i];
		if(total > kNamesInAlert) list += " and " + to_string(total - kNamesInAlert) + " more";
		say(DCAPI2_SEV_INFO, total == 1 ? "Finished: " + list : to_string(total) + " downloads finished: " + list);
		if(!settings->notify) return;

		budget.spend(1);
		dcx::notify(*api, total == 1 ? "Download finished" : to_string(total) + " downloads finished", list);
		if(settings->sound) {
			budget.spend(1);
			const auto status = api->play_sound(kSoundFile);
			if(status == DCAPI2_E_NOTFOUND && !warnedSound) {
				warnedSound = true;
				api->warning(string(kSoundFile) + " is missing from the plugin's folder: no sound");
			}
		}
	}

	// ---- once a minute: has anything not moved for a long time? ------------------------------------------------------

	void checkStalls(uint64_t utc) {
		const auto settings = live.get();
		vector<string> gone;
		vector<string> stalled;
		for(auto& entry: tracked) {
			const auto info = api->queue_item(entry.first);
			if(!info) { gone.push_back(entry.first); continue; }
			Tracked& item = entry.second;
			if(item.since == 0 || info->downloaded != item.downloaded) {
				item.downloaded = info->downloaded;
				item.since = utc;
				item.reported = false;
				continue;
			}
			if(settings->stallMinutes == 0 || item.reported || info->priority == 0 || info->downloaded >= info->file_size) continue;
			if(utc >= item.since && utc - item.since >= static_cast<uint64_t>(settings->stallMinutes) * 60) {
				item.reported = true;
				stalled.push_back(entry.first);
				if(stalled.size() <= kMaxStallLines) {
					const auto percent = info->file_size ? 100.0 * static_cast<double>(info->downloaded) / static_cast<double>(info->file_size) : 0.0;
					char text[32];
					snprintf(text, sizeof(text), "%.0f%%", percent);
					say(DCAPI2_SEV_WARNING, "Stalled for " + dcx::format_duration(utc - item.since) + ": " + nameOf(entry.first) + " (" + text + " of " +
						dcx::format_bytes(info->file_size) + ", " + to_string(info->sources) + (info->sources == 1 ? " source" : " sources") + ")");
				}
			}
		}
		for(const auto& target: gone) tracked.erase(target);
		trackedCount = tracked.size();
		if(tracked.size() < kMaxTracked) warnedTracked = false;
		if(stalled.empty()) return;
		stalledTotal += stalled.size();
		if(stalled.size() > kMaxStallLines) say(DCAPI2_SEV_WARNING, "... and " + to_string(stalled.size() - kMaxStallLines) + " more downloads are stalled.");
		if(settings->notify && budget.take(1, kAlertCost)) {
			dcx::notify(*api, stalled.size() == 1 ? "Download stalled" : to_string(stalled.size()) + " downloads stalled",
				stalled.size() == 1 ? nameOf(stalled[0]) : nameOf(stalled[0]) + " and others. See the Download Butler tab.");
		}
	}

	// ---- the command (the interface thread) --------------------------------------------------------------------

	void onCommand(const string& what) {
		const auto settings = live.get();
		if(what == "rules") {
			string text = "Rules:";
			for(const auto& extension: settings->rules.order) text += " ." + extension + "=" + priorityName(settings->rules.byExtension.at(extension));
			if(settings->rules.order.empty()) text += " none for extensions";
			if(settings->rules.bigBytes) text += "; files of " + dcx::format_bytes(settings->rules.bigBytes) + " and more=lowest";
			say(DCAPI2_SEV_INFO, text);
		} else if(what == "status" || what.empty()) {
			say(DCAPI2_SEV_INFO, to_string(changed.load()) + " priorities set, " + to_string(respected.load()) + " left as somebody chose them, " +
				to_string(trackedCount.load()) + " downloads watched, " + to_string(stalledTotal.load()) + " stalls reported.");
		} else {
			say(DCAPI2_SEV_INFO, "Usage: /butler status | rules");
		}
	}

	/** Where there is a tab, there; where there is not (the daemon), the system log. */
	void say(int32_t severity, const string& line) {
		if(logTab && logTab->is_open()) {
			logTab->line(severity, line);
			return;
		}
		if(severity == DCAPI2_SEV_WARNING) api->warning(dcx::clean(line, 400));
		else api->info(dcx::clean(line, 400));
	}

	struct Applied { size_t count = 0; string example; };

	dcapi2::Host* api = nullptr;
	unique_ptr<dcx::LogTab> logTab;
	dcx::Snapshot<Settings> live;
	dcx::NotifyBudget budget;

	// Touched by the observers only, which run one at a time on the plugin's thread.
	map<string, Tracked> tracked;
	map<int, Applied> applied;
	vector<string> finishedNames;
	size_t finishedTotal = 0;
	chrono::steady_clock::time_point lastToast;
	bool warnedSound = false, warnedPriority = false, warnedTracked = false;

	// Read by the command (the interface thread).
	atomic<size_t> changed { 0 }, respected { 0 }, trackedCount { 0 }, stalledTotal { 0 };

	dcapi2::Subscription added, finished, removed, moved, secondTick, minuteTick, configChanged;
	dcapi2::Command command;
};

} // namespace

DCAPI2_PLUGIN(DownloadButler, "{1580b516-6f5c-4eea-bc1c-1a10b7d8cab9}", "Download Butler", "1.0.0",
	DCAPI2_CAP_QUEUE_READ | DCAPI2_CAP_QUEUE_WRITE | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY,
	0)

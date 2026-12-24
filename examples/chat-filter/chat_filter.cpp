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
 * Chat Filter: keeps the chat you read free of what you do not want to read, and keeps a record of what it hid.
 *
 *  - hides a message that contains a word or phrase you list;
 *  - covers listed words with asterisks and shows the rest of the message;
 *  - hides a message that a person has just posted again, and what a person posts faster than you set;
 *  - never touches what you wrote yourself, nor what people on your "never filter" list write;
 *  - writes every message it hid or changed, with the reason, to the "Chat Filter" tab, so that nothing is lost without a trace.
 *
 * What it shows of the API:
 *
 *  - interceptors of DCAPI2_EV_CHAT_IN and DCAPI2_EV_PM_IN (chat.intercept): an interceptor answers DCAPI2_PASS (leave it),
 *    DCAPI2_CONSUME (drop it) or DCAPI2_REPLACE (show the text that was set on the context instead). It runs on whichever
 *    thread received the message, inside the program's own code, so it must be quick and must not wait for the plugin's other
 *    threads. Everything it needs is ready before the message comes; what it wants to say goes to a queue that the plugin's
 *    own thread writes out once a second;
 *  - what to do about the limits of a thing that reads what strangers write: linear-time search only (no regular expressions),
 *    a bound on how many patterns there are and how long each is, a bound on how much of a message is read, a bound on what is
 *    remembered about people (a table that is cleaned and, if need be, emptied), and a bound on what is queued for the log;
 *  - a command (/chatfilter, no capability needed) and a log tab for its answers.
 *
 * Messages longer than 64 KiB are checked in their first 64 KiB only. A filter like this is a convenience for the reader, not a
 * defence: a hub operator who wants to bypass it can.
 */

#include <dcapi2.hpp>

#include "plugin_support.hpp"
#include "plugin_util.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

using std::string, std::string_view, std::to_string;
using std::array, std::deque, std::less, std::map, std::set, std::vector;
using std::make_unique, std::unique_ptr;
using std::atomic, std::lock_guard, std::memory_order_relaxed, std::mutex;
using std::max, std::min, std::remove_if, std::sort;
namespace chrono = std::chrono;

namespace {

constexpr size_t kMaxPatterns = 32;
constexpr size_t kMinPatternBytes = 2;
constexpr size_t kMaxPatternBytes = 48;
constexpr size_t kMaxAllowed = 64;
constexpr size_t kMaxScanBytes = 64 * 1024;
constexpr size_t kMaxMatches = 1000;          // places that are covered in one message
constexpr size_t kMaxPeople = 1024;           // people the plugin remembers; the table is cleaned when it is full
constexpr size_t kMaxQueued = 200;            // lines waiting for the log tab
constexpr size_t kLinesPerSecond = 40;        // what the timer writes out each second (the host takes 500 a second)
constexpr size_t kRepeatMinBytes = 12;        // "ok" said twice is not a repeat worth hiding
constexpr size_t kRemembered = 4;             // messages remembered per person, for the repeat rule
const auto kRepeatWindow = chrono::seconds(60);
const auto kFloodWindow = chrono::seconds(10);

struct Settings {
	vector<dcx::Needle> hide, mask;
	set<string, less<>> allow;                        // nicks, lower case
	bool repeats = false;
	int flood = 0;                                    // messages in ten seconds a person may post; 0: no limit
	bool privateMessages = false;
	bool record = true;

	bool any() const { return !hide.empty() || !mask.empty() || repeats || flood > 0; }
};

/** What is remembered about one person, to know a repeat and a flood. */
struct Person {
	struct Said { uint64_t hash = 0; chrono::steady_clock::time_point at; };
	deque<chrono::steady_clock::time_point> times;      // the last ten seconds, for the flood rule
	array<Said, kRemembered> said {};
	size_t saidCount = 0, saidNext = 0;
	chrono::steady_clock::time_point lastSeen;
};

enum class Seen { New, Repeat, Flood };

class Memory {
public:
	Seen note(const string& key, uint64_t hash, bool watchRepeats, int floodLimit, chrono::steady_clock::time_point now) {
		lock_guard<mutex> lock(mtx);
		auto it = people.find(key);
		if(it == people.end()) {
			if(people.size() >= kMaxPeople) makeRoom(now);
			it = people.emplace(key, Person()).first;
		}
		Person& person = it->second;
		person.lastSeen = now;
		if(floodLimit > 0) {
			while(!person.times.empty() && now - person.times.front() >= kFloodWindow) person.times.pop_front();
			if(person.times.size() >= static_cast<size_t>(floodLimit)) return Seen::Flood;
			person.times.push_back(now);
		}
		if(watchRepeats) {
			for(size_t i = 0; i < person.saidCount; ++i) {
				auto& said = person.said[i];
				if(said.hash == hash && now - said.at < kRepeatWindow) { said.at = now; return Seen::Repeat; }
			}
			person.said[person.saidNext] = { hash, now };
			person.saidNext = (person.saidNext + 1) % kRemembered;
			if(person.saidCount < kRemembered) ++person.saidCount;
		}
		return Seen::New;
	}

	void clear() {
		lock_guard<mutex> lock(mtx);
		people.clear();
	}

	size_t size() const {
		lock_guard<mutex> lock(mtx);
		return people.size();
	}

private:
	// Whoever has been quiet for a minute is forgotten; if that is not enough (an attack with a thousand names) all are.
	void makeRoom(chrono::steady_clock::time_point now) {
		for(auto it = people.begin(); it != people.end();) {
			if(now - it->second.lastSeen >= kRepeatWindow) it = people.erase(it);
			else ++it;
		}
		if(people.size() >= kMaxPeople) people.clear();
	}

	mutable mutex mtx;
	map<string, Person> people;
};

/** What a message says, so that the same words in other spacing and case are the same: lower case, one space between words. */
uint64_t fingerprint(string_view text, size_t& normalizedSize) {
	uint64_t hash = 1469598103934665603ull;       // FNV-1a
	bool pendingSpace = false, started = false;
	size_t size = 0;
	for(const char c: text) {
		if(dcx::is_space(c)) { pendingSpace = started; continue; }
		if(pendingSpace) { hash = (hash ^ ' ') * 1099511628211ull; ++size; pendingSpace = false; }
		hash = (hash ^ static_cast<unsigned char>(dcx::lower_char(c))) * 1099511628211ull;
		++size;
		started = true;
	}
	normalizedSize = size;
	return hash;
}

/** The text with the given places (sorted, not overlapping) covered by one asterisk for each character. */
string cover(string_view text, const vector<dcx::Range>& places) {
	string out;
	out.reserve(text.size());
	size_t at = 0;
	for(const auto& place: places) {
		out.append(text.substr(at, place.start - at));
		for(size_t i = place.start; i < place.end; ++i) {
			if((static_cast<unsigned char>(text[i]) & 0xC0) != 0x80) out += '*';      // one for each character, not each byte
		}
		at = place.end;
	}
	out.append(text.substr(at));
	return out;
}

class ChatFilter : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		api = &host;
		logTab = make_unique<dcx::LogTab>(host, "Chat Filter");
		readSettings();
		if(!ownNicks.start(host)) host.info("hub.read was not granted: messages you write yourself may be filtered too");

		dcapi2_status status = DCAPI2_OK;
		chat = host.intercept<dcapi2_chat_event>(DCAPI2_EV_CHAT_IN,
			[this](const dcapi2_chat_event& event, dcapi2_intercept_ctx& ctx) { return filter(event, ctx, false); }, &status);
		if(!chat) {
			host.error(string("cannot filter chat: ") + dcapi2::status_name(status));
			return status == DCAPI2_OK ? DCAPI2_E_FAIL : status;
		}
		pm = host.intercept<dcapi2_chat_event>(DCAPI2_EV_PM_IN,
			[this](const dcapi2_chat_event& event, dcapi2_intercept_ctx& ctx) { return filter(event, ctx, true); }, &status);
		if(!pm) host.warning(string("cannot filter private messages: ") + dcapi2::status_name(status));

		timer = host.observe(DCAPI2_EV_TIMER_SECOND, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_TIMER_SECOND) writeOut();
		});
		configChanged = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED) readSettings();
		});
		command = host.command("chatfilter", "Chat Filter: /chatfilter pause | resume | status | clear",
			[this](const dcapi2_command_ctx& ctx) { onCommand(dcx::trim(dcapi2::view(ctx.args))); }, &status);
		if(!command) host.warning(string("the /chatfilter command is not available: ") + dcapi2::status_name(status));

		host.info("started");
		return DCAPI2_OK;
	}

	void stop() override {
		chat.reset();
		pm.reset();
		timer.reset();
		configChanged.reset();
		command.reset();
		ownNicks.stop();
		logTab->close();
	}

private:
	// ---- settings ----------------------------------------------------------------------------------------------

	/** The patterns of one setting. What cannot be used (too short, too long, too many, not text) is counted and said. */
	vector<dcx::Needle> readPatterns(const char* key) {
		const string list = api->get_string(key).value_or("");
		size_t wanted = 0;
		for(const auto part: dcx::split(list, ';')) if(!dcx::trim(part).empty()) ++wanted;
		auto needles = dcx::parse_needles(list, ';', kMaxPatterns, kMaxPatternBytes);
		needles.erase(remove_if(needles.begin(), needles.end(), [](const dcx::Needle& n) { return n.size() < kMinPatternBytes; }), needles.end());
		if(needles.size() < wanted) {
			say(DCAPI2_SEV_WARNING, string("setting \"") + key + "\": " + to_string(wanted - needles.size()) + " of " + to_string(wanted) +
				" entries are not used (each must be " + to_string(kMinPatternBytes) + " to " + to_string(kMaxPatternBytes) +
				" bytes of text, and at most " + to_string(kMaxPatterns) + " are read)");
		}
		return needles;
	}

	void readSettings() {
		Settings settings;
		settings.hide = readPatterns("hide");
		settings.mask = readPatterns("mask");
		// (The string is kept in a variable: split() gives views into it, and a temporary would be gone before the loop began.)
		const string allowList = api->get_string("allow").value_or("");
		for(const auto nick: dcx::split(allowList, ';')) {
			const auto trimmed = dcx::trim(nick);
			if(settings.allow.size() >= kMaxAllowed) break;
			if(!trimmed.empty() && trimmed.size() <= 64 && dcx::valid_utf8(trimmed)) settings.allow.insert(dcx::to_lower(trimmed));
		}
		settings.repeats = api->get_bool("repeats").value_or(false);
		settings.flood = static_cast<int>(min<int64_t>(60, max<int64_t>(0, api->get_int("flood").value_or(0))));
		settings.privateMessages = api->get_bool("private").value_or(false);
		settings.record = api->get_bool("record").value_or(true);
		live.set(std::move(settings));
	}

	// ---- the interceptors (any thread) -----------------------------------------------------------------------------

	int32_t filter(const dcapi2_chat_event& event, dcapi2_intercept_ctx& ctx, bool privateMessage) {
		if(paused.load(memory_order_relaxed)) return DCAPI2_PASS;
		const auto settings = live.get();
		if(!settings->any() || (privateMessage && !settings->privateMessages)) return DCAPI2_PASS;
		const string_view text = dcapi2::view(event.text);
		if(text.empty()) return DCAPI2_PASS;
		const string_view nick = dcapi2::view(event.nick);
		if(ownNicks.is_mine(event.hub, nick)) return DCAPI2_PASS;
		if(!settings->allow.empty() && settings->allow.find(dcx::to_lower(nick)) != settings->allow.end()) return DCAPI2_PASS;

		const string_view scanned = dcx::truncate_utf8(text, kMaxScanBytes);
		const string lower = dcx::to_lower(scanned);

		for(const auto& needle: settings->hide) {
			if(needle.find(lower) != string_view::npos) {
				record(*settings, privateMessage, nick, text, "hidden: it contains \"" + dcx::clean(needle.text(), kMaxPatternBytes) + "\"");
				return DCAPI2_CONSUME;
			}
		}

		if(settings->repeats || settings->flood > 0) {
			size_t size = 0;
			const uint64_t hash = fingerprint(scanned, size);
			const string key = string(privateMessage ? "p" : "c") + to_string(event.hub) + '\n' + dcx::clean(dcx::to_lower(nick), 128);
			const bool watch = settings->repeats && size >= kRepeatMinBytes;
			switch(memory.note(key, hash, watch, settings->flood, chrono::steady_clock::now())) {
			case Seen::Flood:
				record(*settings, privateMessage, nick, text, "hidden: more than " + to_string(settings->flood) + " messages in ten seconds");
				return DCAPI2_CONSUME;
			case Seen::Repeat:
				record(*settings, privateMessage, nick, text, "hidden: it repeats what was just said");
				return DCAPI2_CONSUME;
			case Seen::New: break;
			}
		}

		if(!settings->mask.empty()) {
			const auto places = placesToCover(*settings, lower);
			if(!places.empty()) {
				string covered = cover(scanned, places);
				covered.append(text.substr(scanned.size()));
				// The host takes text that is UTF-8 without control characters only. If the message is not (it came from a hub that
				// sends anything) the words cannot be covered, and showing the message as it is would defeat what was asked: it is
				// hidden instead, and the list says so.
				if(!dcx::valid_plugin_text(covered) || ctx.set_text(&ctx, dcapi2::str(covered)) != DCAPI2_OK) {
					record(*settings, privateMessage, nick, text, "hidden: the words to cover could not be covered");
					return DCAPI2_CONSUME;
				}
				record(*settings, privateMessage, nick, text, "covered " + to_string(places.size()) + (places.size() == 1 ? " word" : " words"));
				return DCAPI2_REPLACE;
			}
		}
		return DCAPI2_PASS;
	}

	/** Where the words to cover are: sorted, and joined where they touch or overlap. */
	static vector<dcx::Range> placesToCover(const Settings& settings, const string& lower) {
		vector<dcx::Range> found;
		for(const auto& needle: settings.mask) {
			for(size_t from = 0; found.size() < kMaxMatches;) {
				const size_t at = needle.find(lower, from);
				if(at == string_view::npos) break;
				found.push_back({ at, at + needle.size() });
				from = at + needle.size();
			}
		}
		sort(found.begin(), found.end(), [](const dcx::Range& a, const dcx::Range& b) { return a.start < b.start; });
		vector<dcx::Range> joined;
		for(const auto& range: found) {
			if(!joined.empty() && range.start <= joined.back().end) joined.back().end = max(joined.back().end, range.end);
			else joined.push_back(range);
		}
		return joined;
	}

	/** Note what was done, for the log tab. This runs inside the program's chat code: it only puts a line in a queue. */
	void record(const Settings& settings, bool privateMessage, string_view nick, string_view text, const string& what) {
		hiddenTotal.fetch_add(1, memory_order_relaxed);
		if(!settings.record) return;
		string line = dcx::clean(nick, 48) + (privateMessage ? " (private)" : "") + " " + what + ": " + dcx::clean(text, 300);
		lock_guard<mutex> lock(queueMutex);
		if(queue.size() >= kMaxQueued) { ++notListed; return; }
		queue.push_back(std::move(line));
	}

	// ---- the plugin's own thread -------------------------------------------------------------------------------

	void writeOut() {
		vector<string> lines;
		size_t skipped = 0;
		{
			lock_guard<mutex> lock(queueMutex);
			while(!queue.empty() && lines.size() < kLinesPerSecond) {
				lines.push_back(std::move(queue.front()));
				queue.pop_front();
			}
			if(queue.empty()) { skipped = notListed; notListed = 0; }
		}
		for(const auto& line: lines) say(DCAPI2_SEV_INFO, line);
		if(skipped) say(DCAPI2_SEV_WARNING, to_string(skipped) + " more messages were filtered than could be listed.");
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

	// ---- the command (the interface thread) --------------------------------------------------------------------

	void onCommand(string_view args) {
		const string what = dcx::to_lower(args);
		if(what == "pause") {
			paused = true;
			answer("Chat Filter paused: nothing is hidden or changed until you type /chatfilter resume.");
		} else if(what == "resume") {
			paused = false;
			answer("Chat Filter is on again.");
		} else if(what == "clear") {
			memory.clear();
			answer("Chat Filter forgot who said what.");
		} else if(what == "status" || what.empty()) {
			const auto settings = live.get();
			answer(string(paused ? "Paused. " : "On. ") + to_string(settings->hide.size()) + " words to hide, " + to_string(settings->mask.size()) +
				" to cover, " + (settings->repeats ? "repeats hidden, " : "repeats shown, ") +
				(settings->flood ? "at most " + to_string(settings->flood) + " messages in ten seconds per person, " : string("no limit on how fast people post, ")) +
				to_string(hiddenTotal.load()) + " messages hidden or changed so far, " + to_string(memory.size()) + " people remembered.");
		} else {
			answer("Usage: /chatfilter pause | resume | status | clear");
		}
	}

	void answer(const string& text) {
		say(DCAPI2_SEV_INFO, text);
		if(budget.take(1, 2)) dcx::notify(*api, "Chat Filter", text);
	}

	dcapi2::Host* api = nullptr;
	unique_ptr<dcx::LogTab> logTab;
	dcx::Snapshot<Settings> live;
	dcx::OwnNicks ownNicks;
	dcx::NotifyBudget budget;
	Memory memory;
	atomic<bool> paused { false };
	atomic<uint64_t> hiddenTotal { 0 };

	mutex queueMutex;
	deque<string> queue;
	size_t notListed = 0;

	dcapi2::Subscription chat, pm, timer, configChanged;
	dcapi2::Command command;
};

} // namespace

DCAPI2_PLUGIN(ChatFilter, "{82b33619-6d66-49b1-a63c-0b0b6f8b3384}", "Chat Filter", "1.0.0",
	DCAPI2_CAP_CHAT_INTERCEPT | DCAPI2_CAP_HUB_READ | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY,
	0)

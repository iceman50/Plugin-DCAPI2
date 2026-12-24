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
 * Release Watcher: tells you when a project you use puts out a new release on GitHub.
 *
 * You list the repositories ("owner/name"); every few hours the plugin asks GitHub for the latest releases of each, one
 * repository after the other, and when the newest one is not the one it saw last time you get a notification and a line in the
 * Releases tab with the address of the release page. The first look at a repository only remembers what is there, so adding a
 * project does not announce releases from years ago. It does nothing, and asks nobody anything, until you list a repository.
 *
 * What it shows of the API:
 *
 *  - http (HTTPS GET from the hosts the manifest names: api.github.com and no other): the request is answered later, on the
 *    plugin's own thread, once, with an error, a status and a body that is valid only while the callback runs. The plugin
 *    makes one request at a time, a few in all, and gives up on a round when the network or the server refuses;
 *  - reading JSON that somebody else wrote: a real parser (mini_json.hpp) with limits on size and depth, every field checked
 *    for its type, and nothing taken from it that has not been checked (the tag is cleaned, the address must be on github.com);
 *  - building a request from the user's text: the repository is checked character by character before it is put in an
 *    address, and the address is made from nothing else;
 *  - a plugin's own stored values (cfg_set), and what it must do so the same news is not told twice across restarts;
 *  - a command (/releases) for the things you want to do at once: check now, see what is watched.
 *
 * It is polite: at most five repositories, at least an hour between looks (a day by default is plenty: GitHub allows 60 requests an
 * hour to somebody who has not signed in), and a long pause after "rate limited".
 *
 * Stopping with a request on its way: the host drops the request without calling back. dcapi2.hpp's http_get would leave the
 * object it made the callback from unreleased then, so this plugin makes its requests with the host's table and hands the
 * answer to itself: there is nothing to release, and an answer that comes after its round was given up is told by its request ID.
 */

#include <dcapi2.hpp>

#include "mini_json.hpp"
#include "plugin_support.hpp"
#include "plugin_util.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

using std::string, std::string_view, std::to_string;
using std::map, std::nullopt, std::optional, std::vector;
using std::make_unique, std::unique_ptr;
using std::atomic, std::lock_guard, std::mutex;
using std::any_of, std::max, std::min, std::none_of;

namespace {

constexpr size_t kMaxRepos = 5;
constexpr size_t kMaxOwner = 39;
constexpr size_t kMaxName = 100;
constexpr size_t kMaxTag = 100;
constexpr uint64_t kMaxBody = 2 * 1024 * 1024;
constexpr int kWarmUpSeconds = 30;                    // after the program starts: no network traffic for a little while
constexpr uint64_t kRoundTimeout = 15 * 60;           // a round that has not ended by then is given up (the host's own timeout is a minute a request)
constexpr uint64_t kPauseAfterNetworkError = 15 * 60;
constexpr uint64_t kPauseAfterRateLimit = 3600;
constexpr uint64_t kPauseAfterRefusal = 3600;
constexpr char kSeenKey[] = "seen";
constexpr char kLastCheckKey[] = "last_check";
constexpr char kGitHub[] = "https://github.com/";

struct Repo {
	string owner, name;
	string text() const { return owner + "/" + name; }
	string key() const { return dcx::to_lower(text()); }       // GitHub does not tell Owner/Repo from owner/repo
};

bool alnum(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'); }

/**
 * "owner/name", and nothing else. An owner is letters, digits and hyphens, starts with a letter or digit and has at most 39;
 * a name is letters, digits, dot, underscore and hyphen (at most 100) and is not "." or "..". Whatever passes can be put in a
 * path of an address as it is.
 */
bool parseRepo(string_view text, Repo& out) {
	text = dcx::trim(text);
	const auto slash = text.find('/');
	if(slash == string_view::npos || text.find('/', slash + 1) != string_view::npos) return false;
	const auto owner = text.substr(0, slash), name = text.substr(slash + 1);
	if(owner.empty() || owner.size() > kMaxOwner || !alnum(owner.front())) return false;
	for(const char c: owner) if(!alnum(c) && c != '-') return false;
	if(name.empty() || name.size() > kMaxName || name == "." || name == "..") return false;
	for(const char c: name) if(!alnum(c) && c != '.' && c != '_' && c != '-') return false;
	out.owner.assign(owner);
	out.name.assign(name);
	return true;
}

/** "2026-12-23T10:00:00Z", the way GitHub writes a time. Times are compared as text, so nothing else is taken (a damaged stored value included). */
bool validTimestamp(string_view s) {
	if(s.size() != 20) return false;
	for(size_t i = 0; i < s.size(); ++i) {
		const char c = s[i];
		if(i == 4 || i == 7) { if(c != '-') return false; }
		else if(i == 10) { if(c != 'T') return false; }
		else if(i == 13 || i == 16) { if(c != ':') return false; }
		else if(i == 19) { if(c != 'Z') return false; }
		else if(c < '0' || c > '9') return false;
	}
	return true;
}

struct Settings {
	vector<Repo> repos;
	unsigned intervalHours = 24;
	bool prereleases = false;
	bool notify = true;
	int rejected = 0;
};

struct Known {
	string tag, published;      // published: "2026-12-23T10:00:00Z" as GitHub writes it, or empty
};

struct Release {
	Repo repo;
	string tag, name, published, url;
};

/** The first release that is to be told about: not a draft, and not a pre-release unless those are wanted. */
optional<Release> pickRelease(const dcx::json::Value& list, const Repo& repo, bool prereleases, bool& valid) {
	valid = false;
	if(!list.is_array()) return nullopt;
	valid = true;
	for(const auto& entry: list.items) {
		if(!entry.is_object() || entry.bool_or("draft") || (entry.bool_or("prerelease") && !prereleases)) continue;
		const string tag = entry.string_or("tag_name");
		if(tag.empty() || tag.size() > kMaxTag || !dcx::valid_utf8(tag)) continue;
		Release release;
		release.repo = repo;
		release.tag = dcx::clean(tag, kMaxTag);
		release.name = dcx::clean(entry.string_or("name"), 100);
		const string published = entry.string_or("published_at");
		if(validTimestamp(published)) release.published = published;
		// The page of the release must be on GitHub: it is shown to the user, and that must not become somebody else's address.
		const string url = entry.string_or("html_url");
		if(url.size() <= 600 && dcx::iequals(string_view(url).substr(0, sizeof(kGitHub) - 1), kGitHub)) {
			bool plain = true;
			for(const char c: url) if(static_cast<unsigned char>(c) <= 0x20 || static_cast<unsigned char>(c) >= 0x7F || c == '"' || c == '<' || c == '>' || c == '\\') plain = false;
			if(plain) release.url = url;
		}
		return release;
	}
	return nullopt;
}

class ReleaseWatcher : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		api = &host;
		logTab = make_unique<dcx::LogTab>(host, "Releases");
		readSettings(false);
		loadKnown();
		lastCheck = static_cast<uint64_t>(max<int64_t>(0, host.get_int(kLastCheckKey).value_or(0)));

		dcapi2_status status = DCAPI2_OK;
		secondTick = host.observe(DCAPI2_EV_TIMER_SECOND, [this](int32_t event, const void* payload) {
			if(event == DCAPI2_EV_TIMER_SECOND) onSecond(static_cast<const dcapi2_timer_event*>(payload)->utc);
		}, nullptr, &status);
		if(!secondTick) host.warning(string("cannot watch the clock, so nothing will be checked: ") + dcapi2::status_name(status));
		configChanged = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED) readSettings(true);
		});
		command = host.command("releases", "Release Watcher: /releases check | status",
			[this](const dcapi2_command_ctx& ctx) { onCommand(dcx::to_lower(dcx::trim(dcapi2::view(ctx.args)))); }, &status);
		if(!command) host.warning(string("the /releases command is not available: ") + dcapi2::status_name(status));
		host.info("started, watching " + to_string(live.get()->repos.size()) + " repositories");
		return DCAPI2_OK;
	}

	void stop() override {
		secondTick.reset();
		configChanged.reset();
		command.reset();
		logTab->close();
	}

private:
	// ---- settings and what is remembered -----------------------------------------------------------------------

	void readSettings(bool announce) {
		Settings settings;
		const string list = api->get_string("repos").value_or("");
		for(const auto part: dcx::split(list, ';')) {
			if(dcx::trim(part).empty()) continue;
			Repo repo;
			if(!parseRepo(part, repo) || any_of(settings.repos.begin(), settings.repos.end(), [&](const Repo& r) { return r.key() == repo.key(); })) {
				++settings.rejected;
				continue;
			}
			if(settings.repos.size() >= kMaxRepos) { ++settings.rejected; continue; }
			settings.repos.push_back(std::move(repo));
		}
		settings.intervalHours = static_cast<unsigned>(min<int64_t>(168, max<int64_t>(1, api->get_int("interval_hours").value_or(24))));
		settings.prereleases = api->get_bool("prereleases").value_or(false);
		settings.notify = api->get_bool("notify").value_or(true);
		// Saving what was seen changes the configuration too, and that must not repeat the complaint: once for each text of the list.
		if(settings.rejected && list != warnedList) {
			warnedList = list;
			say(DCAPI2_SEV_WARNING, to_string(settings.rejected) + " entries of the repository list are not used: write each as owner/name, separated by ; (at most " +
				to_string(kMaxRepos) + ", each once)");
		}
		// A repository that was not in the list before is looked at soon, not at the end of the interval.
		bool added = false;
		if(announce) {
			const auto before = live.get();
			for(const auto& repo: settings.repos) {
				if(none_of(before->repos.begin(), before->repos.end(), [&](const Repo& r) { return r.key() == repo.key(); })) added = true;
			}
		}
		live.set(std::move(settings));
		if(added) forceCheck = true;
	}

	/** What was seen last time, one line for each repository: "owner/name<TAB>tag<TAB>published". Lines that are not right are skipped. */
	void loadKnown() {
		const auto text = api->get_string(kSeenKey);
		if(!text) return;
		lock_guard<mutex> lock(mtx);
		for(const auto line: dcx::split(*text, '\n')) {
			const auto fields = dcx::split(line, '\t', true);
			if(fields.size() != 3 || known.size() >= kMaxRepos * 2) continue;
			Repo repo;
			if(!parseRepo(fields[0], repo)) continue;
			known[repo.key()] = Known { dcx::clean(fields[1], kMaxTag), validTimestamp(fields[2]) ? string(fields[2]) : string() };
		}
	}

	void saveKnown() {
		string text;
		{
			lock_guard<mutex> lock(mtx);
			// Only what is still watched is kept.
			const auto settings = live.get();
			map<string, Known> keep;
			for(const auto& repo: settings->repos) {
				const auto it = known.find(repo.key());
				if(it != known.end()) keep[it->first] = it->second;
			}
			known = keep;
			for(const auto& entry: known) text += entry.first + "\t" + entry.second.tag + "\t" + entry.second.published + "\n";
		}
		auto status = api->set_string(kSeenKey, text);
		if(status == DCAPI2_OK) status = api->set_int(kLastCheckKey, static_cast<int64_t>(lastCheck));
		if(status != DCAPI2_OK) say(DCAPI2_SEV_WARNING, string("what was seen could not be saved: ") + dcapi2::status_name(status));
	}

	// ---- the clock -----------------------------------------------------------------------------------------------

	void onSecond(uint64_t utc) {
		nowUtc = utc;
		if(warmUp > 0) { --warmUp; return; }
		if(activeRound) {
			if(utc >= activeRound->startedUtc && utc - activeRound->startedUtc > kRoundTimeout) {
				// What the round has found so far is still told (and remembered): only the rest is given up.
				if(activeRound->pending) api->table()->http_cancel(api->session(), activeRound->pending);
				activeRound->pending = 0;
				activeRound->aborted = true;
				activeRound->problems.push_back("a check took too long and was given up");
				tryAfter = utc + kPauseAfterNetworkError;
				finish();
			}
			return;
		}
		if(denied || utc < pauseUntil) return;       // (a check that was asked for waits too: it stays asked for)
		const auto settings = live.get();
		if(settings->repos.empty()) { forceCheck = false; return; }
		const bool forced = forceCheck.exchange(false);
		const bool interval = utc < lastCheck || utc - lastCheck >= static_cast<uint64_t>(settings->intervalHours) * 3600;
		if(forced || (interval && utc >= tryAfter)) startRound(utc, *settings);
	}

	// ---- one round: every repository, one after the other -----------------------------------------------------------

	struct Round {
		vector<Repo> todo;
		vector<Release> news;
		vector<string> problems;
		bool prereleases = false;
		bool aborted = false;
		uint64_t startedUtc = 0;
		size_t answered = 0;
		dcapi2_id pending = 0;           // the request that is out, 0 if none
		Repo current;                    // and the repository it is about
	};

	void startRound(uint64_t utc, const Settings& settings) {
		Round round;
		round.todo.assign(settings.repos.rbegin(), settings.repos.rend());       // the first repository is the last in the list: it is popped
		round.prereleases = settings.prereleases;
		round.startedUtc = utc;
		activeRound = std::move(round);
		busy = true;
		next();
	}

	void next() {
		if(!activeRound) return;
		if(activeRound->aborted || activeRound->todo.empty()) return finish();
		const Repo repo = activeRound->todo.back();
		activeRound->todo.pop_back();
		const string url = "https://api.github.com/repos/" + repo.owner + "/" + repo.name + "/releases?per_page=10";
		// The request is made with the host's own table, not with Host::http_get: the answer is then given to this object, and nothing
		// has to be released if the plugin stops with the request on its way (the host drops it without a call).
		dcapi2_http_request request {};
		request.size = sizeof(request);
		request.url = dcapi2::str(url);
		request.max_bytes = kMaxBody;
		request.done = &ReleaseWatcher::answered;
		request.user = this;
		dcapi2_id id = 0;
		const dcapi2_status status = api->table()->http_get(api->session(), &request, &id);
		if(status != DCAPI2_OK || !id) {
			// The host will not take a request now: not for the others either, and trying again at once would only repeat this.
			if(status == DCAPI2_E_DENIED) {
				denied = true;
				activeRound->problems.push_back("the network was not allowed to this plugin (the http capability), so nothing can be checked");
			} else {
				activeRound->problems.push_back(repo.text() + ": the request was refused (" + dcapi2::status_name(status) + ")");
				tryAfter = nowUtc + kPauseAfterRefusal;
			}
			activeRound->aborted = true;
			next();
			return;
		}
		activeRound->pending = id;
		activeRound->current = repo;
	}

	/** Runs on the dispatcher thread, like everything else here, once for each request, unless the plugin stops first. */
	static void answered(dcapi2_session*, void* user, dcapi2_id request, const dcapi2_http_result* result) {
		if(!user || !result) return;
		try { static_cast<ReleaseWatcher*>(user)->onAnswer(request, *result); } catch(...) { }       // nothing may be thrown into the host
	}

	void onAnswer(dcapi2_id request, const dcapi2_http_result& result) {
		// The answer to a request of a round that was given up (it is cancelled, but the host may still say so) is not this round's.
		if(!activeRound || !request || activeRound->pending != request) return;
		activeRound->pending = 0;
		const Repo repo = activeRound->current;
		++activeRound->answered;
		const int32_t httpStatus = result.status;
		const string message = dcx::clean(dcapi2::view(result.message), 160);
		if(result.error != DCAPI2_OK || httpStatus != 200) {
			if(httpStatus == 200) {
				// GitHub answered, and the answer did not arrive whole (it was bigger than the limit, or the connection broke).
				activeRound->problems.push_back(repo.text() + ": the answer did not arrive whole" + (message.empty() ? "" : " (" + message + ")"));
			} else if(httpStatus == 404) {
				activeRound->problems.push_back(repo.text() + ": not found (is it spelled right, and public?)");
			} else if(httpStatus == 403 || httpStatus == 429) {
				activeRound->problems.push_back("GitHub is limiting the requests (status " + to_string(httpStatus) + "): the rest waits for later");
				activeRound->aborted = true;
				pauseUntil = nowUtc + kPauseAfterRateLimit;
			} else if(httpStatus == 0) {
				activeRound->problems.push_back(repo.text() + ": no answer" + (message.empty() ? "" : " (" + message + ")") + ": the rest waits for later");
				activeRound->aborted = true;
				tryAfter = nowUtc + kPauseAfterNetworkError;
			} else {
				activeRound->problems.push_back(repo.text() + ": GitHub answered with status " + to_string(httpStatus));
			}
			return next();
		}
		dcx::json::Value list;
		string error;
		dcx::json::Limits limits;
		limits.max_nodes = 100000;
		if(!dcx::json::parse(dcapi2::view(result.body), list, &error, limits)) {
			activeRound->problems.push_back(repo.text() + ": the answer could not be read (" + dcx::clean(error, 60) + ")");
			return next();
		}
		bool valid = false;
		const auto release = pickRelease(list, repo, activeRound->prereleases, valid);
		if(!valid) {
			activeRound->problems.push_back(repo.text() + ": the answer is not a list of releases");
			return next();
		}
		judge(repo, release);
		next();
	}

	/** What the newest release says about what was seen before. */
	void judge(const Repo& repo, const optional<Release>& release) {
		const string tag = release ? release->tag : string();
		const string published = release ? release->published : string();
		bool announce = false, first = false;
		{
			lock_guard<mutex> lock(mtx);
			const auto found = known.find(repo.key());
			if(found == known.end()) {
				first = true;                                           // the first look only remembers
			} else if(found->second.tag != tag && release) {
				// A different tag that is also later: not an older release that came to the top because the newest was deleted.
				announce = published.empty() || found->second.published.empty() || published > found->second.published;
			}
			if(first || announce) known[repo.key()] = Known { tag, published };
		}
		if(first) {
			say(DCAPI2_SEV_INFO, "Watching " + repo.text() + (release ? ": the latest release is " + tag : ": it has no release yet"));
		} else if(announce) {
			Release news = *release;
			if(news.name == news.tag) news.name.clear();
			activeRound->news.push_back(std::move(news));
		}
	}

	void finish() {
		if(!activeRound) return;
		Round round = std::move(*activeRound);
		activeRound.reset();
		busy = false;
		for(const auto& problem: round.problems) say(DCAPI2_SEV_WARNING, problem);
		for(const auto& news: round.news) {
			say(DCAPI2_SEV_INFO, "New release of " + news.repo.text() + ": " + news.tag + (news.name.empty() ? "" : " (" + news.name + ")") +
				(news.url.empty() ? "" : "  " + news.url));
		}
		if(!round.news.empty() && live.get()->notify) {
			string text;
			for(size_t i = 0; i < round.news.size() && i < 3; ++i) text += (i ? "; " : "") + round.news[i].repo.text() + " " + round.news[i].tag;
			if(round.news.size() > 3) text += " and " + to_string(round.news.size() - 3) + " more";
			if(budget.take(1)) dcx::notify(*api, round.news.size() == 1 ? "New release" : to_string(round.news.size()) + " new releases", text);
		}
		if(!round.aborted) lastCheck = round.startedUtc;
		saveKnown();
		say(DCAPI2_SEV_INFO, string("Checked ") + to_string(round.answered) + (round.answered == 1 ? " repository" : " repositories") +
			(round.aborted ? "; stopped early." : "."));
	}

	// ---- the command (the interface thread) --------------------------------------------------------------------

	void onCommand(const string& what) {
		if(what == "check") {
			if(live.get()->repos.empty()) {
				say(DCAPI2_SEV_INFO, "No repositories are listed: add some in the settings of Release Watcher.");
				return;
			}
			const uint64_t now = nowUtc, pause = pauseUntil;
			if(denied) {
				say(DCAPI2_SEV_WARNING, "The network was not allowed to this plugin (the http capability), so nothing can be checked.");
			} else if(busy) {
				say(DCAPI2_SEV_INFO, "A check is already running.");
			} else if(pause > now) {
				say(DCAPI2_SEV_INFO, "GitHub asked for a pause: the next check can be made in about " + to_string((pause - now + 59) / 60) + " minutes.");
			} else {
				forceCheck = true;
				say(DCAPI2_SEV_INFO, "Checking now.");
			}
		} else if(what == "status" || what.empty()) {
			const auto settings = live.get();
			if(settings->repos.empty()) {
				say(DCAPI2_SEV_INFO, "No repositories are listed: add some in the settings of Release Watcher.");
				return;
			}
			vector<string> lines;
			{
				lock_guard<mutex> lock(mtx);
				for(const auto& repo: settings->repos) {
					const auto found = known.find(repo.key());
					lines.push_back(repo.text() + ": " + (found == known.end() ? string("not looked at yet") : found->second.tag.empty() ? string("no release yet") :
						"latest " + found->second.tag + (found->second.published.empty() ? "" : ", published " + found->second.published)));
				}
			}
			for(const auto& line: lines) say(DCAPI2_SEV_INFO, line);       // (the lock is not held while the host is called)
		} else {
			say(DCAPI2_SEV_INFO, "Usage: /releases check | status");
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

	dcapi2::Host* api = nullptr;
	unique_ptr<dcx::LogTab> logTab;
	dcx::Snapshot<Settings> live;
	dcx::NotifyBudget budget;

	mutex mtx;                                  // known, which the command reads
	map<string, Known> known;                   // by Repo::key()

	// Dispatcher thread only (the observers, and the callbacks of the requests).
	optional<Round> activeRound;
	string warnedList;
	uint64_t lastCheck = 0, tryAfter = 0;
	int warmUp = kWarmUpSeconds;

	// What the command (the interface thread) also looks at or sets.
	atomic<bool> forceCheck { false };          // a check was asked for: the next second starts it
	atomic<bool> busy { false };                // a round is on its way
	atomic<bool> denied { false };              // the host will not let the plugin use the network
	atomic<uint64_t> nowUtc { 0 };              // the time of the last second
	atomic<uint64_t> pauseUntil { 0 };          // GitHub said it was asked too much: nothing is sent before this time

	dcapi2::Subscription secondTick, configChanged;
	dcapi2::Command command;
};

} // namespace

DCAPI2_PLUGIN(ReleaseWatcher, "{e48949d1-a466-443e-8ede-952e9fc5a172}", "Release Watcher", "1.0.0",
	DCAPI2_CAP_HTTP | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY,
	0)

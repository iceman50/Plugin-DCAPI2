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
 * Now Playing: tells a chat what you are listening to, on Windows and on Linux, whatever plays it.
 *
 *  - /np sends the line to the chat (or the private chat) you typed it in. /np me shows it to you alone first. /np status says what
 *    was looked at and what was found, /np players lists every player it sees, /np source pins one source, /np auto turns the
 *    announcement of every new track on or off in a hub (off in every hub until you say so), /np private stops all sharing at once,
 *    /np history and /np stats look back over this session;
 *  - where the track comes from, in an order you can change: Winamp and the windows of other players (Windows), MPRIS, the standard
 *    of Linux players: Spotify, VLC, Rhythmbox, Clementine, mpv, Strawberry, ... (Linux), VLC's web interface, MPD, a text file that
 *    something else writes, and the "listening now" of ListenBrainz and Last.fm (for a player on another computer or a phone);
 *  - what it says is a template you write: "NP: [{artist} - ]{title}[ ({album})][ {bar} {elapsed}/{length}]", with a progress bar in
 *    three styles; a second, shorter one for the automatic announcements;
 *  - privacy: words that are never shared, a private mode, browsers left out by default (what a tab plays is not what you chose to
 *    listen to), and nothing sent anywhere that you did not ask for.
 *
 * What it shows of the API:
 *
 *  - a thread of the plugin's own for everything that waits on another program (np_sources.hpp): the host's threads are never held;
 *  - the host's http_get (HTTPS, to the two hosts of the manifest) for the two listening services, driven from the dispatcher;
 *  - two sockets that are not the host's (VLC and MPD, on this computer only) and the session bus of Linux, which is a plugin's
 *    own business: the capabilities are consent for what the host does, not a fence round the process;
 *  - timers without a capability (DCAPI2_EV_TIMER_SECOND) as the plugin's clock, so that all of its timing is the host's and a test can
 *    make time pass;
 *  - commands, menus (the plugin menu, a hub, a user), a log tab, notifications and the plugin's own stored values (cfg_set: the
 *    hubs with automatic announcements are kept across runs).
 *
 * Everything a track says came from a stranger (the tags of a file somebody sent you), so it is cleaned and cut at the door
 * (sanitize), and what is sent to a chat passes finish_message(): one line, bounded, and never beginning like a command of a hub.
 * The passwords of VLC and MPD go to 127.0.0.1 only and are never logged. This plugin does not ask for net.tap.credentials, or to
 * read chat.
 */

#include <dcapi2.hpp>

#include "np_sources.hpp"
#include "plugin_support.hpp"
#include "plugin_util.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

using std::string, std::string_view, std::to_string;
using std::deque, std::map, std::pair, std::vector;
using std::make_unique, std::shared_ptr, std::unique_ptr;
using std::atomic, std::lock_guard, std::mutex;
using std::clamp, std::find, std::max, std::min, std::stable_sort;
namespace chrono = std::chrono;

namespace {

using namespace np;

constexpr char kDefaultTemplate[] = "NP: [{artist} - ]{title}[ ({album})][ {bar} {elapsed}/{length}]";
constexpr char kDefaultAnnounce[] = "NP: [{artist} - ]{title}[ ({album})]";
constexpr char kDefaultBrief[] = "[{artist} - ]{title}";

constexpr size_t kMaxHistory = 50;
constexpr size_t kMaxArtists = 200;
constexpr size_t kMaxAutoHubs = 16;
constexpr size_t kMaxAnnouncesPerHour = 30;
constexpr uint64_t kRecordAfter = 5;            // seconds a track plays before it counts as listened to (a skipped one does not)
constexpr uint64_t kAnswerTimeout = 90;         // a web request that has not been answered by then is given up
constexpr uint64_t kMaxBody = 256 * 1024;
constexpr size_t kMaxName = 64;

const char* const kSources[] = { "mpris", "winamp", "windows", "vlc", "mpd", "file", "listenbrainz", "lastfm" };

// Programs whose "player" is a web page: a tab that plays a video is not something its owner chose to tell a hub about.
const char* const kBrowsers[] = { "firefox", "chromium", "chrome", "google-chrome", "brave", "brave-browser", "vivaldi", "opera", "msedge",
	"microsoft-edge", "edge", "librewolf", "waterfox", "zen", "tor-browser", "epiphany", "falkon", "palemoon", "iexplore", "safari" };

bool knownSource(string_view id) {
	for(const char* s: kSources) if(id == s) return true;
	return false;
}

bool applicable(string_view id) {
#ifdef _WIN32
	return id != "mpris";
#else
	return id != "winamp" && id != "windows";
#endif
}

vector<string> defaultOrder() {
	vector<string> order;
	for(const char* s: kSources) if(applicable(s)) order.emplace_back(s);
	return order;
}

/** "ago" for a number of seconds: "just now", "3 min ago", "1 h 5 min ago". */
string ago(uint64_t seconds) {
	if(seconds < 10) return "just now";
	if(seconds < 60) return to_string(seconds) + " s ago";
	const uint64_t minutes = seconds / 60;
	if(minutes < 60) return to_string(minutes) + " min ago";
	return to_string(minutes / 60) + " h " + to_string(minutes % 60) + " min ago";
}

string clockOf(uint64_t seconds) {
	return clock_text(static_cast<int64_t>(min<uint64_t>(seconds, kMaxSeconds * 10)));
}

/** A name for the ignore list, as the sources spell programs: lower case, without ".exe". */
string appName(string_view text) {
	string name = dcx::to_lower(dcx::trim(text));
	if(name.size() > 4 && name.compare(name.size() - 4, 4, ".exe") == 0) name.resize(name.size() - 4);
	return name;
}

// ---- what the plugin has read from its settings -----------------------------------------------------------------

struct Settings {
	Template announce, full, brief;
	BarStyle bar = BarStyle::Ascii;
	shared_ptr<const SourceConfig> sources = dcx::share<const SourceConfig>();
	vector<string> ignored;
	vector<dcx::Needle> hide;
	int interval = 2;
	bool notify = false, tab = true, isPrivate = false, announceAsAction = false;
	uint64_t announceAfter = 10, announceGap = 60;
	// The two listening services.
	string lbUser, lfUser, lfKey;
	uint64_t serviceInterval = 30;

	bool ignores(string_view app) const {
		return find(ignored.begin(), ignored.end(), app) != ignored.end();
	}
};

/** What a listening service last said. */
struct Remote {
	bool have = false;
	Track track;
	Clock::time_point at {};
	string note;
	bool asked = false;
};

/** The best guess of what plays, made from what every source last said. */
struct Now {
	bool have = false;           // `track` is something that can be shown (a title, and not stopped)
	bool hidden = false;         // ... but the user's list says not to share it
	Track track;
	vector<Track> all;           // everything seen, best first
	vector<string> ignoredApps;
	vector<Report> reports;
};

struct HistoryEntry {
	uint64_t utc = 0;
	string text;
};

struct Memory {
	deque<HistoryEntry> history;
	map<string, unsigned> artists;
	uint64_t tracks = 0, seconds = 0;
};

// ---- the plugin --------------------------------------------------------------------------------------------------

class NowPlaying : public dcapi2::Plugin {
public:
	NowPlaying() : poller([this] { return live.get()->sources; }) { }

	dcapi2_status start(dcapi2::Host& host) override {
		api = &host;
		briefTemplate = Template::parse(kDefaultBrief);
		logTab = make_unique<dcx::LogTab>(host, "Now Playing");
		loadAutoHubs();
		readSettings();
		poller.start();

		dcapi2_status status = DCAPI2_OK;
		secondTick = host.observe(DCAPI2_EV_TIMER_SECOND, [this](int32_t event, const void* payload) {
			if(event == DCAPI2_EV_TIMER_SECOND) tick(static_cast<const dcapi2_timer_event*>(payload)->utc);
		}, nullptr, &status);
		if(!secondTick) host.warning(string("cannot watch the clock, so nothing will be announced or asked of a web service: ") + dcapi2::status_name(status));
		configChanged = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED) readSettings();
		});
		const auto help = "Now Playing: /np (send what plays to this chat) | me | status | players | source | auto | private | history | stats | help";
		npCommand = host.command("np", help, [this](const dcapi2_command_ctx& ctx) { onCommand(ctx); }, &status);
		if(!npCommand) host.warning(string("the /np command is not available: ") + dcapi2::status_name(status));
		longCommand = host.command("nowplaying", help, [this](const dcapi2_command_ctx& ctx) { onCommand(ctx); });

		addMenu(pluginItem, DCAPI2_MENU_PLUGINS, "Now Playing: what plays now?", [this](const dcapi2_menu_ctx& ctx) { onMenuShow(ctx); });
		addMenu(shareItem, DCAPI2_MENU_HUB, "Now Playing: share here", [this](const dcapi2_menu_ctx& ctx) { onMenuShare(ctx.hub, 0); });
		addMenu(autoOnItem, DCAPI2_MENU_HUB, "Now Playing: announce every track here", [this](const dcapi2_menu_ctx& ctx) { setAuto(ctx.hub, true, ctx.hub); });
		addMenu(autoOffItem, DCAPI2_MENU_HUB, "Now Playing: stop announcing here", [this](const dcapi2_menu_ctx& ctx) { setAuto(ctx.hub, false, ctx.hub); });
		addMenu(userItem, DCAPI2_MENU_USER, "Now Playing: send to this user", [this](const dcapi2_menu_ctx& ctx) { onMenuShare(ctx.hub, ctx.user); });
		host.info("started");
		return DCAPI2_OK;
	}

	void stop() override {
		// First what can call into the plugin from the host's threads, then the thread of its own.
		secondTick.reset();
		configChanged.reset();
		npCommand.reset();
		longCommand.reset();
		pluginItem.reset(); shareItem.reset(); autoOnItem.reset(); autoOffItem.reset(); userItem.reset();
		for(Feed& feed: feeds) {
			if(feed.pending && api) api->http_cancel(feed.pending);
			feed.pending = 0;
		}
		poller.stop();
		if(logTab) logTab->close();
	}

private:
	// ---- settings (any thread) -------------------------------------------------------------------------------------

	void readSettings() {
		Settings s;
		vector<string> problems;
		auto text = [this](const char* key, const char* fallback) { return api->get_string(key).value_or(fallback); };
		auto number = [this](const char* key, int64_t fallback, int64_t low, int64_t high) {
			return clamp<int64_t>(api->get_int(key).value_or(fallback), low, high);
		};

		vector<string> templateProblems;
		s.full = Template::parse(text("template", kDefaultTemplate), &templateProblems);
		if(s.full.empty()) s.full = Template::parse(kDefaultTemplate);
		s.announce = Template::parse(text("announce_template", kDefaultAnnounce), &templateProblems);
		if(s.announce.empty()) s.announce = Template::parse(kDefaultAnnounce);
		for(const auto& p: templateProblems) problems.push_back("template: " + p);
		s.brief = briefTemplate;
		s.bar = bar_style_by_name(text("bar_style", "ascii"));

		auto config = dcx::share<SourceConfig>();
		vector<string> order;
		// (The text is kept in a variable: the parts are views into it, and a temporary in the head of a loop is gone before the first round.)
		const string sourcesText = text("sources", "");
		for(const auto part: dcx::split(dcx::truncate_utf8(sourcesText, 400), ',')) {
			const string id = dcx::to_lower(dcx::trim(part));
			if(!knownSource(id)) { problems.push_back("sources: " + dcx::clean(id, 20) + " is not a source (" + "mpris, winamp, windows, vlc, mpd, file, listenbrainz, lastfm)"); continue; }
			if(!applicable(id) || find(order.begin(), order.end(), id) != order.end()) continue;
			order.push_back(id);
		}
		if(order.empty()) order = defaultOrder();
		const string pin = dcx::to_lower(dcx::trim(text("source", "")));
		if(!pin.empty() && (!knownSource(pin) || !applicable(pin))) problems.push_back("source: " + dcx::clean(pin, 20) + " is not a source here: every source is used");
		if(!pin.empty() && knownSource(pin) && applicable(pin)) {
			config->pin = pin;
			config->order = { pin };
		} else {
			config->order = order;
		}
		config->vlc_port = static_cast<uint16_t>(number("vlc_port", 8080, 1, 65535));
		config->vlc_password = text("vlc_password", "");
		config->mpd_port = static_cast<uint16_t>(number("mpd_port", 6600, 0, 65535));
		config->mpd_password = text("mpd_password", "");
		config->file_path = text("file_path", "");
		string patternProblem;
		if(!Pattern::compile(text("file_pattern", "{track}"), config->file_pattern, &patternProblem)) {
			problems.push_back("file_pattern: " + patternProblem + " ({track} is used)");
			Pattern::compile("{track}", config->file_pattern);
		}
		auto rules = dcx::share<TitleRules>();
		vector<string> ruleProblems;
		rules->set_custom(text("title_rules", ""), &ruleProblems);
		for(const auto& p: ruleProblems) problems.push_back(p);
		config->rules = rules;
		s.sources = config;

		const string ignoreText = text("ignore_players", "");
		for(const auto part: dcx::split(dcx::truncate_utf8(ignoreText, 600), ',')) {
			const string name = appName(part);
			if(!name.empty() && name.size() <= 40 && s.ignored.size() < 48) s.ignored.push_back(name);
		}
		if(!api->get_bool("browsers").value_or(false)) for(const char* b: kBrowsers) s.ignored.push_back(b);
		s.hide = dcx::parse_needles(text("hide", ""), ',', 32, 60);

		s.interval = static_cast<int>(number("interval", 2, 1, 30));
		s.notify = api->get_bool("notify").value_or(false);
		s.tab = api->get_bool("history").value_or(true);
		s.isPrivate = api->get_bool("private").value_or(false);
		s.announceAfter = static_cast<uint64_t>(number("auto_after", 10, 3, 120));
		s.announceGap = static_cast<uint64_t>(number("auto_gap", 60, 10, 3600));
		s.announceAsAction = api->get_bool("auto_me").value_or(false);

		s.lbUser = serviceName(text("listenbrainz_user", ""));
		s.lfUser = serviceName(text("lastfm_user", ""));
		s.lfKey = apiKey(text("lastfm_key", ""));
		s.serviceInterval = static_cast<uint64_t>(number("scrobble_interval", 30, 20, 600));

		report(problems);
		const int interval = s.interval;
		live.set(std::move(s));
		denied = false;
		poller.set_interval(chrono::seconds(interval));
		poller.poke();
	}

	/** A user name for a web service: no control characters, valid UTF-8, not long. Anything else is "no name". */
	static string serviceName(const string& raw) {
		const string name(dcx::trim(raw));
		if(name.empty() || name.size() > kMaxName || !dcx::valid_utf8(name) || !net::plain_line(name)) return {};
		return name;
	}
	static string apiKey(const string& raw) {
		const string key(dcx::trim(raw));
		if(key.size() > 64) return {};
		for(const char c: key) if(!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return {};
		return key;
	}

	/** Tell the user what is wrong with the settings, once for each wrong thing (this runs on every change of a setting). */
	void report(const vector<string>& problems) {
		string all;
		for(const auto& p: problems) all += p + "; ";
		lock_guard<mutex> lock(reportMutex);
		if(all == lastProblems) return;
		lastProblems = all;
		for(const auto& p: problems) api->warning(dcx::clean(p, 300));
	}

	// ---- what plays (any thread: it only reads snapshots) -----------------------------------------------------------

	Now compute(const Settings& settings, string_view incumbent) const {
		Now now;
		const auto clock = Clock::now();
		const auto reading = poller.latest();
		vector<Track> seen;
		if(reading) {
			now.reports = reading->reports;
			const int64_t age = chrono::duration_cast<chrono::seconds>(clock - reading->at).count();
			for(Track t: reading->tracks) {
				if(settings.ignores(t.app)) { now.ignoredApps.push_back(t.app); continue; }
				if(t.state == State::Playing && t.position_s >= 0 && age > 0) {
					t.position_s += age;                  // the position was read some time ago
					if(t.length_s >= 0) t.position_s = min(t.position_s, t.length_s);
				}
				seen.push_back(std::move(t));
			}
		}
		const Settings& s = settings;
		const uint64_t freshFor = s.serviceInterval * 3 + 15;
		for(size_t i = 0; i < 2; ++i) {
			const char* id = feeds[i].id;
			const string& user = i == 0 ? s.lbUser : s.lfUser;
			if(user.empty() || (i == 1 && s.lfKey.empty()) || !s.sources->uses(id)) continue;
			const auto remote = feeds[i].result.get();
			if(!remote->have || s.ignores(remote->track.app)) continue;
			if(chrono::duration_cast<chrono::seconds>(clock - remote->at).count() > static_cast<int64_t>(freshFor)) continue;
			seen.push_back(remote->track);
		}
		const auto& order = s.sources->order;
		auto rank = [&](const Track& t) { return t.active() ? static_cast<int>(t.state) : static_cast<int>(State::Stopped); };
		auto place = [&](const Track& t) {
			const auto at = find(order.begin(), order.end(), t.source);
			return static_cast<size_t>(at - order.begin());
		};
		stable_sort(seen.begin(), seen.end(), [&](const Track& a, const Track& b) {
			if(rank(a) != rank(b)) return rank(a) > rank(b);
			const bool aKept = !incumbent.empty() && a.app == incumbent, bKept = !incumbent.empty() && b.app == incumbent;
			if(aKept != bKept) return aKept;
			return place(a) < place(b);
		});
		now.all = std::move(seen);
		if(!now.all.empty() && now.all.front().active()) {
			now.have = true;
			now.track = now.all.front();
			now.hidden = hidden_by(now.track, s.hide);
		}
		return now;
	}

	string say(const Template& t, const Track& track, const Settings& s) const {
		return finish_message(t.render(track, s.bar));
	}

	static bool playing(const Track& t) { return t.state == State::Playing || t.state == State::Unknown; }

	// ---- the clock of the plugin (the dispatcher thread) ---------------------------------------------------------------

	void tick(uint64_t utc) {
		const auto settings = live.get();
		const Now now = compute(*settings, *incumbentApp.get());
		const uint64_t before = lastUtc.load();
		lastUtc.store(utc);
		if(now.have && !now.hidden) incumbentApp.set(now.track.app);

		const bool listening = now.have && !now.hidden && playing(now.track);
		if(listening && before != 0 && utc > before) {
			lock_guard<mutex> lock(memoryMutex);
			memory.seconds += min<uint64_t>(utc - before, 5);
		}
		const string id = listening ? identity(now.track) : string();
		if(id != candidateKey || utc < since) {
			candidateKey = id;
			since = utc;
			recorded = false;
		}
		if(listening) {
			if(!recorded && utc - since >= kRecordAfter) {
				recorded = true;
				record(now.track, utc, *settings);
			}
			if(announcedKey != id && utc - since >= settings->announceAfter) {
				announcedKey = id;                 // (also when nothing is sent: turning sharing on later does not announce an old track;
				                                 //  a track that is paused and played on, or looped, is not announced twice either)
				if(!settings->isPrivate) announce(now.track, utc, *settings);
			}
		}
		askServices(utc, *settings);
	}

	void record(const Track& t, uint64_t utc, const Settings& s) {
		const string brief = s.brief.render(t, s.bar);
		const string line = brief + (t.player.empty() ? string() : "   [" + t.player + "]");
		{
			lock_guard<mutex> lock(memoryMutex);
			memory.history.push_back({ utc, brief });
			while(memory.history.size() > kMaxHistory) memory.history.pop_front();
			++memory.tracks;
			const string artist = t.artist.empty() ? string() : t.artist;
			if(!artist.empty() && (memory.artists.count(artist) || memory.artists.size() < kMaxArtists)) ++memory.artists[artist];
		}
		if(s.tab && logTab) logTab->line(DCAPI2_SEV_INFO, line);
		if(s.notify && budget.take(1)) dcx::notify(*api, "Now playing", brief);
	}

	void announce(const Track& t, uint64_t utc, const Settings& s) {
		const auto hubs = autoHubs.get();
		if(hubs->empty()) return;
		const string text = say(s.announce, t, s);
		if(text.empty()) return;
		for(const string& url: *hubs) {
			const auto id = api->find_hub(url);
			if(!id) continue;                                   // not open at the moment
			const auto hub = api->hub(*id);
			if(!hub || !(hub->flags & DCAPI2_HUBF_CONNECTED)) continue;
			Announced& state = announced(url);
			while(!state.times.empty() && (utc < state.times.front() || utc - state.times.front() >= 3600)) state.times.pop_front();
			if(!state.times.empty() && (utc < state.times.back() || utc - state.times.back() < s.announceGap)) continue;
			if(state.times.size() >= kMaxAnnouncesPerHour) continue;
			if(api->chat_send(*id, text, s.announceAsAction) == DCAPI2_OK) state.times.push_back(utc);
		}
	}

	struct Announced { deque<uint64_t> times; };

	Announced& announced(const string& url) {
		if(hubState.size() >= 64 && !hubState.count(url)) hubState.clear();
		return hubState[url];
	}

	// ---- ListenBrainz and Last.fm (the dispatcher thread) ---------------------------------------------------------------

	struct Feed {
		const char* id;
		const char* name;
		dcx::Snapshot<Remote> result;
		dcapi2_id pending = 0;
		uint64_t sentAt = 0, next = 0;
		unsigned fails = 0;
	};

	void askServices(uint64_t utc, const Settings& s) {
		for(size_t i = 0; i < 2; ++i) {
			Feed& feed = feeds[i];
			if(feed.pending) {
				if(utc >= feed.sentAt && utc - feed.sentAt < kAnswerTimeout) continue;
				api->http_cancel(feed.pending);                       // not answered in a minute and a half: given up
				feed.pending = 0;
				failed(feed, utc, s, "no answer");
				continue;
			}
			const string& user = i == 0 ? s.lbUser : s.lfUser;
			if(user.empty() || (i == 1 && s.lfKey.empty()) || !s.sources->uses(feed.id) || denied) continue;
			if(utc < feed.next && feed.next - utc <= 3600) continue;
			string url;
			if(i == 0) url = "https://api.listenbrainz.org/1/user/" + net::url_encode(user) + "/playing-now";
			else url = "https://ws.audioscrobbler.com/2.0/?method=user.getrecenttracks&user=" + net::url_encode(user) + "&api_key=" + net::url_encode(s.lfKey) + "&limit=1&format=json";
			// The request is made with the host's own table, as the Release Watcher's are: the answer is handed to this object, and
			// nothing is left unreleased if the plugin stops with a request on its way.
			dcapi2_http_request request {};
			request.size = sizeof(request);
			request.url = dcapi2::str(url);
			request.max_bytes = kMaxBody;
			request.done = &NowPlaying::answered;
			request.user = this;
			dcapi2_id id = 0;
			const dcapi2_status status = api->table()->http_get(api->session(), &request, &id);
			if(status != DCAPI2_OK || !id) {
				if(status == DCAPI2_E_DENIED) {
					denied = true;
					api->warning("the network was not allowed to this plugin (the http capability), so " + string(feed.name) + " is not asked");
				}
				failed(feed, utc, s, string("the request was refused (") + dcapi2::status_name(status) + ")");
				continue;
			}
			feed.pending = id;
			feed.sentAt = utc;
		}
	}

	static void answered(dcapi2_session*, void* user, dcapi2_id request, const dcapi2_http_result* result) {
		if(!user || !result) return;
		try { static_cast<NowPlaying*>(user)->onAnswer(request, *result); } catch(...) { }       // nothing may be thrown into the host
	}

	void onAnswer(dcapi2_id request, const dcapi2_http_result& result) {
		Feed* feed = nullptr;
		for(Feed& f: feeds) if(request && f.pending == request) feed = &f;
		if(!feed) return;                                           // a request that was given up
		feed->pending = 0;
		const uint64_t utc = lastUtc.load();
		const auto settings = live.get();
		if(result.error != DCAPI2_OK || result.status != 200) {
			string why = result.status == 404 ? "that user was not found" : result.status == 429 || result.status == 403 ? "it is limiting the requests"
				: result.status == 401 || result.status == 400 ? "it refused the request (check the name and the key)" : result.status ? "it answered with status " + to_string(result.status) : "no answer";
			if(result.status == 429 || result.status == 403) feed->fails = max(feed->fails, 3u);
			failed(*feed, utc, *settings, why);
			return;
		}
		feed->fails = 0;
		feed->next = utc + settings->serviceInterval;
		Remote remote;
		remote.asked = true;
		remote.at = Clock::now();
		Track t;
		const string_view body = dcapi2::view(result.body);
		const bool found = feed == &feeds[0] ? net::parse_listenbrainz(body, t) : net::parse_lastfm(body, t);
		if(found) {
			t.source = feed->id;
			t.app = feed->id;
			t.player = feed->name;
			t.state = State::Playing;
			sanitize(t);
			remote.have = t.active();
		}
		remote.note = remote.have ? "something is playing" : "nothing is playing";
		if(remote.have) remote.track = std::move(t);
		feed->result.set(std::move(remote));
	}

	void failed(Feed& feed, uint64_t utc, const Settings& s, const string& why) {
		++feed.fails;
		const uint64_t wait = min<uint64_t>(900, s.serviceInterval << min(feed.fails, 5u));
		feed.next = utc + wait;
		Remote remote;
		remote.asked = true;
		remote.note = why + " (trying again in " + clockOf(wait) + ")";
		feed.result.set(std::move(remote));
	}

	// ---- the user (the interface thread) --------------------------------------------------------------------------------

	/** Say something to the user alone: in the chat window it was asked in, or else in the log. */
	void tell(dcapi2_id hub, const string& text) {
		const string line = dcx::clean(text, 900);
		if(hub && api->chat_local(hub, line) == DCAPI2_OK) return;
		api->info(line);
		if(logTab) logTab->line(DCAPI2_SEV_INFO, line);
	}

	static string describe(const Track& t, const Template& brief, BarStyle bar) {
		string out = brief.render(t, bar);
		if(!t.player.empty()) out += "   [" + t.player + "]";
		return out;
	}

	void onCommand(const dcapi2_command_ctx& ctx) {
		string args(dcx::trim(dcapi2::view(ctx.args)));
		if(args.size() > 200 || !dcx::valid_utf8(args)) { tell(ctx.hub, "Usage: /np help"); return; }
		const size_t space = args.find(' ');
		const string verb = dcx::to_lower(space == string::npos ? args : args.substr(0, space));
		const string rest = space == string::npos ? string() : string(dcx::trim(string_view(args).substr(space + 1)));
		if(verb.empty()) return share(ctx.hub, ctx.user, false);
		if(verb == "anyway") return share(ctx.hub, ctx.user, true);
		if(verb == "me" || verb == "show" || verb == "preview") return preview(ctx.hub);
		if(verb == "status") return status(ctx.hub);
		if(verb == "players") return players(ctx.hub);
		if(verb == "source") return source(ctx.hub, rest);
		if(verb == "auto") return autoCommand(ctx.hub, rest);
		if(verb == "private") return privateCommand(ctx.hub, rest);
		if(verb == "history") return history(ctx.hub, rest);
		if(verb == "stats") return stats(ctx.hub);
		if(verb == "help") return help(ctx.hub);
		tell(ctx.hub, "Usage: /np | /np me | status | players | source [id] | auto [on|off] | private [on|off] | history [n] | stats | help");
	}

	/** Send what plays to a chat (`user` != 0: to that person in private) when it is allowed and there is something to say. */
	void share(dcapi2_id hub, dcapi2_id user, bool anyway) {
		const auto settings = live.get();
		const Now now = compute(*settings, *incumbentApp.get());
		const string where = user ? "to that user" : "to this chat";
		if(!hub && !user) { tell(0, "Type /np in a chat window: that is where it is sent."); return; }
		if(settings->isPrivate) { tell(hub, "Private mode is on: nothing is shared. (/np private off turns it off; /np me shows what you play.)"); return; }
		if(!now.have) { tell(hub, "Nothing is playing. (/np status says what was looked at.)"); return; }
		if(now.hidden) { tell(hub, "What plays is on your hide list: nothing was sent."); return; }
		if(!playing(now.track) && !anyway) {
			tell(hub, string(now.track.player.empty() ? "The player" : now.track.player) + " is paused: nothing was sent. (/np anyway sends it all the same.)");
			return;
		}
		const string text = say(settings->full, now.track, *settings);
		if(text.empty()) { tell(hub, "Your template makes no text for this track. (See the template setting.)"); return; }
		const dcapi2_status status = user ? api->pm_send(user, text) : api->chat_send(hub, text);
		if(status != DCAPI2_OK) tell(hub, string("Nothing was sent ") + where + ": " + dcapi2::status_name(status));
	}

	void preview(dcapi2_id hub) {
		const auto settings = live.get();
		const Now now = compute(*settings, *incumbentApp.get());
		if(!now.have) { tell(hub, "Nothing is playing. (/np status says what was looked at.)"); return; }
		const string text = say(settings->full, now.track, *settings);
		string extra;
		if(now.hidden) extra = "   (on your hide list: not shared)";
		else if(settings->isPrivate) extra = "   (private mode: not shared)";
		else if(!playing(now.track)) extra = "   (paused)";
		tell(hub, "It would say: " + (text.empty() ? string("(nothing: the template gives no text)") : text) + extra);
	}

	void status(dcapi2_id hub) {
		const auto settings = live.get();
		const Now now = compute(*settings, *incumbentApp.get());
		if(now.have) {
			tell(hub, string(playing(now.track) ? "Playing" : "Paused") + ": " + (now.hidden ? string("(hidden by your list)") : describe(now.track, settings->brief, settings->bar)) + "  via " + now.track.source);
		} else {
			tell(hub, "Nothing is playing.");
		}
		string order;
		for(const auto& id: settings->sources->order) order += (order.empty() ? "" : ", ") + id;
		tell(hub, "Sources: " + order + (settings->sources->pin.empty() ? string() : "   (only " + settings->sources->pin + ": /np source auto for all)"));
		for(const Report& r: now.reports) {
			tell(hub, "  " + r.source + ": " + (r.found ? to_string(r.found) + " found" : string("nothing")) + (r.note.empty() ? "" : " - " + r.note));
		}
		for(size_t i = 0; i < 2; ++i) {
			const string& user = i == 0 ? settings->lbUser : settings->lfUser;
			if(user.empty() || (i == 1 && settings->lfKey.empty()) || !settings->sources->uses(feeds[i].id)) continue;
			const auto remote = feeds[i].result.get();
			tell(hub, string("  ") + feeds[i].id + ": " + (remote->asked ? remote->note : string("not asked yet")));
		}
		const auto hubs = autoHubs.get();
		tell(hub, string("Private mode: ") + (settings->isPrivate ? "on" : "off") + "   Automatic announcements: " + (hubs->empty() ? string("off everywhere") : "on in " + to_string(hubs->size()) + (hubs->size() == 1 ? " hub" : " hubs")));
	}

	void players(dcapi2_id hub) {
		const auto settings = live.get();
		const Now now = compute(*settings, *incumbentApp.get());
		if(now.all.empty() && now.ignoredApps.empty()) { tell(hub, "No player was found. (/np status says what each source answered.)"); return; }
		size_t n = 0;
		for(const Track& t: now.all) {
			if(++n > 12) break;
			const char* state = !t.active() ? "idle" : playing(t) ? "playing" : "paused";
			tell(hub, to_string(n) + ". " + (t.player.empty() ? t.app : t.player) + " (" + t.source + "): " + state + (t.active() ? "  " + describe(t, settings->brief, settings->bar) : string()));
		}
		if(!now.ignoredApps.empty()) {
			string names;
			for(const auto& a: now.ignoredApps) names += (names.empty() ? "" : ", ") + a;
			tell(hub, "Left out: " + dcx::clean(names, 200) + " (the ignore list; browsers are left out unless the setting says otherwise)");
		}
	}

	void source(dcapi2_id hub, const string& rest) {
		const string id = dcx::to_lower(rest);
		if(id.empty()) {
			const auto settings = live.get();
			string all;
			for(const char* s: kSources) if(applicable(s)) all += (all.empty() ? "" : ", ") + string(s);
			tell(hub, settings->sources->pin.empty() ? "Every source in your list is used. Pin one with /np source <" + all + ">." : "Only " + settings->sources->pin + " is used. /np source auto goes back to all.");
			return;
		}
		if(id == "auto" || id == "all") {
			api->set_string("source", "");
			readSettings();
			tell(hub, "Every source in your list is used.");
			return;
		}
		if(!knownSource(id) || !applicable(id)) { tell(hub, "That is not a source here. Try: " + string(applicable("mpris") ? "mpris" : "winamp, windows") + ", vlc, mpd, file, listenbrainz, lastfm."); return; }
		api->set_string("source", id);
		readSettings();
		tell(hub, "Only " + id + " is used now. (/np source auto goes back to all.)");
	}

	void privateCommand(dcapi2_id hub, const string& rest) {
		const string word = dcx::to_lower(rest);
		if(word == "on" || word == "off") {
			api->set_bool("private", word == "on");
			readSettings();
		} else if(!word.empty()) {
			tell(hub, "Usage: /np private [on|off]");
			return;
		}
		tell(hub, live.get()->isPrivate ? "Private mode is on: nothing is shared, by /np or automatically." : "Private mode is off.");
	}

	void autoCommand(dcapi2_id hub, const string& rest) {
		const string word = dcx::to_lower(rest);
		if(!hub) { tell(0, "Type /np auto in a hub window: it is for that hub."); return; }
		if(word == "on" || word == "off") { setAuto(hub, word == "on", hub); return; }
		if(!word.empty()) { tell(hub, "Usage: /np auto [on|off]"); return; }
		const auto info = api->hub(hub);
		const auto hubs = autoHubs.get();
		const bool here = info && find(hubs->begin(), hubs->end(), info->url) != hubs->end();
		tell(hub, string("Automatic announcements in this hub: ") + (here ? "on" : "off") + ". (/np auto on | off)");
	}

	/** Turn the announcement of every new track on or off for a hub; the answer goes to the window `answerIn`. */
	void setAuto(dcapi2_id hub, bool on, dcapi2_id answerIn) {
		const auto info = api->hub(hub);
		if(!info || info->url.empty() || info->url.size() > 300 || !dcx::valid_utf8(info->url)) { tell(answerIn, "That hub is not known (is it connected?)."); return; }
		bool full = false;
		{
			// (The list is stored and published under one lock, so that two clicks at once cannot lose one of them; the user is told after it.)
			lock_guard<mutex> lock(autoMutex);
			vector<string> hubs = *autoHubs.get();
			const auto at = find(hubs.begin(), hubs.end(), info->url);
			if(on && at == hubs.end()) {
				if(hubs.size() >= kMaxAutoHubs) full = true;
				else hubs.push_back(info->url);
			} else if(!on && at != hubs.end()) {
				hubs.erase(at);
			}
			if(!full) {
				string stored;
				for(const auto& h: hubs) stored += h + "\n";
				api->set_string("state.auto", stored);
				autoHubs.set(std::move(hubs));
			}
		}
		if(full) { tell(answerIn, "Automatic announcements are limited to 16 hubs."); return; }
		tell(answerIn, on ? "From now on every new track is announced in this hub, after it has played " + to_string(live.get()->announceAfter) + " s (at most once in " + to_string(live.get()->announceGap) + " s, and 30 an hour). /np auto off stops it."
			: "Automatic announcements are off in this hub.");
	}

	void loadAutoHubs() {
		vector<string> hubs;
		const string stored = api->get_string("state.auto").value_or("");
		for(const auto part: dcx::split(dcx::truncate_utf8(stored, 20000), '\n')) {
			const string url(dcx::trim(part));
			if(!url.empty() && url.size() <= 300 && dcx::valid_utf8(url) && hubs.size() < kMaxAutoHubs) hubs.push_back(url);
		}
		autoHubs.set(std::move(hubs));
	}

	void history(dcapi2_id hub, const string& rest) {
		int64_t count = 5;
		if(!rest.empty() && (!dcx::parse_i64(rest, count) || count < 1)) { tell(hub, "Usage: /np history [how many, up to 20]"); return; }
		count = min<int64_t>(count, 20);
		vector<HistoryEntry> entries;
		{
			lock_guard<mutex> lock(memoryMutex);
			for(auto it = memory.history.rbegin(); it != memory.history.rend() && static_cast<int64_t>(entries.size()) < count; ++it) entries.push_back(*it);
		}
		if(entries.empty()) { tell(hub, "Nothing has been played since the plugin started (a track counts after " + to_string(kRecordAfter) + " s)."); return; }
		const uint64_t now = lastUtc.load();
		size_t n = 0;
		for(const auto& e: entries) tell(hub, to_string(++n) + ". " + e.text + "   (" + (now >= e.utc ? ago(now - e.utc) : string("earlier")) + ")");
	}

	void stats(dcapi2_id hub) {
		uint64_t tracks = 0, seconds = 0;
		vector<pair<string, unsigned>> top;
		{
			lock_guard<mutex> lock(memoryMutex);
			tracks = memory.tracks;
			seconds = memory.seconds;
			top.assign(memory.artists.begin(), memory.artists.end());
		}
		stable_sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
		string text = "This session: " + to_string(tracks) + (tracks == 1 ? " track, " : " tracks, ") + clockOf(seconds) + " of listening";
		if(!top.empty()) {
			text += ". Most played: ";
			for(size_t i = 0; i < top.size() && i < 3; ++i) text += (i ? ", " : "") + top[i].first + " (" + to_string(top[i].second) + ")";
		}
		tell(hub, text);
	}

	void help(dcapi2_id hub) {
		tell(hub, "/np sends what you play to this chat. /np me shows you what it would say. /np anyway sends it even when paused.");
		tell(hub, "/np status: what each source found. /np players: every player seen. /np source [id|auto]: use one source only.");
		tell(hub, "/np auto [on|off]: announce every new track in this hub (off until you say so). /np private [on|off]: share nothing.");
		tell(hub, "/np history [n], /np stats: this session. The template, the sources and the words that are never shared are in the settings.");
	}

	// ---- menus (the interface thread) -------------------------------------------------------------------------------

	template<class F> void addMenu(dcapi2::MenuItem& item, int32_t menu, const char* label, F fn) {
		dcapi2_status status = DCAPI2_OK;
		item = api->menu_add(menu, label, std::move(fn), {}, &status);
		if(!item && status != DCAPI2_E_UNSUPPORTED && status != DCAPI2_E_DENIED) api->warning(string("cannot add the menu item \"") + label + "\": " + dcapi2::status_name(status));
	}

	void onMenuShow(const dcapi2_menu_ctx& ctx) { preview(ctx.hub); }
	void onMenuShare(dcapi2_id hub, dcapi2_id user) { share(hub, user, false); }

	// ---- the state ---------------------------------------------------------------------------------------------------

	dcapi2::Host* api = nullptr;
	Template briefTemplate;
	dcx::Snapshot<Settings> live;
	dcx::Snapshot<string> incumbentApp;
	dcx::Snapshot<vector<string>> autoHubs;
	Poller poller;
	unique_ptr<dcx::LogTab> logTab;
	dcx::NotifyBudget budget;

	Feed feeds[2] = { { "listenbrainz", "ListenBrainz", {}, 0, 0, 0, 0 }, { "lastfm", "Last.fm", {}, 0, 0, 0, 0 } };
	atomic<bool> denied { false };          // the network was refused: nothing is asked until a setting changes

	mutex reportMutex, memoryMutex, autoMutex;
	string lastProblems;
	Memory memory;
	atomic<uint64_t> lastUtc { 0 };

	// The dispatcher thread only.
	string candidateKey, announcedKey;
	uint64_t since = 0;
	bool recorded = false;
	map<string, Announced> hubState;

	dcapi2::Subscription secondTick, configChanged;
	dcapi2::Command npCommand, longCommand;
	dcapi2::MenuItem pluginItem, shareItem, autoOnItem, autoOffItem, userItem;
};

} // namespace

DCAPI2_PLUGIN(NowPlaying, "{7d0d0254-7a2a-47e5-aaf7-7cfe11045fce}", "Now Playing", "1.0.0",
	DCAPI2_CAP_CHAT_WRITE | DCAPI2_CAP_HUB_READ | DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY | DCAPI2_CAP_HTTP,
	0)

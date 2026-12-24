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
 * Hub Sentinel: a toolkit for keeping a hub pleasant, built to use every part of DCAPI2 for a reason.
 *
 *  - Flood guard. Chat and private messages from somebody who says too much too fast, repeats the same thing, is on the block list
 *    or uses a blocked word are dropped (chat.intercept). Operators and hub bots are left alone. A dropped public message is kept in
 *    a quarantine of the last 50, and /sentinel release shows it after all: hub_emulate hands the hub's own line for it back to the
 *    program, and interceptors are not asked about an emulated line, so it is not dropped again. If the Chat Filter example runs
 *    (plugin_running), its word filter is left to do that job.
 *  - Send guard and aliases. What you send is looked at first: ";;brb" becomes "be right back", and a message that contains one of
 *    your guarded words (a password, a phone number) is stopped once, with a note; sending it again within 30 seconds sends it.
 *  - Watch list. People you watch are marked in chat (chat.decorate), and when one comes online you get a notification, a sound and,
 *    on Windows, the taskbar button flashes (ui.native: the main window's handle, and post() to do it on the interface thread).
 *    When one leaves, the time is kept, and when one last said something (chat.read): /sentinel seen.
 *  - Protocol guard (net.intercept). Searches over a limit a second are dropped before the program answers them, and, if asked, a
 *    hub's redirect is not followed.
 *  - Peer guard. A connection from somebody on the block list is told why and closed (net.tap to see who it is, peer_send and
 *    peer_close).
 *  - Operator actions. /sentinel kick and the user menu prepare a kick (on NMDC the program's own: a private message, a line in
 *    chat and $Kick, sent with hub_send_raw; on ADC the hub's command, sent as chat) and /sentinel confirm sends it. It starts in a
 *    dry run that only shows what would be sent.
 *  - Hub groups. /sentinel open ops opens every hub of a group (hub.control), /sentinel close closes them.
 *  - File lists and files. The user menu fetches somebody's file list (queue.write), at the top priority; you are told when it is
 *    there, and it is taken out of the queue if it never comes. /sentinel fetch <magnet> downloads a reported file to look at.
 *  - A block list from the web (http): nicks, CIDs and words, from a URL on the hosts the manifest names.
 *  - A status line in the tab every hour (core.stats), and the log of everything Sentinel did, which can also go to a syslog server
 *    (net.udp.send; the host sends to public addresses only).
 *
 * How the threads share the work: interceptors run on whichever thread made the message and must be quick, so they look only at an
 * immutable snapshot (Filters), a few counters and small locked tables, and never call the host; what they want to say is queued, and
 * the dispatcher thread says it on the next tick of the clock. Observers and the clock run on the dispatcher; commands and menus on
 * the interface thread. Every lock is held for a few lines of plain code and never across a call to the host.
 */

#include <dcapi2.hpp>

#include "plugin_support.hpp"
#include "plugin_util.hpp"
#include "sentinel_core.hpp"

#ifdef _WIN32
# ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
# endif
# ifndef NOMINMAX
#  define NOMINMAX
# endif
# include <windows.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using std::string, std::string_view, std::to_string;
using std::deque, std::map, std::pair, std::set, std::vector;
using std::make_unique, std::shared_ptr, std::unique_ptr;
using std::optional, std::nullopt;
using std::atomic, std::lock_guard, std::memory_order_acquire, std::memory_order_relaxed, std::memory_order_release, std::mutex;
using std::max, std::min;
namespace chrono = std::chrono;

using dcx::clean, dcx::to_lower, dcx::trim, dcx::Needle;
using sentinel::Alias, sentinel::Blocklist, sentinel::Endpoint, sentinel::Group, sentinel::Held;

namespace {

constexpr const char* kChatFilterUuid = "{82b33619-6d66-49b1-a63c-0b0b6f8b3384}";
constexpr size_t kMaxWatch = 100;
constexpr size_t kMaxPeople = 50000;          // users whose flags are known
constexpr size_t kMaxLookups = 256;           // users to ask the host about, a tick
constexpr size_t kMaxNotes = 500;             // queued lines for the tab
constexpr size_t kNotesPerTick = 100;
constexpr size_t kMaxDropSenders = 50;        // senders whose drops are counted a tick
constexpr size_t kMaxFetches = 100;
constexpr size_t kMaxLists = 32;
constexpr size_t kMaxPeers = 4096;
constexpr size_t kMaxMarks = 16;              // watched nicks marked in one line
constexpr uint64_t kConfirmSeconds = 30;
constexpr int64_t kGuardMs = 30000;
constexpr uint64_t kListAskSeconds = 30;      // a file list asked for is the next one the queue adds within this time
constexpr uint64_t kBlocklistMaxBytes = 256 * 1024;
constexpr unsigned kSyslogPerTick = 10;
constexpr uint64_t kFlashGapSeconds = 10;
constexpr size_t kScanBytes = 4096;           // of a message, looked at for words

int64_t steadyMs() {
	return chrono::duration_cast<chrono::milliseconds>(chrono::steady_clock::now().time_since_epoch()).count();
}
uint64_t wallUtc() {
	return static_cast<uint64_t>(chrono::duration_cast<chrono::seconds>(chrono::system_clock::now().time_since_epoch()).count());
}

string upper(string_view s) {
	string out(s);
	for(auto& c: out) if(c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
	return out;
}

struct Settings {
	unsigned floodMessages = 6, floodSeconds = 10, floodRepeats = 3;
	bool floodPm = true, exemptOps = true, quarantine = true;
	vector<Needle> words;                     // blocked words of the setting
	vector<Needle> guard;                     // the send guard's words
	vector<Alias> aliases;
	bool highlight = true;
	uint32_t color = 0xE67E22;
	bool notifyWatched = true, flash = true;
	string sound = "alert.wav";
	unsigned searchLimit = 0;
	bool blockRedirects = false, peerGuard = true, dryRun = true;
	string kickReason = "Breaking the hub rules", adcKick = "+kick %[nick] %[reason]";
	vector<Group> groups;
	unsigned listMinutes = 15, statusMinutes = 60, blocklistHours = 24;
	string blocklistUrl;
	optional<Endpoint> syslog;
	bool syslogInvalid = false;               // the setting is not empty and not an address
};

/** What the interceptors look at, made again whenever a setting, the watch list or the downloaded list changes. */
struct Filters {
	shared_ptr<const Settings> settings = dcx::share<const Settings>();
	vector<Needle> words;                     // the setting's and the list's, together (at most kMaxWords)
	set<string> blockedNicks, blockedCids;    // lower case, upper case
	vector<Needle> watched;                   // whole words, to mark in chat
	set<string> watchedLower;
	bool chatFilterRunning = false;
};

/** Somebody the host told about: enough to leave operators alone, and to find a nick. */
struct Person {
	dcapi2_id hub = 0;
	uint32_t flags = 0;                       // DCAPI2_USERF_*
	string nick, cid;                         // the CID in upper case
};

/** Something to say, queued by any thread and said by the dispatcher. */
struct Note {
	int32_t severity = DCAPI2_SEV_INFO;
	string text;
	dcapi2_id localHub = 0;                   // also say it in this hub's window
	bool notify = false, sound = false, flash = false;
	int syslog = 6;                           // RFC 5424 severity (6 informational, 4 warning); -1: not for syslog
};

/** One step of an operator action. */
struct Step {
	enum Kind { Pm, Chat, ChatMe, Raw } kind = Chat;
	dcapi2_id target = 0;                     // the user (Pm) or the hub
	string text;
};
struct Pending {
	string what;
	vector<Step> steps;
	uint64_t expires = 0;
};

struct DropCount {
	dcapi2_id hub = 0;
	string nick, why;
	size_t count = 0;
	bool privateMessage = false;
	uint64_t lastSerial = 0;
};

struct ListAsk { string nick; uint64_t utc = 0; };
struct ListItem { string target, nick; uint64_t utc = 0; };
struct PeerLook { unsigned looks = 0; bool decided = false; uint64_t utc = 0; };

const char* const kHelp =
	"Hub Sentinel commands:\n"
	"  /sentinel status | help\n"
	"  /sentinel watch <nick> | unwatch <nick> | watched | seen <nick>\n"
	"  /sentinel quarantine | release [number]   (messages of this hub that were dropped)\n"
	"  /sentinel kick <nick> [reason] | confirm | cancel\n"
	"  /sentinel groups | open <group> | close <group>\n"
	"  /sentinel list <nick>   (the file list of somebody on this hub)\n"
	"  /sentinel fetch <magnet> | fetches [pause | resume]\n"
	"  /sentinel blocklist [reload]\n"
	"  /sentinel test <text>   (would a message be dropped for its words?)";

class Sentinel : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		api = &host;
		logTab = make_unique<dcx::LogTab>(host, "Hub Sentinel");
		nowUtc = wallUtc();
		readSettings();
		loadState();
		chatFilterRunning = host.plugin_running(kChatFilterUuid);
		rebuildFilters();
		ownNicks.start(host);

		dcapi2_status status = DCAPI2_OK;
		// ---- interceptors: chat both ways, the decoration of chat
		chatIn = host.intercept<dcapi2_chat_event>(DCAPI2_EV_CHAT_IN,
			[this](const dcapi2_chat_event& e, dcapi2_intercept_ctx&) { return onIncoming(e, false); }, &status);
		if(!chatIn) host.warning(string("the flood guard is off: ") + dcapi2::status_name(status));
		pmIn = host.intercept<dcapi2_chat_event>(DCAPI2_EV_PM_IN,
			[this](const dcapi2_chat_event& e, dcapi2_intercept_ctx&) { return onIncoming(e, true); });
		chatOut = host.intercept<dcapi2_chat_event>(DCAPI2_EV_CHAT_OUT,
			[this](const dcapi2_chat_event& e, dcapi2_intercept_ctx& ctx) { return onOutgoing(e, ctx, false); });
		pmOut = host.intercept<dcapi2_chat_event>(DCAPI2_EV_PM_OUT,
			[this](const dcapi2_chat_event& e, dcapi2_intercept_ctx& ctx) { return onOutgoing(e, ctx, true); });
		decorator = host.intercept<dcapi2_decorate_event>(DCAPI2_EV_CHAT_DECORATE,
			[this](const dcapi2_decorate_event& e, dcapi2_intercept_ctx& ctx) { return onDecorate(e, ctx); });

		// ---- observers: what was said (after the interceptors), people and hubs, the queue, UDP, the clock, settings, the interface
		chatSeen = host.observe<dcapi2_chat_event>(DCAPI2_EV_CHAT_IN, [this](const dcapi2_chat_event& e) { onChatSeen(e); });
		userOnline = host.observe(DCAPI2_EV_USER_ONLINE, [this](int32_t event, const void* payload) { onUser(event, payload); });
		userOffline = host.observe(DCAPI2_EV_USER_OFFLINE, [this](int32_t event, const void* payload) { onUser(event, payload); });
		hubOnline = host.observe<dcapi2_hub_info>(DCAPI2_EV_HUB_ONLINE, [this](const dcapi2_hub_info& h) { onHub(h, true); });
		hubOffline = host.observe<dcapi2_hub_info>(DCAPI2_EV_HUB_OFFLINE, [this](const dcapi2_hub_info& h) { onHub(h, false); });
		for(const int32_t event: { DCAPI2_EV_QUEUE_ADDED, DCAPI2_EV_QUEUE_REMOVED, DCAPI2_EV_QUEUE_FINISHED }) {
			queueSubs.push_back(host.observe<dcapi2_queue_info>(event, [this, event](const dcapi2_queue_info& q) { onQueue(event, q); }));
		}
		{
			dcapi2_observe_opts opts {};
			opts.size = sizeof(opts);
			opts.max_payload = 16;                // only counted: the host need not copy more
			udpIn = host.observe(DCAPI2_EV_NET_UDP_IN, [this](int32_t event, const void*) {
				if(event == DCAPI2_EV_NET_UDP_IN) udpSeen.fetch_add(1, memory_order_relaxed);
			}, &opts);
		}
		secondTick = host.observe<dcapi2_timer_event>(DCAPI2_EV_TIMER_SECOND, [this](const dcapi2_timer_event& t) { onSecond(t); });
		minuteTick = host.observe<dcapi2_timer_event>(DCAPI2_EV_TIMER_MINUTE, [this](const dcapi2_timer_event& t) { onMinute(t); });
		configChanged = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED) onConfig();
		});
		uiReady = host.observe<dcapi2_ui_event>(DCAPI2_EV_UI_READY, [this](const dcapi2_ui_event& e) { onUiReady(e); });
		applyTrafficSubscriptions();

		// The hubs that are up already.
		for(const auto id: host.hubs()) {
			if(const auto h = host.hub(id)) {
				const string name = clean(h->name.empty() ? h->url : h->name, 80);
				lock_guard<mutex> lock(mtx);
				if(hubNames.size() < 256) hubNames[id] = name;
			}
		}

		// ---- what the user does
		command = host.command("sentinel", "Hub Sentinel: /sentinel help",
			[this](const dcapi2_command_ctx& ctx) { onCommand(ctx); }, &status);
		if(!command) host.warning(string("the /sentinel command is not available: ") + dcapi2::status_name(status));
		statusItem = host.menu_add(DCAPI2_MENU_PLUGINS, "Hub Sentinel: status", [this](const dcapi2_menu_ctx&) { tell(DCAPI2_SEV_INFO, statusText()); });
		reloadItem = host.menu_add(DCAPI2_MENU_PLUGINS, "Hub Sentinel: reload the block list", [this](const dcapi2_menu_ctx&) { fetchBlocklist(true); });
		quarantineItem = host.menu_add(DCAPI2_MENU_HUB, "Hub Sentinel: quarantine", [this](const dcapi2_menu_ctx& m) { showQuarantine(m.hub); });
		releaseItem = host.menu_add(DCAPI2_MENU_HUB, "Hub Sentinel: show the last dropped message", [this](const dcapi2_menu_ctx& m) { release(m.hub, ""); });
		watchItem = host.menu_add(DCAPI2_MENU_USER, "Hub Sentinel: watch", [this](const dcapi2_menu_ctx& m) { watchUser(m, true); });
		unwatchItem = host.menu_add(DCAPI2_MENU_USER, "Hub Sentinel: stop watching", [this](const dcapi2_menu_ctx& m) { watchUser(m, false); });
		listItem = host.menu_add(DCAPI2_MENU_USER, "Hub Sentinel: get file list", [this](const dcapi2_menu_ctx& m) { askList(m.hub, m.user); });
		kickItem = host.menu_add(DCAPI2_MENU_USER, "Hub Sentinel: kick", [this](const dcapi2_menu_ctx& m) { prepareKickOf(m.user); });

		// (The block list is fetched on the first tick of the clock: the host takes no request from a plugin that is still starting.)
		host.info("started");
		return DCAPI2_OK;
	}

	void stop() override {
		// The host has revoked the plugin's handles already: giving them back is answered E_STATE, which is harmless.
		{
			lock_guard<mutex> lock(subsMutex);
			stopping = true;
			hubLines.reset();
			peerLines.reset();
		}
		chatIn.reset(); pmIn.reset(); chatOut.reset(); pmOut.reset(); decorator.reset();
		chatSeen.reset(); userOnline.reset(); userOffline.reset(); hubOnline.reset(); hubOffline.reset();
		queueSubs.clear();
		udpIn.reset(); secondTick.reset(); minuteTick.reset(); configChanged.reset(); uiReady.reset();
		command.reset();
		statusItem.reset(); reloadItem.reset(); quarantineItem.reset(); releaseItem.reset();
		watchItem.reset(); unwatchItem.reset(); listItem.reset(); kickItem.reset();
		native.store(nullptr, memory_order_release);
		ownNicks.stop();
		logTab->close();
	}

private:
	// ==== settings and state ======================================================================================

	void readSettings() {
		Settings s;
		auto number = [this](const char* key, int64_t fallback, int64_t lo, int64_t hi) {
			return static_cast<unsigned>(min(hi, max(lo, api->get_int(key).value_or(fallback))));
		};
		s.floodMessages = number("flood_messages", 6, 0, 100);
		s.floodSeconds = number("flood_seconds", 10, 1, 300);
		s.floodRepeats = number("flood_repeats", 3, 0, 50);
		s.floodPm = api->get_bool("flood_pm").value_or(true);
		s.exemptOps = api->get_bool("exempt_ops").value_or(true);
		s.quarantine = api->get_bool("quarantine").value_or(true);
		s.words = dcx::parse_needles(api->get_string("blocked_words").value_or(""), ';', sentinel::kMaxWords, sentinel::kMaxWordBytes);
		s.guard = dcx::parse_needles(api->get_string("guard_words").value_or(""), ';', 32, 64);
		s.aliases = sentinel::parse_aliases(api->get_string("aliases").value_or(""));
		s.highlight = api->get_bool("highlight").value_or(true);
		static const pair<const char*, uint32_t> colors[] = {
			{ "orange", 0xE67E22 }, { "red", 0xC0392B }, { "blue", 0x2E86C1 }, { "green", 0x27AE60 }, { "purple", 0x8E44AD } };
		const string color = api->get_string("highlight_color").value_or("orange");
		for(const auto& c: colors) if(color == c.first) s.color = c.second;
		s.notifyWatched = api->get_bool("notify_watched").value_or(true);
		s.sound = string(trim(api->get_string("alert_sound").value_or("alert.wav")));
		s.flash = api->get_bool("flash").value_or(true);
		s.searchLimit = number("search_limit", 0, 0, 10000);
		s.blockRedirects = api->get_bool("block_redirects").value_or(false);
		s.peerGuard = api->get_bool("peer_guard").value_or(true);
		s.dryRun = api->get_bool("dry_run").value_or(true);
		s.kickReason = clean(trim(api->get_string("kick_reason").value_or("Breaking the hub rules")), 200);
		s.adcKick = clean(trim(api->get_string("adc_kick").value_or("+kick %[nick] %[reason]")), 200);
		s.groups = sentinel::parse_groups(api->get_string("groups").value_or(""));
		s.listMinutes = number("list_minutes", 15, 1, 240);
		s.statusMinutes = number("status_minutes", 60, 0, 1440);
		s.blocklistHours = number("blocklist_hours", 24, 1, 168);
		s.blocklistUrl = string(trim(api->get_string("blocklist_url").value_or("")));
		const string syslog(trim(api->get_string("syslog").value_or("")));
		if(!syslog.empty()) {
			s.syslog = sentinel::parse_endpoint(syslog);
			s.syslogInvalid = !s.syslog;
		}
		live.set(std::move(s));
	}

	/** The watch list and the times its people were last seen, as the plugin stored them. */
	void loadState() {
		const string watchText = api->get_string("state.watch").value_or("");
		const string seenText = api->get_string("state.seen").value_or("");
		lock_guard<mutex> lock(mtx);
		watch = sentinel::parse_nick_list(watchText, kMaxWatch);
		for(const auto line: dcx::split(string_view(seenText), '\n')) {
			const size_t tab = line.find('\t');
			if(tab == string_view::npos) continue;
			const string nick(trim(line.substr(0, tab)));
			int64_t utc = 0;
			if(!sentinel::usable_nick(nick) || !dcx::parse_i64(line.substr(tab + 1), utc) || utc <= 0) continue;
			if(lastSeen.size() < kMaxWatch) lastSeen[to_lower(nick)] = { nick, static_cast<uint64_t>(utc) };
		}
	}

	void saveWatch() {
		string text;
		{
			lock_guard<mutex> lock(mtx);
			text = sentinel::join_lines(watch);
		}
		const auto status = api->set_string("state.watch", text);
		if(status != DCAPI2_OK && status != DCAPI2_E_STATE) tell(DCAPI2_SEV_WARNING, string("Cannot store the watch list: ") + dcapi2::status_name(status));
	}

	void saveSeen() {
		string text;
		{
			lock_guard<mutex> lock(mtx);
			if(!seenDirty) return;
			seenDirty = false;
			for(const auto& entry: lastSeen) text += entry.second.first + "\t" + to_string(entry.second.second) + "\n";
		}
		api->set_string("state.seen", text);
	}

	/** Make the interceptors' snapshot again from the settings, the watch list and the downloaded list. All of it under the lock, so
	 that of two threads rebuilding at once, the one that finishes last also read last. */
	void rebuildFilters() {
		Filters f;
		lock_guard<mutex> lock(mtx);
		f.settings = live.get();
		f.words = f.settings->words;
		f.chatFilterRunning = chatFilterRunning.load();
		for(const auto& w: downloaded.words) if(f.words.size() < sentinel::kMaxWords) f.words.emplace_back(w);
		f.blockedNicks = downloaded.nicks;
		f.blockedCids = downloaded.cids;
		for(const auto& nick: watch) {
			f.watched.emplace_back(nick, true);
			f.watchedLower.insert(to_lower(nick));
		}
		filters.set(std::move(f));
	}

	/** The interceptor and observer of traffic are there only while a setting wants them, so that the host copies nothing for nothing. */
	void applyTrafficSubscriptions() {
		const auto f = filters.get();
		const bool wantHub = f->settings->searchLimit > 0 || f->settings->blockRedirects;
		const bool wantPeer = f->settings->peerGuard && (!f->blockedNicks.empty() || !f->blockedCids.empty());
		lock_guard<mutex> lock(subsMutex);
		if(stopping) return;
		if(wantHub && !hubLines) {
			dcapi2_status status = DCAPI2_OK;
			hubLines = api->intercept<dcapi2_net_event>(DCAPI2_EV_NET_HUB_IN,
				[this](const dcapi2_net_event& e, dcapi2_intercept_ctx&) { return onHubLine(e); }, &status);
			if(!hubLines) queueNote(DCAPI2_SEV_WARNING, string("The protocol guard is not available: ") + dcapi2::status_name(status));
		} else if(!wantHub && hubLines) {
			hubLines.reset();
		}
		if(wantPeer && !peerLines) {
			dcapi2_observe_opts opts {};
			opts.size = sizeof(opts);
			opts.max_payload = 64;                // who the peer is comes from peer_info: of the line, little is needed
			dcapi2_status status = DCAPI2_OK;
			peerLines = api->observe(DCAPI2_EV_NET_PEER_IN, [this](int32_t event, const void* payload) { onPeerLine(event, payload); }, &opts, &status);
			if(!peerLines) queueNote(DCAPI2_SEV_WARNING, string("The peer guard is not available: ") + dcapi2::status_name(status));
		} else if(!wantPeer && peerLines) {
			peerLines.reset();
		}
	}

	void onConfig() {
		const auto before = live.get();
		readSettings();
		const auto now = live.get();
		const bool urlChanged = now->blocklistUrl != before->blocklistUrl;
		if(urlChanged) {
			cancelBlocklist();
			lock_guard<mutex> lock(mtx);
			downloaded = Blocklist();
		}
		rebuildFilters();
		applyTrafficSubscriptions();
		if(urlChanged) {
			blocklistDue = 0;
			fetchBlocklist(false);
		}
		const bool syslogMoved = now->syslog.has_value() != before->syslog.has_value() ||
			(now->syslog && before->syslog && (now->syslog->ip != before->syslog->ip || now->syslog->port != before->syslog->port));
		if(syslogMoved) syslogRefused = false;
		if(now->syslogInvalid && !before->syslogInvalid) {
			queueNote(DCAPI2_SEV_WARNING, "The syslog setting is not an address and a port (203.0.113.7:514, or [2001:db8::7]:514).", 0, -1);
		}
	}

	// ==== interceptors (any thread: quick, no waiting, no host calls) =====================================================

	/** What is known of a user: from the event that said they came online, or from asking the host on the next tick. */
	optional<Person> person(dcapi2_id user) {
		if(!user) return nullopt;
		lock_guard<mutex> lock(peopleMutex);
		const auto it = people.find(user);
		if(it != people.end()) return it->second;
		if(lookups.size() < kMaxLookups) lookups.insert(user);       // somebody who was online before Sentinel started
		return nullopt;
	}

	int32_t onIncoming(const dcapi2_chat_event& e, bool privateMessage) {
		if(e.size < offsetof(dcapi2_chat_event, text) + sizeof(dcapi2_str)) return DCAPI2_PASS;
		const auto f = filters.get();
		const Settings& s = *f->settings;
		const string_view nick = dcapi2::view(e.nick), text = dcapi2::view(e.text);
		if(!e.user && nick.empty()) return DCAPI2_PASS;                // the hub itself
		if(ownNicks.is_mine(e.hub, nick)) return DCAPI2_PASS;
		const auto who = person(e.user);
		if(who && (who->flags & DCAPI2_USERF_SELF)) return DCAPI2_PASS;
		string why;
		if((!nick.empty() && f->blockedNicks.count(to_lower(dcx::truncate_utf8(nick, sentinel::kMaxNick)))) ||
			(who && !who->cid.empty() && f->blockedCids.count(who->cid)))
		{
			why = "on the block list";
			blockedDrops.fetch_add(1, memory_order_relaxed);
		} else if(s.exemptOps && who && (who->flags & (DCAPI2_USERF_OP | DCAPI2_USERF_BOT))) {
			return DCAPI2_PASS;
		} else if(!privateMessage || s.floodPm) {
			const auto verdict = flood.check(sentinel::sender_key(e.hub, e.user, nick), text, steadyMs(), s.floodMessages, s.floodSeconds, s.floodRepeats);
			if(verdict.flood) {
				why = "flood";
				floodDrops.fetch_add(1, memory_order_relaxed);
			} else if(verdict.repeat) {
				why = "repeated";
				repeatDrops.fetch_add(1, memory_order_relaxed);
			} else if(!f->chatFilterRunning && !f->words.empty()) {
				const string lower = to_lower(dcx::truncate_utf8(text, kScanBytes));
				for(const auto& word: f->words) {
					if(word.find(lower) == string::npos) continue;
					why = "a blocked word";
					wordDrops.fetch_add(1, memory_order_relaxed);
					break;
				}
			}
		}
		if(why.empty()) return DCAPI2_PASS;
		uint64_t serial = 0;
		if(!privateMessage && s.quarantine && !text.empty()) {
			Held h;
			h.hub = e.hub;
			h.user = e.user;
			h.nick = string(dcx::truncate_utf8(nick, 256));
			h.text = string(dcx::truncate_utf8(text, sentinel::Quarantine::kMaxText));
			h.why = why;
			h.thirdPerson = (e.flags & DCAPI2_CHATF_THIRD_PERSON) != 0;
			h.utc = nowUtc.load(memory_order_relaxed);
			serial = quarantine.hold(std::move(h));
		}
		countDrop(e.hub, nick, why, privateMessage, serial);
		return DCAPI2_CONSUME;
	}

	/** A drop is said once a tick for each sender, with how many there were: a flood must not become a flood of lines. */
	void countDrop(dcapi2_id hub, string_view nick, const string& why, bool privateMessage, uint64_t serial) {
		const string key = to_string(hub) + "\t" + string(dcx::truncate_utf8(nick, 128));
		lock_guard<mutex> lock(notesMutex);
		auto it = drops.find(key);
		if(it == drops.end()) {
			if(drops.size() >= kMaxDropSenders) { ++dropsUnsaid; return; }
			it = drops.emplace(key, DropCount()).first;
			it->second.hub = hub;
			it->second.nick = clean(nick, 64);
		}
		++it->second.count;
		it->second.why = why;
		it->second.privateMessage = it->second.privateMessage || privateMessage;
		if(serial) it->second.lastSerial = serial;
	}

	int32_t onOutgoing(const dcapi2_chat_event& e, dcapi2_intercept_ctx& ctx, bool privateMessage) {
		if(e.size < offsetof(dcapi2_chat_event, text) + sizeof(dcapi2_str)) return DCAPI2_PASS;
		const auto f = filters.get();
		const Settings& s = *f->settings;
		const string_view text = dcapi2::view(e.text);
		optional<string> expanded;
		if(!s.aliases.empty()) expanded = sentinel::expand_aliases(text, s.aliases);
		const string_view current = expanded ? string_view(*expanded) : text;
		if(!privateMessage && !s.guard.empty()) {
			const string lower = to_lower(dcx::truncate_utf8(current, 8192));
			size_t which = 0;
			for(size_t i = 0; i < s.guard.size() && !which; ++i) if(s.guard[i].find(lower) != string::npos) which = i + 1;
			if(which) {
				const uint64_t hash = sentinel::text_hash(current) ^ (e.hub * 0x9E3779B97F4A7C15ull);
				const int64_t now = steadyMs();
				bool again = false;
				{
					lock_guard<mutex> lock(guardMutex);
					again = guardHash == hash && now - guardMs < kGuardMs;
					guardHash = again ? 0 : hash;
					guardMs = now;
				}
				if(!again) {
					guarded.fetch_add(1, memory_order_relaxed);
					// The word itself is not repeated: it may be a password, and the tab is kept.
					queueNote(DCAPI2_SEV_WARNING, "Hub Sentinel stopped a message: it contains guarded word number " + to_string(which) +
						". Send it again within 30 seconds to send it anyway.", e.hub, -1);
					return DCAPI2_CONSUME;
				}
			}
		}
		if(expanded && DCAPI2_HAS(&ctx, dcapi2_intercept_ctx, set_text) && ctx.set_text(&ctx, dcapi2::str(*expanded)) == DCAPI2_OK) {
			aliased.fetch_add(1, memory_order_relaxed);
			return DCAPI2_REPLACE;
		}
		return DCAPI2_PASS;
	}

	int32_t onDecorate(const dcapi2_decorate_event& e, dcapi2_intercept_ctx& ctx) {
		if(e.size < offsetof(dcapi2_decorate_event, text) + sizeof(dcapi2_str)) return DCAPI2_PASS;
		if(!DCAPI2_HAS(&ctx, dcapi2_intercept_ctx, style)) return DCAPI2_PASS;
		const auto f = filters.get();
		const string_view text = dcapi2::view(e.text);
		if(!f->settings->highlight || f->watched.empty() || text.empty() || text.size() > 8192) return DCAPI2_PASS;
		const string lower = to_lower(text);           // ASCII only, so every offset is the same in both
		size_t marks = 0;
		for(const auto& needle: f->watched) {
			for(size_t at = needle.find(lower); at != string::npos && marks < kMaxMarks; at = needle.find(lower, at + needle.size())) {
				const auto start = static_cast<uint32_t>(at), end = static_cast<uint32_t>(at + needle.size());
				ctx.style(&ctx, start, end, DCAPI2_STYLE_BOLD, 0);
				ctx.style(&ctx, start, end, DCAPI2_STYLE_COLOR, f->settings->color);
				++marks;
			}
		}
		return DCAPI2_PASS;
	}

	static bool isSearch(int32_t protocol, string_view line) {
		if(protocol == DCAPI2_PROTO_ADC) {
			return line.size() >= 4 && string_view("BDEF").find(line[0]) != string_view::npos && line.compare(1, 3, "SCH") == 0 &&
				(line.size() == 4 || line[4] == ' ');
		}
		return protocol == DCAPI2_PROTO_NMDC && line.compare(0, 8, "$Search ") == 0;
	}

	/** NMDC $ForceMove, or an ADC IQUI for our own session ID that names a place to go (RD). */
	bool isRedirect(int32_t protocol, dcapi2_id hub, string_view line) {
		if(protocol == DCAPI2_PROTO_NMDC) return line.compare(0, 11, "$ForceMove ") == 0;
		if(protocol != DCAPI2_PROTO_ADC || line.size() < 9 || line.compare(0, 5, "IQUI ") != 0) return false;
		uint32_t sid = 0;
		{
			lock_guard<mutex> lock(peopleMutex);
			const auto it = selfSid.find(hub);
			if(it == selfSid.end()) return false;           // our own session ID on that hub is not known: it may be somebody else's
			sid = it->second;
		}
		const auto mine = sentinel::sid_text(sid);
		if(!mine || line.substr(5, 4) != *mine || (line.size() > 9 && line[9] != ' ')) return false;
		for(const auto token: dcx::split(line.substr(9), ' ')) if(token.size() > 2 && token.compare(0, 2, "RD") == 0) return true;
		return false;
	}

	int32_t onHubLine(const dcapi2_net_event& e) {
		if(e.size < offsetof(dcapi2_net_event, payload) + sizeof(dcapi2_bytes)) return DCAPI2_PASS;
		if(e.flags & DCAPI2_NETF_BINARY) return DCAPI2_PASS;
		const auto f = filters.get();
		const string_view line = dcapi2::view(e.payload);
		if(f->settings->searchLimit && isSearch(e.protocol, line)) {
			if(searchRate.allow(e.hub, steadyMs(), f->settings->searchLimit)) return DCAPI2_PASS;
			searchDrops.fetch_add(1, memory_order_relaxed);
			return DCAPI2_CONSUME;
		}
		if(f->settings->blockRedirects && isRedirect(e.protocol, e.hub, line)) {
			redirectsBlocked.fetch_add(1, memory_order_relaxed);
			queueNote(DCAPI2_SEV_WARNING, "A redirect from " + hubName(e.hub) + " was not followed (block_redirects is on).", e.hub);
			return DCAPI2_CONSUME;
		}
		return DCAPI2_PASS;
	}

	// ==== observers (the dispatcher thread) ======================================================================

	/** Public chat that was shown (an observer sees what the interceptors let through): when somebody watched last spoke. */
	void onChatSeen(const dcapi2_chat_event& e) {
		if(e.size < offsetof(dcapi2_chat_event, text) + sizeof(dcapi2_str)) return;
		const string_view nick = dcapi2::view(e.nick);
		if(!sentinel::usable_nick(nick)) return;
		const string lower = to_lower(nick);
		if(!filters.get()->watchedLower.count(lower)) return;
		lock_guard<mutex> lock(mtx);
		if(lastSaid.size() < kMaxWatch || lastSaid.count(lower)) lastSaid[lower] = nowUtc.load(memory_order_relaxed);
	}

	void onUser(int32_t event, const void* payload) {
		if(event == DCAPI2_EV_DROPPED) {
			// (Both observers are told; one of them says it.)
			if(!droppedSaid.exchange(true)) queueNote(DCAPI2_SEV_WARNING, "The host lost some events about people coming and going: the watch list may have missed somebody.");
			return;
		}
		if((event != DCAPI2_EV_USER_ONLINE && event != DCAPI2_EV_USER_OFFLINE) || !payload) return;
		const bool online = event == DCAPI2_EV_USER_ONLINE;
		const auto& u = *static_cast<const dcapi2_user_info*>(payload);
		if(u.size < offsetof(dcapi2_user_info, ip) + sizeof(dcapi2_str)) return;
		const string nick(dcx::truncate_utf8(dcapi2::view(u.nick), sentinel::kMaxNick));
		{
			lock_guard<mutex> lock(peopleMutex);
			if(online) {
				if(people.size() < kMaxPeople || people.count(u.id)) people[u.id] = Person { u.hub, u.flags, nick, upper(dcx::truncate_utf8(dcapi2::view(u.cid), 64)) };
				if(u.flags & DCAPI2_USERF_SELF) selfSid[u.hub] = u.sid;
			} else {
				people.erase(u.id);
			}
		}
		if(!sentinel::usable_nick(nick) || (u.flags & DCAPI2_USERF_SELF)) return;
		const auto f = filters.get();
		if(!f->watchedLower.count(to_lower(nick))) return;
		const string where = hubName(u.hub);
		if(online) {
			const bool loud = f->settings->notifyWatched;
			Note n;
			n.text = clean(nick, 64) + " came online on " + where + ".";
			n.notify = loud;
			n.sound = loud && !f->settings->sound.empty();
			n.flash = loud && f->settings->flash;
			queueNote(std::move(n));
		} else {
			{
				lock_guard<mutex> lock(mtx);
				if(lastSeen.size() < kMaxWatch || lastSeen.count(to_lower(nick))) {
					lastSeen[to_lower(nick)] = { nick, nowUtc.load(memory_order_relaxed) };
					seenDirty = true;
				}
			}
			queueNote(DCAPI2_SEV_INFO, clean(nick, 64) + " left " + where + ".");
		}
	}

	void onHub(const dcapi2_hub_info& h, bool online) {
		if(h.size < offsetof(dcapi2_hub_info, nick) + sizeof(dcapi2_str)) return;
		if(online) {
			const string name = clean(dcapi2::view(h.name).empty() ? dcapi2::view(h.url) : dcapi2::view(h.name), 80);
			lock_guard<mutex> lock(mtx);
			if(hubNames.size() < 256 || hubNames.count(h.id)) hubNames[h.id] = name;
			return;
		}
		{
			lock_guard<mutex> lock(mtx);
			hubNames.erase(h.id);
		}
		{
			lock_guard<mutex> lock(peopleMutex);
			selfSid.erase(h.id);
			for(auto it = people.begin(); it != people.end();) {
				if(it->second.hub == h.id) it = people.erase(it); else ++it;
			}
		}
		quarantine.forgetHub(h.id);
	}

	string hubName(dcapi2_id hub) {
		lock_guard<mutex> lock(mtx);
		const auto it = hubNames.find(hub);
		return it == hubNames.end() ? "hub " + to_string(hub) : it->second;
	}

	/** Who is on the other side of a connection, once that is known: somebody on the block list is told and the connection closed. */
	void onPeerLine(int32_t event, const void* payload) {
		if(event != DCAPI2_EV_NET_PEER_IN || !payload) return;
		const auto& e = *static_cast<const dcapi2_net_event*>(payload);
		if(e.size < offsetof(dcapi2_net_event, payload) + sizeof(dcapi2_bytes) || !e.peer) return;
		auto it = peers.find(e.peer);
		if(it == peers.end()) {
			if(peers.size() >= kMaxPeers) return;
			it = peers.emplace(e.peer, PeerLook()).first;
			it->second.utc = nowUtc.load(memory_order_relaxed);
		}
		PeerLook& look = it->second;
		if(look.decided) return;
		if(++look.looks > 20) { look.decided = true; return; }      // never said who it is: not looked at again
		const auto peer = api->peer(e.peer);
		if(!peer) { look.decided = true; return; }
		if(!peer->user) return;
		look.decided = true;
		const auto user = api->user(peer->user);
		if(!user) return;
		const auto f = filters.get();
		if(!f->blockedCids.count(upper(user->cid)) && !f->blockedNicks.count(to_lower(user->nick))) return;
		const char* polite = peer->protocol == DCAPI2_PROTO_NMDC ? "$Error Closed by the user" : "CSTA 200 Closed\\sby\\sthe\\suser";
		api->peer_send(e.peer, polite);             // a courtesy: refused when the connection cannot take it now, and that is fine
		if(api->peer_close(e.peer, false) == DCAPI2_OK) {
			peersClosed.fetch_add(1, memory_order_relaxed);
			queueNote(DCAPI2_SEV_WARNING, "Closed a connection from " + clean(user->nick, 64) + " (on the block list).");
		}
	}

	void onQueue(int32_t event, const dcapi2_queue_info& q) {
		if(q.size < offsetof(dcapi2_queue_info, source) + sizeof(dcapi2_str)) return;
		const string target(dcapi2::view(q.target));
		if(event == DCAPI2_EV_QUEUE_ADDED) {
			if(!(q.flags & DCAPI2_QUEUEF_FILE_LIST)) return;
			// The oldest list asked for, not seen yet, within the last half minute: this is it.
			string nick;
			{
				lock_guard<mutex> lock(mtx);
				const uint64_t now = nowUtc.load(memory_order_relaxed);
				while(!listAsks.empty() && now > listAsks.front().utc + kListAskSeconds) listAsks.pop_front();
				if(listAsks.empty() || lists.size() >= kMaxLists) return;
				nick = listAsks.front().nick;
				listAsks.pop_front();
				lists.push_back({ target, nick, now });
			}
			const auto status = api->queue_set_priority(target, 5);
			if(status != DCAPI2_OK && status != DCAPI2_E_NOTFOUND) queueNote(DCAPI2_SEV_WARNING, string("Cannot put the file list first in the queue: ") + dcapi2::status_name(status));
			return;
		}
		bool wasList = false, wasFetch = false;
		string nick;
		{
			lock_guard<mutex> lock(mtx);
			for(auto it = lists.begin(); it != lists.end(); ++it) {
				if(it->target != target) continue;
				nick = it->nick;
				lists.erase(it);
				wasList = true;
				break;
			}
			for(auto it = fetches.begin(); it != fetches.end(); ++it) {
				if(!sameTarget(target, *it)) continue;
				fetches.erase(it);
				wasFetch = true;
				break;
			}
		}
		if(event != DCAPI2_EV_QUEUE_FINISHED) return;
		if(wasList) {
			Note n;
			n.text = "The file list of " + clean(nick, 64) + " is here.";
			n.notify = true;
			queueNote(std::move(n));
		}
		if(wasFetch) queueNote(DCAPI2_SEV_INFO, "Fetched: " + clean(target, 300));
	}

	/** A target as the host says it (absolute, with its own separators) and one Sentinel queued (relative: "Sentinel/<name>"). */
	static bool sameTarget(const string& absolute, const string& relative) {
		if(absolute.size() < relative.size()) return false;
		const size_t at = absolute.size() - relative.size();
		if(at > 0 && absolute[at - 1] != '/' && absolute[at - 1] != '\\') return false;
		for(size_t i = 0; i < relative.size(); ++i) {
			const char a = absolute[at + i], r = relative[i];
			if(a == r || ((a == '/' || a == '\\') && (r == '/' || r == '\\'))) continue;
			return false;
		}
		return true;
	}

	void onUiReady(const dcapi2_ui_event& e) {
		// The Windows interface offers its native handles; only then is there a taskbar button to flash.
		if(e.size < offsetof(dcapi2_ui_event, flags) + sizeof(uint32_t) || !(e.flags & DCAPI2_UIF_WIN32)) return;
		const auto* table = api->extension<dcapi2_ui_win32>(DCAPI2_EXT_UI_WIN32);
		if(table && DCAPI2_HAS(table, dcapi2_ui_win32, post) && table->main_window && table->post) native.store(table, memory_order_release);
	}

	// ==== the clock ==================================================================================================

	void onSecond(const dcapi2_timer_event& t) {
		if(t.size >= offsetof(dcapi2_timer_event, utc) + sizeof(uint64_t) && t.utc) nowUtc.store(t.utc, memory_order_relaxed);
		if(firstTick) {
			firstTick = false;
			fetchBlocklist(false);
		}
		lookUpPeople();
		sayDrops();
		sayNotes();
	}

	void onMinute(const dcapi2_timer_event& t) {
		if(t.size >= offsetof(dcapi2_timer_event, utc) + sizeof(uint64_t) && t.utc) nowUtc.store(t.utc, memory_order_relaxed);
		const uint64_t now = nowUtc.load(memory_order_relaxed);
		const auto s = live.get();
		++minutes;
		droppedSaid = false;
		// Chat Filter may have been started or stopped since.
		const bool running = api->plugin_running(kChatFilterUuid);
		if(running != chatFilterRunning.exchange(running)) {
			rebuildFilters();
			queueNote(DCAPI2_SEV_INFO, running ? "Chat Filter is running: its word filter does that job now." : "Chat Filter stopped: Sentinel filters words again.");
		}
		flood.forgetOlder(steadyMs(), 10 * 60 * 1000);
		for(auto it = peers.begin(); it != peers.end();) {
			if(now > it->second.utc + 600) it = peers.erase(it); else ++it;
		}
		saveSeen();
		giveUpOnLists(now, *s);
		if(s->statusMinutes && minutes % s->statusMinutes == 0) tell(DCAPI2_SEV_INFO, statusText());
		const uint64_t due = blocklistDue.load();
		if(!s->blocklistUrl.empty() && due && now >= due) fetchBlocklist(false);
	}

	/** People who spoke before Sentinel knew who they are: the host is asked (a few hundred a second at most). */
	void lookUpPeople() {
		set<dcapi2_id> ask;
		{
			lock_guard<mutex> lock(peopleMutex);
			ask.swap(lookups);
		}
		for(const auto id: ask) {
			const auto u = api->user(id);
			if(!u) continue;
			Person p { u->hub, u->flags, string(dcx::truncate_utf8(u->nick, sentinel::kMaxNick)), upper(dcx::truncate_utf8(u->cid, 64)) };
			lock_guard<mutex> lock(peopleMutex);
			if(people.size() < kMaxPeople || people.count(id)) people[id] = std::move(p);
		}
	}

	void sayDrops() {
		map<string, DropCount> said;
		size_t unsaid = 0;
		{
			lock_guard<mutex> lock(notesMutex);
			said.swap(drops);
			unsaid = dropsUnsaid;
			dropsUnsaid = 0;
		}
		for(const auto& entry: said) {
			const DropCount& d = entry.second;
			string line = "Dropped " + to_string(d.count) + (d.count == 1 ? " message" : " messages") + " from " + (d.nick.empty() ? string("?") : d.nick) +
				" on " + hubName(d.hub) + " (" + d.why + (d.privateMessage ? ", private" : "") + ")";
			if(d.lastSerial) line += "; /sentinel release " + to_string(d.lastSerial) + " shows it";
			queueNote(DCAPI2_SEV_WARNING, line + ".");
		}
		if(unsaid) queueNote(DCAPI2_SEV_WARNING, "Messages of " + to_string(unsaid) + " more senders were dropped.");
	}

	void sayNotes() {
		vector<Note> batch;
		{
			lock_guard<mutex> lock(notesMutex);
			const size_t n = min(notes.size(), kNotesPerTick);
			for(size_t i = 0; i < n; ++i) { batch.push_back(std::move(notes.front())); notes.pop_front(); }
		}
		if(batch.empty()) return;
		const auto s = live.get();
		unsigned syslogSent = 0;
		for(auto& n: batch) {
			tell(n.severity, n.text);
			if(n.localHub) api->chat_local(n.localHub, "[Hub Sentinel] " + clean(n.text, 1000));
			if(n.notify && notifyBudget.take(n.sound ? 2 : 1)) {
				dcx::notify(*api, "Hub Sentinel", n.text);
				if(n.sound) {
					const auto status = api->play_sound(s->sound);
					if(status == DCAPI2_E_NOTFOUND || status == DCAPI2_E_ARG) {
						tell(DCAPI2_SEV_WARNING, "The alert sound \"" + clean(s->sound, 128) + "\" cannot be played: " + dcapi2::status_name(status));
					}
				}
			}
			if(n.flash) flash();
			if(n.syslog >= 0 && s->syslog && !syslogRefused && syslogSent < kSyslogPerTick) {
				++syslogSent;
				const auto status = api->udp_send(s->syslog->ip, s->syslog->port, sentinel::syslog_line(n.syslog, nowUtc.load(memory_order_relaxed), n.text));
				if(status == DCAPI2_E_ARG || status == DCAPI2_E_DENIED) {
					syslogRefused = true;
					tell(DCAPI2_SEV_WARNING, string("The host will not send to the syslog address (") + dcapi2::status_name(status) +
						"): it sends to public addresses only. Nothing more is sent until the setting changes.");
				}
			}
		}
	}

	void giveUpOnLists(uint64_t now, const Settings& s) {
		vector<ListItem> late;
		{
			lock_guard<mutex> lock(mtx);
			for(auto it = lists.begin(); it != lists.end();) {
				if(now >= it->utc + static_cast<uint64_t>(s.listMinutes) * 60) { late.push_back(*it); it = lists.erase(it); }
				else ++it;
			}
		}
		for(const auto& item: late) {
			const auto q = api->queue_item(item.target);
			if(!q) continue;                                      // gone already
			if(q->downloaded > 0) {                               // it is coming: give it more time
				lock_guard<mutex> lock(mtx);
				if(lists.size() < kMaxLists) lists.push_back({ item.target, item.nick, now });
				continue;
			}
			if(api->queue_remove(item.target) == DCAPI2_OK) {
				queueNote(DCAPI2_SEV_INFO, "The file list of " + clean(item.nick, 64) + " did not come in " + to_string(s.listMinutes) +
					" minutes and was taken out of the queue.");
			}
		}
	}

	// ==== saying things ===============================================================================================

	void queueNote(Note n) {
		lock_guard<mutex> lock(notesMutex);
		if(notes.size() >= kMaxNotes) { notesLost.fetch_add(1, memory_order_relaxed); return; }
		notes.push_back(std::move(n));
	}
	/** `syslog` -1: not for the syslog server (what only the user should read). */
	void queueNote(int32_t severity, string text, dcapi2_id localHub = 0, int syslog = 0) {
		Note n;
		n.severity = severity;
		n.text = std::move(text);
		n.localHub = localHub;
		n.syslog = syslog < 0 ? -1 : severity == DCAPI2_SEV_INFO ? 6 : 4;
		queueNote(std::move(n));
	}

	/** Lines of the tab; where there is none (the daemon), the program's log. */
	void tell(int32_t severity, const string& text) {
		if(logTab && logTab->is_open()) {
			for(const auto line: dcx::split(string_view(text), '\n')) logTab->line(severity, line);
			return;
		}
		const string line = clean(text, 1000);
		if(severity == DCAPI2_SEV_INFO) api->info(line); else api->warning(line);
	}

	/** The answer to a command: in the window it was typed in, or the tab. */
	void reply(dcapi2_id hub, const string& text) {
		if(hub && api->chat_local(hub, clean(text, 8000, false)) == DCAPI2_OK) return;
		tell(DCAPI2_SEV_INFO, text);
	}

	/** Flash the taskbar button (Windows), on the interface thread, not more often than every ten seconds. (The dispatcher's.) */
	void flash() {
		const auto* table = native.load(memory_order_acquire);
		const uint64_t now = nowUtc.load(memory_order_relaxed);
		if(!table || (lastFlash && now < lastFlash + kFlashGapSeconds)) return;
		lastFlash = now;
		// post() runs the call later or, if the plugin stops first, never: `this` is all it is given, so nothing can leak.
		if(table->post(api->session(), &Sentinel::flashNow, this) == DCAPI2_OK) flashes.fetch_add(1, memory_order_relaxed);
	}

	static void flashNow(void* self) {
		auto* me = static_cast<Sentinel*>(self);
		const auto* table = me->native.load(memory_order_acquire);
		if(!table) return;
		void* window = table->main_window(me->api->session());
#ifdef _WIN32
		// The handle is the host's: it is checked before it is used, and only asked to flash.
		const HWND hwnd = static_cast<HWND>(window);
		if(hwnd && IsWindow(hwnd)) {
			FLASHWINFO info {};
			info.cbSize = sizeof(info);
			info.hwnd = hwnd;
			info.dwFlags = FLASHW_TRAY | FLASHW_TIMERNOFG;
			info.uCount = 3;
			FlashWindowEx(&info);
		}
#else
		(void)window;
#endif
		me->flashRuns.fetch_add(1, memory_order_relaxed);
	}

	string statusText() {
		const auto s = live.get();
		string out = "Hub Sentinel: dropped " + to_string(floodDrops.load()) + " for flood, " + to_string(repeatDrops.load()) + " repeated, " +
			to_string(blockedDrops.load()) + " from the block list and " + to_string(wordDrops.load()) + " for words; " + to_string(searchDrops.load()) +
			" searches over the limit; " + to_string(redirectsBlocked.load()) + " redirects not followed; " + to_string(peersClosed.load()) +
			" connections closed; " + to_string(guarded.load()) + " messages stopped by the send guard and " + to_string(aliased.load()) +
			" with aliases; " + to_string(udpSeen.load()) + " UDP datagrams seen; " + to_string(quarantine.size()) + " in quarantine.";
		if(const auto stats = api->stats()) {
			out += "\nThe program: " + to_string(stats->hubs) + " hubs (" + to_string(stats->hubs_op) + " as operator), " +
				dcx::format_rate(stats->download_speed) + " down, " + dcx::format_rate(stats->upload_speed) + " up, " +
				to_string(stats->upload_slots_used) + " of " + to_string(stats->upload_slots_total) + " slots in use, " + to_string(stats->queue_items) +
				" items in the queue, up " + dcx::format_duration(stats->uptime_s) + ".";
		}
		{
			lock_guard<mutex> lock(mtx);
			out += "\nWatching " + to_string(watch.size()) + (watch.size() == 1 ? " person" : " people") + "; the block list has " +
				to_string(downloaded.nicks.size()) + " nicks, " + to_string(downloaded.cids.size()) + " CIDs and " + to_string(downloaded.words.size()) + " words.";
		}
		if(s->dryRun) out += " Operator actions are in a dry run (dry_run).";
		if(chatFilterRunning) out += " Chat Filter is running and filters words.";
		const auto lost = notesLost.load();
		if(lost) out += " " + to_string(lost) + " notes were not shown (too many at once).";
		return out;
	}

	// ==== the block list from the web ========================================================================================

	/** From the dispatcher (the clock, a setting) or the interface thread (the menu, the command): one at a time. */
	void fetchBlocklist(bool byUser) {
		lock_guard<mutex> lock(fetchMutex);
		const auto s = live.get();
		if(s->blocklistUrl.empty()) {
			if(byUser) tell(DCAPI2_SEV_INFO, "No block list is set (blocklist_url).");
			blocklistDue = 0;
			return;
		}
		if(s->blocklistUrl.compare(0, 8, "https://") != 0) {
			tell(DCAPI2_SEV_WARNING, "The block list address must begin with https:// (and be on a host the manifest names).");
			blocklistDue = 0;
			return;
		}
		if(listRequest.load()) {
			if(byUser) tell(DCAPI2_SEV_INFO, "The block list is being fetched already.");
			return;
		}
		// The host's own table: the answer comes to this object, and nothing is left to release if the plugin stops first.
		dcapi2_http_request request {};
		request.size = sizeof(request);
		request.url = dcapi2::str(s->blocklistUrl);
		request.max_bytes = kBlocklistMaxBytes;
		request.done = &Sentinel::blocklistArrived;
		request.user = this;
		dcapi2_id id = 0;
		const auto status = api->table()->http_get(api->session(), &request, &id);
		if(status != DCAPI2_OK) {
			tell(DCAPI2_SEV_WARNING, string("Cannot fetch the block list: ") + dcapi2::status_name(status) +
				(status == DCAPI2_E_DENIED ? " (its host is not one the manifest names, or the http capability was not granted)" : ""));
			blocklistDue = nowUtc.load(memory_order_relaxed) + 3600;
			return;
		}
		listRequest.store(id);
		blocklistDue = 0;
	}

	void cancelBlocklist() {
		const auto id = listRequest.exchange(0);
		if(id) api->http_cancel(id);
	}

	// A plain C callback, not one of dcapi2.hpp's: nothing may be thrown into the host from here.
	static void blocklistArrived(dcapi2_session*, void* self, dcapi2_id request, const dcapi2_http_result* result) {
		try { static_cast<Sentinel*>(self)->onBlocklist(request, result); } catch(...) { }
	}

	void onBlocklist(dcapi2_id request, const dcapi2_http_result* result) {
		dcapi2_id expected = request;
		if(!listRequest.compare_exchange_strong(expected, 0)) return;        // the answer to a request given up on (the URL changed)
		const auto s = live.get();
		const uint64_t now = nowUtc.load(memory_order_relaxed);
		if(!result || result->size < offsetof(dcapi2_http_result, body) + sizeof(dcapi2_bytes)) {
			blocklistDue = now + 3600;
			return;
		}
		if(result->error != DCAPI2_OK || result->status != 200) {
			const string reason = result->error != DCAPI2_OK ? string(dcapi2::status_name(result->error)) : "HTTP " + to_string(result->status);
			const string message = result->message.len ? " (" + clean(dcapi2::view(result->message), 200) + ")" : string();
			tell(DCAPI2_SEV_WARNING, "The block list could not be fetched: " + reason + message + ". Sentinel tries again in an hour.");
			blocklistDue = now + 3600;
			return;
		}
		blocklistDue = now + static_cast<uint64_t>(s->blocklistHours) * 3600;
		Blocklist list = sentinel::parse_blocklist(dcapi2::view(result->body));
		const string summary = to_string(list.nicks.size()) + " nicks, " + to_string(list.cids.size()) + " CIDs and " + to_string(list.words.size()) + " words" +
			(list.skipped ? " (" + to_string(list.skipped) + " lines were skipped)" : "");
		{
			lock_guard<mutex> lock(mtx);
			downloaded = std::move(list);
		}
		rebuildFilters();
		applyTrafficSubscriptions();
		tell(DCAPI2_SEV_INFO, "The block list has " + summary + ".");
	}

	// ==== commands and menus (the interface thread) ============================================================================

	void onCommand(const dcapi2_command_ctx& ctx) {
		const string args(trim(dcapi2::view(ctx.args)));
		const size_t space = args.find(' ');
		const string verb = to_lower(string_view(args).substr(0, space));
		const string rest = space == string::npos ? string() : string(trim(string_view(args).substr(space + 1)));
		const dcapi2_id hub = ctx.hub;

		if(verb.empty() || verb == "help") reply(hub, kHelp);
		else if(verb == "status") reply(hub, statusText());
		else if(verb == "watch" || verb == "unwatch") reply(hub, changeWatch(rest, verb == "watch"));
		else if(verb == "watched") reply(hub, watchedText());
		else if(verb == "seen") reply(hub, seenText(rest));
		else if(verb == "quarantine") showQuarantine(hub);
		else if(verb == "release") release(hub, rest);
		else if(verb == "kick") prepareKick(hub, rest);
		else if(verb == "confirm") confirm(hub);
		else if(verb == "cancel") cancel(hub);
		else if(verb == "groups") reply(hub, groupsText());
		else if(verb == "open" || verb == "close") openGroup(hub, to_lower(rest), verb == "open");
		else if(verb == "list") askListByNick(hub, rest);
		else if(verb == "fetch") fetch(hub, rest);
		else if(verb == "fetches") fetchesCommand(hub, to_lower(rest));
		else if(verb == "blocklist" && to_lower(rest) == "reload") fetchBlocklist(true);
		else if(verb == "blocklist") reply(hub, blocklistText());
		else if(verb == "test") reply(hub, testText(rest));
		else reply(hub, "Unknown command. " + string(kHelp));
	}

	string changeWatch(const string& nickText, bool add) {
		const string nick(trim(nickText));
		if(!sentinel::usable_nick(nick)) return "Give a nick: /sentinel " + string(add ? "watch" : "unwatch") + " <nick>";
		string answer;
		{
			lock_guard<mutex> lock(mtx);
			const auto it = std::find_if(watch.begin(), watch.end(), [&](const string& w) { return dcx::iequals(w, nick); });
			if(add) {
				if(it != watch.end()) return clean(nick, 64) + " is watched already.";
				if(watch.size() >= kMaxWatch) return "The watch list is full (" + to_string(kMaxWatch) + ").";
				watch.push_back(nick);
				answer = "Watching " + clean(nick, 64) + ".";
			} else {
				if(it == watch.end()) return clean(nick, 64) + " is not watched.";
				watch.erase(it);
				if(lastSeen.erase(to_lower(nick))) seenDirty = true;
				lastSaid.erase(to_lower(nick));
				answer = "No longer watching " + clean(nick, 64) + ".";
			}
		}
		saveWatch();
		rebuildFilters();
		return answer;
	}

	void watchUser(const dcapi2_menu_ctx& m, bool add) {
		const auto u = api->user(m.user);
		if(!u) { tell(DCAPI2_SEV_WARNING, "That user is not online any more."); return; }
		const string answer = changeWatch(u->nick, add);
		tell(DCAPI2_SEV_INFO, answer);
		if(m.hub) api->chat_local(m.hub, "[Hub Sentinel] " + answer);
	}

	string watchedText() {
		lock_guard<mutex> lock(mtx);
		if(watch.empty()) return "Nobody is watched. /sentinel watch <nick> (or the user menu) adds somebody.";
		string out = "Watched:";
		for(size_t i = 0; i < watch.size(); ++i) out += (i ? ", " : " ") + clean(watch[i], 64);
		return out + ".";
	}

	string seenText(const string& nickText) {
		const string nick(trim(nickText));
		if(!sentinel::usable_nick(nick)) return "Give a nick: /sentinel seen <nick>";
		const uint64_t now = nowUtc.load(memory_order_relaxed);
		auto ago = [now](uint64_t utc) { return dcx::format_utc(utc) + (now >= utc ? " (" + dcx::format_duration(now - utc) + " ago)" : string()); };
		const string lower = to_lower(nick);
		lock_guard<mutex> lock(mtx);
		const auto seen = lastSeen.find(lower);
		const auto said = lastSaid.find(lower);
		if(seen == lastSeen.end() && said == lastSaid.end()) {
			return "No time is known for " + clean(nick, 64) + " (people on the watch list are remembered from when they leave, and from what they say).";
		}
		string out;
		if(seen != lastSeen.end()) out = clean(seen->second.first, 64) + " was last seen " + ago(seen->second.second) + ".";
		if(said != lastSaid.end()) out += (out.empty() ? clean(nick, 64) + " last said" : string(" Last said")) + " something in chat " + ago(said->second) + ".";
		return out;
	}

	void showQuarantine(dcapi2_id hub) {
		if(!hub) { tell(DCAPI2_SEV_INFO, "Open the quarantine from a hub window."); return; }
		const auto held = quarantine.of(hub);
		if(held.empty()) { reply(hub, "Nothing of this hub is in quarantine."); return; }
		string out = "In quarantine (" + to_string(held.size()) + "), the latest last:";
		const size_t from = held.size() > 10 ? held.size() - 10 : 0;
		for(size_t i = from; i < held.size(); ++i) {
			const Held& h = held[i];
			out += "\n  " + to_string(h.serial) + ". <" + clean(h.nick, 64) + "> " + clean(h.text, 200) + "   [" + h.why + "]";
		}
		out += "\n/sentinel release <number> shows one in the chat.";
		reply(hub, out);
	}

	/** Show a dropped message after all: the hub's own line for it, handed back to the program (hub_emulate). */
	void release(dcapi2_id hub, const string& which) {
		if(!hub) { tell(DCAPI2_SEV_INFO, "Release a message from a hub window."); return; }
		int64_t serial = 0;
		if(!which.empty() && (!dcx::parse_i64(which, serial) || serial <= 0)) { reply(hub, "Give the number the quarantine shows: /sentinel release 12"); return; }
		auto held = quarantine.take(hub, static_cast<uint64_t>(serial));
		if(!held) { reply(hub, which.empty() ? "Nothing of this hub is in quarantine." : "There is no message " + which + " in the quarantine of this hub."); return; }
		const auto h = api->hub(hub);
		if(!h) { reply(hub, "The hub is gone."); return; }
		optional<string> line;
		if(h->protocol == DCAPI2_PROTO_ADC) {
			const auto u = held->user ? api->user(held->user) : nullopt;
			if(!u) {
				reply(hub, clean(held->nick, 64) + " is not online any more, so the message cannot be shown as theirs.");
				quarantine.restore(std::move(*held));
				return;
			}
			line = sentinel::adc_chat_line(u->sid, held->text, held->thirdPerson);
		} else {
			line = sentinel::nmdc_chat_line(held->nick, held->text, held->thirdPerson);
		}
		if(!line) {
			reply(hub, h->protocol == DCAPI2_PROTO_ADC ? "That message cannot be shown again." :
				"On an NMDC hub only a message in plain ASCII from a plain ASCII nick can be shown again (the hub's character set is not known).");
			quarantine.restore(std::move(*held));
			return;
		}
		const auto status = api->hub_emulate(hub, *line);
		if(status != DCAPI2_OK) {
			reply(hub, string("Cannot show it: ") + dcapi2::status_name(status));
			quarantine.restore(std::move(*held));
		}
	}

	// ---- operator actions

	/** A user on a hub by nick, among those the host has told Sentinel about (it has no list of a hub's users to ask). */
	dcapi2_id findByNick(dcapi2_id hub, string_view nick) {
		lock_guard<mutex> lock(peopleMutex);
		for(const auto& entry: people) if(entry.second.hub == hub && dcx::iequals(entry.second.nick, nick)) return entry.first;
		return 0;
	}

	void prepareKick(dcapi2_id hub, const string& argsText) {
		if(!hub) { tell(DCAPI2_SEV_INFO, "Kick from a hub window."); return; }
		const size_t space = argsText.find(' ');
		const string nick = argsText.substr(0, space);
		const string reason = space == string::npos ? string() : string(trim(string_view(argsText).substr(space + 1)));
		if(!sentinel::usable_nick(nick)) { reply(hub, "Usage: /sentinel kick <nick> [reason]"); return; }
		prepareKickFor(hub, findByNick(hub, nick), nick, reason);
	}

	void prepareKickOf(dcapi2_id user) {
		const auto u = api->user(user);
		if(!u) { tell(DCAPI2_SEV_WARNING, "That user is not online any more."); return; }
		prepareKickFor(u->hub, user, u->nick, "");
	}

	void prepareKickFor(dcapi2_id hub, dcapi2_id user, const string& nickText, const string& reasonText) {
		const auto s = live.get();
		const auto h = api->hub(hub);
		if(!h) { tell(DCAPI2_SEV_WARNING, "The hub is gone."); return; }
		if(!(h->flags & DCAPI2_HUBF_OP)) { reply(hub, "You are not an operator on this hub."); return; }
		const string nick = clean(nickText, 64);
		const string reason = reasonText.empty() ? s->kickReason : clean(reasonText, 200);
		Pending p;
		if(h->protocol == DCAPI2_PROTO_NMDC) {
			if(!sentinel::nmdc_nick_ok(nickText)) { reply(hub, "On NMDC Sentinel kicks only nicks of plain ASCII without spaces, $ or |."); return; }
			// The program's own kick for NMDC: tell the user why, say it in chat, then $Kick.
			if(user) p.steps.push_back({ Step::Pm, user, "You are being kicked because: " + reason });
			p.steps.push_back({ Step::ChatMe, hub, "is kicking " + nick + " because: " + reason });
			p.steps.push_back({ Step::Raw, hub, "$Kick " + nickText });
		} else {
			if(s->adcKick.empty()) { reply(hub, "Set the hub's kick command first (adc_kick, for example +kick %[nick] %[reason])."); return; }
			const string commandText = sentinel::expand_kick(s->adcKick, nick, reason);
			if(commandText.empty()) { reply(hub, "The kick command came out empty."); return; }
			p.steps.push_back({ Step::Chat, hub, commandText });
		}
		p.what = "kick " + nick + " on " + clean(h->name.empty() ? h->url : h->name, 80);
		p.expires = nowUtc.load(memory_order_relaxed) + kConfirmSeconds;
		string out = "To " + p.what + " Sentinel will send:";
		for(const auto& step: p.steps) out += "\n  " + describe(step);
		out += "\n/sentinel confirm within " + to_string(kConfirmSeconds) + " seconds" +
			(s->dryRun ? " (a dry run: nothing is sent; turn off dry_run to send)." : " sends it; /sentinel cancel forgets it.");
		{
			lock_guard<mutex> lock(mtx);
			pending = std::move(p);
		}
		reply(hub, out);
	}

	static string describe(const Step& step) {
		switch(step.kind) {
		case Step::Pm: return "private message: " + step.text;
		case Step::Chat: return "chat: " + step.text;
		case Step::ChatMe: return "chat (/me): " + step.text;
		case Step::Raw: return "protocol: " + step.text;
		}
		return string();
	}

	void confirm(dcapi2_id hub) {
		optional<Pending> p;
		{
			lock_guard<mutex> lock(mtx);
			p.swap(pending);
		}
		if(!p) { reply(hub, "Nothing to confirm."); return; }
		if(nowUtc.load(memory_order_relaxed) > p->expires) { reply(hub, "That was more than " + to_string(kConfirmSeconds) + " seconds ago: prepare it again."); return; }
		if(live.get()->dryRun) {
			reply(hub, "Dry run: " + p->what + " was not sent.");
			queueNote(DCAPI2_SEV_INFO, "Dry run: " + p->what);
			return;
		}
		for(const auto& step: p->steps) {
			dcapi2_status status = DCAPI2_OK;
			switch(step.kind) {
			case Step::Pm: status = api->pm_send(step.target, step.text); break;
			case Step::Chat: status = api->chat_send(step.target, step.text); break;
			case Step::ChatMe: status = api->chat_send(step.target, step.text, true); break;
			case Step::Raw: status = api->hub_send_raw(step.target, step.text); break;
			}
			if(status != DCAPI2_OK && step.kind != Step::Pm) {        // the private message is a courtesy: the user may have left
				reply(hub, "Stopped: " + describe(step) + " failed (" + dcapi2::status_name(status) + ").");
				return;
			}
		}
		reply(hub, "Done: " + p->what + ".");
		queueNote(DCAPI2_SEV_WARNING, "Operator action: " + p->what);
	}

	void cancel(dcapi2_id hub) {
		bool had = false;
		{
			lock_guard<mutex> lock(mtx);
			had = pending.has_value();
			pending.reset();
		}
		reply(hub, had ? "Cancelled." : "Nothing to cancel.");
	}

	// ---- hub groups

	string groupsText() {
		const auto s = live.get();
		if(s->groups.empty()) return "No hub groups are set (groups: name = address address; name = ...).";
		string out = "Hub groups:";
		for(const auto& g: s->groups) out += "\n  " + g.name + ": " + to_string(g.urls.size()) + (g.urls.size() == 1 ? " hub" : " hubs");
		return out;
	}

	void openGroup(dcapi2_id hub, const string& name, bool open) {
		const auto s = live.get();
		const Group* group = nullptr;
		for(const auto& g: s->groups) if(g.name == name) group = &g;
		if(!group) {
			reply(hub, name.empty() ? "Give a group: /sentinel " + string(open ? "open" : "close") + " <group>" : "There is no group " + clean(name, 24) + ". " + groupsText());
			return;
		}
		size_t done = 0, skipped = 0;
		string problem;
		for(const auto& url: group->urls) {
			const auto found = api->find_hub(url);
			dcapi2_status status = DCAPI2_OK;
			if(open) {
				if(found) { ++skipped; continue; }
				status = api->hub_connect(url);
			} else {
				if(!found) { ++skipped; continue; }
				status = api->hub_close(*found);
			}
			if(status == DCAPI2_OK) { ++done; continue; }
			problem = string(dcapi2::status_name(status)) + (status == DCAPI2_E_UNSUPPORTED ? " (there is no window to open a hub in)" : "");
			break;
		}
		string out = string(open ? "Opening " : "Closed ") + to_string(done) + (done == 1 ? " hub" : " hubs") + " of " + group->name;
		if(skipped) out += " (" + to_string(skipped) + (open ? " open already)" : " not open)");
		if(!problem.empty()) out += "; stopped: " + problem;
		reply(hub, out + ".");
	}

	// ---- the queue

	void askListByNick(dcapi2_id hub, const string& nick) {
		if(!hub || !sentinel::usable_nick(nick)) { reply(hub, "Usage, in a hub window: /sentinel list <nick>"); return; }
		const dcapi2_id user = findByNick(hub, nick);
		if(!user) {
			reply(hub, "Sentinel does not know " + clean(nick, 64) + " on this hub (it knows those who came after it started): use the user menu, Hub Sentinel: get file list.");
			return;
		}
		askList(hub, user);
	}

	void askList(dcapi2_id hub, dcapi2_id user) {
		const auto u = api->user(user);
		if(!u) { tell(DCAPI2_SEV_WARNING, "That user is not online any more."); return; }
		const auto status = api->queue_add_list(user);
		string answer;
		if(status == DCAPI2_OK) {
			{
				lock_guard<mutex> lock(mtx);
				while(listAsks.size() >= kMaxLists) listAsks.pop_front();
				listAsks.push_back({ u->nick, nowUtc.load(memory_order_relaxed) });
			}
			answer = "Fetching the file list of " + clean(u->nick, 64) + ".";
		} else {
			answer = "Cannot fetch the file list of " + clean(u->nick, 64) + ": " + dcapi2::status_name(status);
		}
		tell(DCAPI2_SEV_INFO, answer);
		if(hub) api->chat_local(hub, "[Hub Sentinel] " + answer);
	}

	void fetch(dcapi2_id hub, const string& link) {
		const auto m = sentinel::parse_magnet(link);
		if(!m) { reply(hub, "Give a magnet link with a root hash and a size: /sentinel fetch magnet:?xt=urn:tree:tiger:...&xl=...&dn=..."); return; }
		const string target = "Sentinel/" + sentinel::safe_file_name(m->name.empty() ? m->tth : m->name);
		{
			lock_guard<mutex> lock(mtx);
			if(fetches.size() >= kMaxFetches) { reply(hub, "Sentinel keeps track of " + to_string(kMaxFetches) + " downloads at most: let some finish first."); return; }
		}
		const auto status = api->queue_add_file(m->tth, m->size, target);
		if(status != DCAPI2_OK) { reply(hub, string("Cannot queue it: ") + dcapi2::status_name(status)); return; }
		{
			lock_guard<mutex> lock(mtx);
			if(std::find(fetches.begin(), fetches.end(), target) == fetches.end()) fetches.push_back(target);
		}
		reply(hub, "Queued " + clean(target, 200) + " (" + dcx::format_bytes(m->size) + ").");
	}

	void fetchesCommand(dcapi2_id hub, const string& what) {
		vector<string> targets;
		{
			lock_guard<mutex> lock(mtx);
			targets = fetches;
		}
		if(what.empty()) {
			if(targets.empty()) { reply(hub, "Nothing Sentinel fetched is in the queue."); return; }
			string out = "Fetched by Sentinel:";
			for(const auto& t: targets) {
				const auto q = api->queue_item(t);
				out += "\n  " + clean(t, 200);
				if(!q) out += "  (not in the queue)";
				else if(q->priority == 0) out += "  (paused)";
				else out += "  " + dcx::format_bytes(q->downloaded) + " of " + dcx::format_bytes(q->file_size);
			}
			reply(hub, out);
			return;
		}
		if(what != "pause" && what != "resume") { reply(hub, "Usage: /sentinel fetches [pause | resume]"); return; }
		size_t changed = 0, gone = 0;
		for(const auto& t: targets) {
			bool paused = false;
			const auto status = api->queue_pause(t, what == "pause", &paused);
			if(status == DCAPI2_OK) {
				++changed;
			} else if(status == DCAPI2_E_NOTFOUND) {
				++gone;
				lock_guard<mutex> lock(mtx);
				fetches.erase(std::remove(fetches.begin(), fetches.end(), t), fetches.end());
			}
		}
		reply(hub, string(what == "pause" ? "Paused " : "Resumed ") + to_string(changed) + (changed == 1 ? " download" : " downloads") +
			(gone ? " (" + to_string(gone) + " were not in the queue any more)" : "") + ".");
	}

	string blocklistText() {
		const auto s = live.get();
		if(s->blocklistUrl.empty()) return "No block list is set (blocklist_url).";
		lock_guard<mutex> lock(mtx);
		return "The block list (" + clean(s->blocklistUrl, 200) + ") has " + to_string(downloaded.nicks.size()) + " nicks, " + to_string(downloaded.cids.size()) +
			" CIDs and " + to_string(downloaded.words.size()) + " words. /sentinel blocklist reload fetches it again.";
	}

	/** Would a message be dropped for its words? (Flood and the block list depend on who says it.) */
	string testText(const string& text) {
		if(text.empty()) return "Usage: /sentinel test <text>";
		const auto f = filters.get();
		if(f->chatFilterRunning) return "Chat Filter is running and filters words, so Sentinel does not.";
		const string lower = to_lower(dcx::truncate_utf8(text, kScanBytes));
		for(const auto& word: f->words) if(word.find(lower) != string::npos) return "It would be dropped: it contains \"" + clean(word.text(), 48) + "\".";
		return "It would not be dropped for its words.";
	}

	// ==== members ============================================================================================================

	dcapi2::Host* api = nullptr;
	unique_ptr<dcx::LogTab> logTab;
	dcx::Snapshot<Settings> live;
	dcx::Snapshot<Filters> filters;
	dcx::OwnNicks ownNicks;
	dcx::NotifyBudget notifyBudget;
	sentinel::FloodGuard flood;
	sentinel::PerSecond searchRate;
	sentinel::Quarantine quarantine;
	atomic<uint64_t> nowUtc { 0 };
	atomic<bool> chatFilterRunning { false }, droppedSaid { false };
	atomic<const dcapi2_ui_win32*> native { nullptr };

	// What the interface thread and the dispatcher share.
	mutex mtx;
	vector<string> watch;
	map<string, pair<string, uint64_t>> lastSeen;           // lower-case nick -> (nick, when they left)
	map<string, uint64_t> lastSaid;                         // lower-case nick -> when they last said something (not stored)
	bool seenDirty = false;
	map<dcapi2_id, string> hubNames;
	Blocklist downloaded;
	optional<Pending> pending;
	deque<ListAsk> listAsks;
	vector<ListItem> lists;
	vector<string> fetches;                                 // targets as queued ("Sentinel/<name>")

	// What the interceptors share with the others.
	mutex peopleMutex;
	map<dcapi2_id, Person> people;
	set<dcapi2_id> lookups;                                 // users to ask the host about
	map<dcapi2_id, uint32_t> selfSid;                       // hub -> our own ADC session ID there
	mutex guardMutex;
	uint64_t guardHash = 0;
	int64_t guardMs = 0;
	mutex notesMutex;
	deque<Note> notes;
	map<string, DropCount> drops;
	size_t dropsUnsaid = 0;

	// The dispatcher's alone.
	map<dcapi2_id, PeerLook> peers;
	uint64_t minutes = 0, lastFlash = 0;
	bool syslogRefused = false, firstTick = true;

	// The block list's request.
	mutex fetchMutex;
	atomic<dcapi2_id> listRequest { 0 };
	atomic<uint64_t> blocklistDue { 0 };

	atomic<uint64_t> floodDrops { 0 }, repeatDrops { 0 }, blockedDrops { 0 }, wordDrops { 0 }, searchDrops { 0 }, redirectsBlocked { 0 },
		peersClosed { 0 }, guarded { 0 }, aliased { 0 }, udpSeen { 0 }, notesLost { 0 }, flashes { 0 }, flashRuns { 0 };

	mutex subsMutex;                                        // the subscriptions made and given back while running
	bool stopping = false;
	dcapi2::Subscription hubLines, peerLines;
	dcapi2::Subscription chatIn, pmIn, chatOut, pmOut, decorator;
	dcapi2::Subscription chatSeen, userOnline, userOffline, hubOnline, hubOffline, udpIn, secondTick, minuteTick, configChanged, uiReady;
	vector<dcapi2::Subscription> queueSubs;
	dcapi2::Command command;
	dcapi2::MenuItem statusItem, reloadItem, quarantineItem, releaseItem, watchItem, unwatchItem, listItem, kickItem;
};

} // namespace

DCAPI2_PLUGIN(Sentinel, "{95a5ff28-c1c7-4864-a033-2fbf3acc9409}", "Hub Sentinel", "1.0.0",
	DCAPI2_CAP_CHAT_READ | DCAPI2_CAP_CHAT_WRITE | DCAPI2_CAP_CHAT_INTERCEPT | DCAPI2_CAP_NET_TAP | DCAPI2_CAP_NET_INTERCEPT |
	DCAPI2_CAP_NET_UDP_SEND | DCAPI2_CAP_HUB_READ | DCAPI2_CAP_HUB_CONTROL | DCAPI2_CAP_QUEUE_READ | DCAPI2_CAP_QUEUE_WRITE |
	DCAPI2_CAP_HTTP | DCAPI2_CAP_CORE_STATS | DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY | DCAPI2_CAP_UI_NATIVE,
	0)

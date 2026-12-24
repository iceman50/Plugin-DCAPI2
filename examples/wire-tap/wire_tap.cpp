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
 * Wire Tap: a window onto what your client says to hubs and to other users, and what they say back.
 *
 * Protocols are easiest to learn, and bugs in them easiest to find, by looking at the lines themselves: "BINF ...", "$Search ...",
 * "CGET file ...". This plugin shows them in a tab, one line for each, with which way it went, on what kind of connection, to what
 * address, and whether the host cut or censored it.
 *
 * It is a tool to be handled with care, and is built so that it is hard to leave a mistake lying about:
 *
 *  - It is OFF. The settings do not turn it on; a menu item and /wiretap on do, each time, and it stops by itself after a few
 *    minutes. While it is off it has no subscription to any of the traffic, so the host does not even copy a line for it.
 *  - It asks for net.tap and not for net.tap.credentials, so the host takes the hub password (HPAS, $MyPass) and the private ID
 *    and key parameters (PD, KY) out of each line before the plugin sees it. The line says "[redacted]" when that happened.
 *  - What people say is on the wire too. By default the text of chat and private messages is not shown (only that there was one,
 *    and how long); a setting shows it.
 *  - Nothing is written to a file, kept in a list or sent anywhere: lines go to the tab, and the tab is the host's.
 *  - It needs a window to show lines in. Without one (the daemon) it captures nothing.
 *
 * And it shows how to be a good citizen of a busy event stream:
 *
 *  - One observer for each kind of line wanted (hub, peer, UDP, in, out), made when capture starts and given back when it stops,
 *    with the number of payload bytes it wants (observe_opts.max_payload): the host cuts the line before it is queued.
 *  - A busy hub can send tens of thousands of lines a second. The callback looks at no more than 2000 of them a second, shows no
 *    more than the limit the user set (and the host would refuse more than 500 a second in any case), and says once a second how
 *    many it did not show. The host's queue is 20,000 events deep; when it overflows the host sends a DROPPED report to an observer
 *    and this plugin says so.
 *  - Everything that is shown came from somebody else (a hub, a stranger's client), so it is cleaned first (clean()): bytes that
 *    are not UTF-8, control characters and escape sequences cannot get to the window.
 *  - Binary lines are shown as their size and the first bytes in hex.
 *  - Size-prefixed structures: an event smaller than the fields used is not read.
 *
 * Thread use: observers run on the dispatcher; the menu and command on the interface thread; a setting changed on the settings page
 * arrives as an event, on the dispatcher. The callbacks that see traffic take no lock and use atomics and an immutable settings
 * snapshot; the only lock (toggle) is held by the code that starts and stops capture, and a callback never waits for it.
 */

#include <dcapi2.hpp>

#include "plugin_support.hpp"
#include "plugin_util.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using std::string, std::string_view, std::to_string;
using std::make_pair, std::vector;
using std::make_unique, std::unique_ptr;
using std::atomic, std::lock_guard, std::memory_order_relaxed, std::mutex;
using std::max, std::min;

namespace {

constexpr size_t kMaxPatterns = 16;
constexpr size_t kMaxPatternBytes = 48;
constexpr size_t kMaxShownBytes = 3000;         // of one payload in a line of the tab (which takes 4096 with what comes before)
constexpr size_t kHexBytes = 24;                // of a binary line
constexpr uint32_t kMaxExaminedPerSecond = 2000;
constexpr uint32_t kMaxLinesPerSecond = 400;    // the host takes 500 a second: this leaves room for the plugin's own lines

enum class Direction { Both, In, Out };

struct Settings {
	bool hub = true, peer = false, udp = false;
	Direction direction = Direction::Both;
	vector<dcx::Needle> only, hide;
	bool hideChat = true;
	uint32_t payload = 512;
	uint32_t rate = 100;
	uint32_t minutes = 10;
};

enum class Chat { None, Public, Private };

/** Is this line somebody's chat or private message? (On the hub channel: the first character says in NMDC, the command in ADC.) */
Chat chatKind(int32_t protocol, string_view line) {
	if(protocol == DCAPI2_PROTO_ADC) {
		// "BMSG <sid> text": a type letter and a three-letter command, then a space or the end
		if(line.size() >= 4 && line.compare(1, 3, "MSG") == 0 && (line.size() == 4 || line[4] == ' ')) {
			switch(line[0]) {
			case 'D': case 'E': return Chat::Private;
			case 'B': case 'F': case 'H': case 'I': return Chat::Public;
			default: break;
			}
		}
	} else if(protocol == DCAPI2_PROTO_NMDC) {
		if(!line.empty() && line.front() == '<') return Chat::Public;
		if(line.compare(0, 4, "$To:") == 0 || line.compare(0, 6, "$MCTo:") == 0) return Chat::Private;
	}
	return Chat::None;
}

bool isOut(int32_t event) { return event == DCAPI2_EV_NET_HUB_OUT || event == DCAPI2_EV_NET_PEER_OUT || event == DCAPI2_EV_NET_UDP_OUT; }

const char* channelOf(int32_t event) {
	switch(event) {
	case DCAPI2_EV_NET_HUB_IN: case DCAPI2_EV_NET_HUB_OUT: return "hub";
	case DCAPI2_EV_NET_PEER_IN: case DCAPI2_EV_NET_PEER_OUT: return "peer";
	case DCAPI2_EV_NET_UDP_IN: case DCAPI2_EV_NET_UDP_OUT: return "udp";
	default: return "?";
	}
}

/** Binary, for this plugin: not a line of text a person could read. Tab, CR and LF are text; other control bytes are not. */
bool looksBinary(string_view bytes) {
	for(const char c: bytes) {
		const auto u = static_cast<unsigned char>(c);
		if((u < 0x20 && u != '\t' && u != '\n' && u != '\r') || u == 0x7F) return true;
	}
	return false;
}

string hexOf(string_view bytes) {
	static const char digits[] = "0123456789abcdef";
	string out;
	const size_t n = min(bytes.size(), kHexBytes);
	for(size_t i = 0; i < n; ++i) {
		out += digits[static_cast<unsigned char>(bytes[i]) >> 4];
		out += digits[static_cast<unsigned char>(bytes[i]) & 15];
	}
	if(bytes.size() > n) out += "...";
	return out;
}

/** One line of the tab for one line on the wire. `bytes` is what the host gave (cut to the cap, credentials taken out). */
string describe(int32_t event, const dcapi2_net_event& ev, string_view bytes, const Settings& settings) {
	string line = isOut(event) ? ">> " : "<< ";
	line += channelOf(event);
	if(ev.channel == DCAPI2_NET_HUB && ev.hub) line += "#" + to_string(ev.hub);
	if(ev.channel == DCAPI2_NET_PEER && ev.peer) line += "#" + to_string(ev.peer);
	line += ev.protocol == DCAPI2_PROTO_ADC ? " adc" : ev.protocol == DCAPI2_PROTO_NMDC ? " nmdc" : " ?";
	const string encoding = dcx::clean(dcapi2::view(ev.encoding), 32);
	if(ev.protocol == DCAPI2_PROTO_NMDC && !encoding.empty() && !dcx::iequals(encoding, "utf-8")) line += "/" + encoding;
	const string ip = dcx::clean(dcapi2::view(ev.ip), 64);
	line += " " + (ip.empty() ? string("?") : ip);
	if(ev.port) line += ":" + to_string(ev.port);
	if(ev.flags & DCAPI2_NETF_TLS) line += " tls";
	line += " | ";

	const uint64_t size = ev.original_len >= bytes.size() ? ev.original_len : bytes.size();
	const Chat chat = settings.hideChat ? chatKind(ev.protocol, bytes) : Chat::None;
	if(chat != Chat::None) {
		line += string(chat == Chat::Private ? "private message" : "chat") + ": text hidden (" + to_string(size) + " bytes)";
	} else if((ev.flags & DCAPI2_NETF_BINARY) || looksBinary(bytes)) {
		line += "[binary, " + to_string(size) + " bytes] " + hexOf(bytes);
	} else {
		line += dcx::clean(bytes, kMaxShownBytes);
	}
	if(ev.flags & DCAPI2_NETF_REDACTED) line += "  [redacted]";
	if(ev.flags & DCAPI2_NETF_TRUNCATED) line += "  [cut: " + to_string(bytes.size()) + " of " + to_string(size) + " bytes]";
	return line;
}

class WireTap : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		api = &host;
		logTab = make_unique<dcx::LogTab>(host, "Wire Tap");
		readSettings();

		dcapi2_status status = DCAPI2_OK;
		// The clock is watched all the time (one event a second); the traffic only while capturing.
		secondTick = host.observe(DCAPI2_EV_TIMER_SECOND, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_TIMER_SECOND) onSecond();
		}, nullptr, &status);
		if(!secondTick) host.warning(string("cannot watch the clock: ") + dcapi2::status_name(status) + ": the limits per second and the stop after a time will not work");
		configChanged = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED) onConfig();
		});
		command = host.command("wiretap", "Wire Tap: /wiretap on | off | status",
			[this](const dcapi2_command_ctx& ctx) { onCommand(dcx::to_lower(dcx::trim(dcapi2::view(ctx.args)))); }, &status);
		if(!command) host.warning(string("the /wiretap command is not available: ") + dcapi2::status_name(status));
		startItem = host.menu_add(DCAPI2_MENU_PLUGINS, "Wire Tap: start capture", [this](const dcapi2_menu_ctx&) { begin(); }, {}, &status);
		stopItem = host.menu_add(DCAPI2_MENU_PLUGINS, "Wire Tap: stop capture", [this](const dcapi2_menu_ctx&) { end(""); }, {}, &status);
		if(!startItem || !stopItem) host.info(string("no menu items (use /wiretap on and /wiretap off): ") + dcapi2::status_name(status));
		host.info("started, not capturing");
		return DCAPI2_OK;
	}

	void stop() override {
		// The host has revoked the plugin's handles already: giving them back is answered E_STATE, which is harmless.
		capturing = false;
		{
			lock_guard<mutex> lock(toggle);
			subs.clear();
		}
		secondTick.reset();
		configChanged.reset();
		command.reset();
		startItem.reset();
		stopItem.reset();
		logTab->close();
	}

private:
	// ---- settings ----------------------------------------------------------------------------------------------

	void readSettings() {
		Settings s;
		s.hub = api->get_bool("hub").value_or(true);
		s.peer = api->get_bool("peer").value_or(false);
		s.udp = api->get_bool("udp").value_or(false);
		const string direction = api->get_string("direction").value_or("both");
		s.direction = direction == "in" ? Direction::In : direction == "out" ? Direction::Out : Direction::Both;
		s.only = dcx::parse_needles(api->get_string("only").value_or(""), ';', kMaxPatterns, kMaxPatternBytes);
		s.hide = dcx::parse_needles(api->get_string("hide").value_or(""), ';', kMaxPatterns, kMaxPatternBytes);
		s.hideChat = api->get_bool("hide_chat").value_or(true);
		s.payload = static_cast<uint32_t>(min<int64_t>(4096, max<int64_t>(64, api->get_int("payload").value_or(512))));
		s.rate = static_cast<uint32_t>(min<int64_t>(kMaxLinesPerSecond, max<int64_t>(1, api->get_int("rate").value_or(100))));
		s.minutes = static_cast<uint32_t>(min<int64_t>(240, max<int64_t>(1, api->get_int("minutes").value_or(10))));
		live.set(std::move(s));
	}

	/** A setting changed. If it changes what is wanted from the host, the observers are made again. */
	void onConfig() {
		readSettings();
		lock_guard<mutex> lock(toggle);
		if(!capturing) return;
		subs.clear();
		const auto s = live.get();
		if(!s->hub && !s->peer && !s->udp) {
			capturing = false;
			say(DCAPI2_SEV_WARNING, "Capture stopped: no kind of connection is selected any more. " + counts());
			return;
		}
		dcapi2_status status = DCAPI2_OK;
		if(!subscribeAll(*s, status)) {
			subs.clear();
			capturing = false;
			say(DCAPI2_SEV_WARNING, string("Capture stopped: the new settings cannot be used (") + dcapi2::status_name(status) + ").");
		} else {
			say(DCAPI2_SEV_INFO, "Settings changed: " + summary(*live.get()));
		}
	}

	static string summary(const Settings& s) {
		string what;
		for(const auto& item: { make_pair(s.hub, "hub"), make_pair(s.peer, "peer"), make_pair(s.udp, "udp") }) {
			if(item.first) what += (what.empty() ? "" : ", ") + string(item.second);
		}
		if(what.empty()) what = "nothing selected";
		return what + (s.direction == Direction::In ? ", incoming only" : s.direction == Direction::Out ? ", outgoing only" : ", both ways") +
			", up to " + to_string(s.payload) + " bytes a line, at most " + to_string(s.rate) + " lines a second, " +
			(s.hideChat ? "chat text hidden" : "chat text shown");
	}

	// ---- capture on and off ----------------------------------------------------------------------------------------

	/** One observer for each kind of line that is wanted, each asking the host for no more than `payload` bytes of a line. */
	bool subscribeAll(const Settings& s, dcapi2_status& status) {
		dcapi2_observe_opts opts {};
		opts.size = sizeof(opts);
		opts.max_payload = s.payload;
		vector<int32_t> events;
		const bool in = s.direction != Direction::Out, out = s.direction != Direction::In;
		if(s.hub) { if(in) events.push_back(DCAPI2_EV_NET_HUB_IN); if(out) events.push_back(DCAPI2_EV_NET_HUB_OUT); }
		if(s.peer) { if(in) events.push_back(DCAPI2_EV_NET_PEER_IN); if(out) events.push_back(DCAPI2_EV_NET_PEER_OUT); }
		if(s.udp) { if(in) events.push_back(DCAPI2_EV_NET_UDP_IN); if(out) events.push_back(DCAPI2_EV_NET_UDP_OUT); }
		for(const int32_t event: events) {
			auto sub = api->observe(event, [this](int32_t received, const void* payload) { onTraffic(received, payload); }, &opts, &status);
			if(!sub) return false;
			subs.push_back(std::move(sub));
		}
		status = DCAPI2_OK;
		return true;
	}

	bool begin() {
		lock_guard<mutex> lock(toggle);
		if(capturing) { say(DCAPI2_SEV_INFO, "Already capturing."); return true; }
		if(!logTab->is_open()) {
			say(DCAPI2_SEV_WARNING, "There is no window to show the traffic in, so nothing is captured.");
			return false;
		}
		const auto s = live.get();
		if(!s->hub && !s->peer && !s->udp) {
			say(DCAPI2_SEV_WARNING, "No kind of connection is selected in the settings of Wire Tap.");
			return false;
		}
		resetCounters();
		capturing = true;                      // before the observers: lines may come at once
		dcapi2_status status = DCAPI2_OK;
		if(!subscribeAll(*s, status)) {
			subs.clear();
			capturing = false;
			say(DCAPI2_SEV_WARNING, string("Cannot watch the traffic: ") + dcapi2::status_name(status) +
				(status == DCAPI2_E_DENIED ? " (the net.tap capability was not granted)" : ""));
			return false;
		}
		say(DCAPI2_SEV_WARNING, "Capture started: " + summary(*s) + ". It stops by itself after " + to_string(s->minutes) + " minutes.");
		return true;
	}

	void end(const string& why) {
		lock_guard<mutex> lock(toggle);
		if(!capturing.exchange(false)) {
			if(why.empty()) say(DCAPI2_SEV_INFO, "Not capturing.");
			return;
		}
		subs.clear();                          // given back: the host stops copying lines for this plugin
		say(DCAPI2_SEV_WARNING, "Capture stopped" + why + ": " + counts());
	}

	string counts() const {
		return to_string(shown.load()) + " lines shown, " + to_string(filtered.load()) + " left out by the filters, " +
			to_string(limited.load()) + " not shown because of the limits.";
	}

	void resetCounters() {
		shown = 0; filtered = 0; limited = 0;
		elapsed = 0;
	}

	// ---- the traffic (the dispatcher thread) ---------------------------------------------------------------------------

	void onTraffic(int32_t event, const void* payload) {
		if(event == DCAPI2_EV_DROPPED) {
			const auto* report = static_cast<const dcapi2_dropped_event*>(payload);
			if(report && report->size >= offsetof(dcapi2_dropped_event, total) + sizeof(uint64_t) && capturing) {
				say(DCAPI2_SEV_WARNING, "The host lost " + to_string(report->dropped) + " lines because this plugin could not keep up (" +
					to_string(report->total) + " in all). Narrow the filters or lower the rate.");
			}
			return;
		}
		if(!capturing || !payload) return;
		const auto* ev = static_cast<const dcapi2_net_event*>(payload);
		// A structure is as big as its `size` says: one that ends before the payload is not read for it.
		if(ev->size < offsetof(dcapi2_net_event, payload) + sizeof(dcapi2_bytes)) return;

		// A busy hub: look at a limited number of lines a second, whatever the settings are.
		if(++examinedNow > kMaxExaminedPerSecond) { ++limitedNow; limited.fetch_add(1, memory_order_relaxed); return; }

		const auto s = live.get();
		const string_view bytes = dcapi2::view(ev->payload);
		if(!s->only.empty() || !s->hide.empty()) {
			const string lower = dcx::to_lower(bytes);
			bool wanted = s->only.empty();
			for(const auto& needle: s->only) if(needle.find(lower) != string_view::npos) { wanted = true; break; }
			for(const auto& needle: s->hide) if(needle.find(lower) != string_view::npos) { wanted = false; break; }
			if(!wanted) { filtered.fetch_add(1, memory_order_relaxed); return; }
		}
		if(shownNow >= s->rate) { ++limitedNow; limited.fetch_add(1, memory_order_relaxed); return; }
		++shownNow;
		shown.fetch_add(1, memory_order_relaxed);
		if(logTab) logTab->line(DCAPI2_SEV_INFO, describe(event, *ev, bytes, *s));
	}

	void onSecond() {
		examinedNow = 0;
		shownNow = 0;
		if(limitedNow > 0) {
			say(DCAPI2_SEV_WARNING, to_string(limitedNow) + " lines were not shown in the last second (at most " + to_string(live.get()->rate) +
				" are shown a second, and no more than " + to_string(kMaxExaminedPerSecond) + " looked at).");
			limitedNow = 0;
		}
		if(capturing && ++elapsed >= static_cast<uint64_t>(live.get()->minutes) * 60) end(" (time is up)");
	}

	// ---- the command ----------------------------------------------------------------------------------------------

	void onCommand(const string& what) {
		if(what == "on" || what == "start") {
			begin();
		} else if(what == "off" || what == "stop") {
			end("");
		} else if(what.empty() || what == "status") {
			if(capturing) say(DCAPI2_SEV_INFO, "Capturing: " + summary(*live.get()) + ". So far: " + counts());
			else say(DCAPI2_SEV_INFO, "Not capturing. /wiretap on starts it (the Plugins menu has it too).");
		} else {
			say(DCAPI2_SEV_INFO, "Usage: /wiretap on | off | status");
		}
	}

	/** Where there is a tab, there; where there is not, the system log. Never a line of traffic: only what the plugin itself has to say. */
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

	mutex toggle;                                // starting and stopping capture; the callbacks that see traffic never take it
	vector<dcapi2::Subscription> subs;           // under toggle
	atomic<bool> capturing { false };

	// Counters. The ones with Now in the name are the dispatcher's alone (one second's worth, started again by every tick of the
	// clock); the others are read, and started again, by the interface thread too.
	atomic<uint64_t> shown { 0 }, filtered { 0 }, limited { 0 };
	atomic<uint64_t> elapsed { 0 };              // seconds of capture, counted by the timer
	uint32_t examinedNow = 0, shownNow = 0, limitedNow = 0;

	dcapi2::Subscription secondTick, configChanged;
	dcapi2::Command command;
	dcapi2::MenuItem startItem, stopItem;
};

} // namespace

DCAPI2_PLUGIN(WireTap, "{f1dbe853-2408-48b8-a5d3-cf5977957702}", "Wire Tap", "1.0.0",
	DCAPI2_CAP_NET_TAP | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_MENU,
	0)

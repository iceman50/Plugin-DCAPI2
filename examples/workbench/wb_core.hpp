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
 * The parts of the DCAPI2 Workbench that do not talk to the host, so that each can be read and tested on its own:
 *
 *  - Args            the words of a command line, and the rest of the line from a word on (text to send is taken whole)
 *  - parse_number    a decimal or 0x hexadecimal number, with nothing else around it
 *  - the events      their names, which can be watched and which intercepted, and the groups ("net", "chat.in", "all")
 *  - describe()      one line for an event's record, from fields the record's size says are there; text from the network is
 *                    cleaned (it is what a stranger typed) and cut, and a binary payload is shown in hexadecimal
 *  - LineGate        so many lines a second and no more, with a count of those held back
 */

#ifndef WB_CORE_HPP
#define WB_CORE_HPP

#include <dcapi2.hpp>

#include "plugin_util.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace wb {

using std::string, std::string_view, std::to_string;
using std::pair, std::vector;
using std::lock_guard, std::mutex;
namespace chrono = std::chrono;
using dcx::clean, dcx::format_bytes, dcx::format_utc, dcx::is_space;

// ---- the words of a command ---------------------------------------------------------------------------------

/**
 * A command line split at white space. The words are views into the text, which must outlive the Args. rest(i) is the line
 * from word i on, as typed (inner spaces kept): text to send, a label, a path with spaces. At most 64 words are told apart;
 * rest() still reaches what comes after them.
 */
class Args {
public:
	explicit Args(string_view line) : text(line) {
		size_t i = 0;
		while(i < text.size() && spans.size() < kMaxWords) {
			while(i < text.size() && is_space(text[i])) ++i;
			if(i >= text.size()) break;
			const size_t start = i;
			while(i < text.size() && !is_space(text[i])) ++i;
			spans.emplace_back(start, i - start);
		}
	}
	template<class S, class = std::enable_if_t<std::is_same_v<S, string>>> explicit Args(S&&) = delete;   // a temporary would not outlive it

	size_t size() const noexcept { return spans.size(); }
	bool empty() const noexcept { return spans.empty(); }
	string_view operator[](size_t i) const noexcept { return i < spans.size() ? text.substr(spans[i].first, spans[i].second) : string_view(); }
	/** The line from word i to its end, without the white space around it ("" when there is no word i). */
	string_view rest(size_t i) const noexcept {
		if(i >= spans.size()) return string_view();
		return dcx::trim(text.substr(spans[i].first));
	}

	static constexpr size_t kMaxWords = 64;

private:
	string_view text;
	vector<pair<size_t, size_t>> spans;
};

/** A whole number, decimal or 0x hexadecimal, without a sign or anything else around it, that fits in 64 bits. */
inline bool parse_number(string_view s, uint64_t& out) noexcept {
	if(s.empty() || s.size() > 20) return false;
	uint64_t value = 0;
	if(s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
		if(s.size() > 18) return false;                    // 0x and at most 16 digits
		for(size_t i = 2; i < s.size(); ++i) {
			const char c = s[i];
			const int d = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
			if(d < 0) return false;
			value = value << 4 | static_cast<uint64_t>(d);
		}
	} else {
		for(const char c: s) {
			if(c < '0' || c > '9') return false;
			const auto d = static_cast<uint64_t>(c - '0');
			if(value > (UINT64_MAX - d) / 10) return false;
			value = value * 10 + d;
		}
	}
	out = value;
	return true;
}

/** A number between lo and hi. */
inline bool parse_in_range(string_view s, uint64_t lo, uint64_t hi, uint64_t& out) noexcept {
	uint64_t value = 0;
	if(!parse_number(s, value) || value < lo || value > hi) return false;
	out = value;
	return true;
}

/** A file name the host takes for a sound or a download in the plugin's data folder: letters, digits, '.', '_' and '-', 1 to 64
 of them, not beginning with a dot, and no two dots together. (The host checks it again; this is so the answer can say why.) */
inline bool plain_file_name(string_view s) noexcept {
	if(s.empty() || s.size() > 64 || s.front() == '.') return false;
	char previous = 0;
	for(const char c: s) {
		const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
		if(!ok || (c == '.' && previous == '.')) return false;
		previous = c;
	}
	return true;
}

/** The name of a status code as the header spells it: "OK", "E_DENIED", or "status -99" for one it does not know. */
inline string status_code(dcapi2_status status) {
	static const char* const names[] = { "E_FAIL", "E_ARG", "E_DENIED", "E_STALE", "E_BUFFER", "E_LIMIT", "E_NOTFOUND", "E_UNSUPPORTED",
		"E_STATE", "E_EXISTS", "E_TYPE" };
	if(status == DCAPI2_OK) return "OK";
	if(status <= -1 && status >= -11) return names[-status - 1];
	return "status " + to_string(status);
}

/** A status code as people read it: "ok", or "E_DENIED (denied (capability missing))". */
inline string status_text(dcapi2_status status) {
	if(status == DCAPI2_OK) return "ok";
	if(status <= -1 && status >= -11) return status_code(status) + " (" + dcapi2::status_name(status) + ")";
	return status_code(status);
}

// ---- events -------------------------------------------------------------------------------------------------

struct EventName { int32_t id; const char* name; bool observe, intercept; };

/** Every event a plugin can subscribe to, by the names the manifest documentation uses. */
inline constexpr EventName kEvents[] = {
	{ DCAPI2_EV_CHAT_IN, "chat.in", true, true },
	{ DCAPI2_EV_CHAT_OUT, "chat.out", true, true },
	{ DCAPI2_EV_PM_IN, "pm.in", true, true },
	{ DCAPI2_EV_PM_OUT, "pm.out", true, true },
	{ DCAPI2_EV_CHAT_DECORATE, "chat.decorate", false, true },
	{ DCAPI2_EV_NET_HUB_IN, "net.hub.in", true, true },
	{ DCAPI2_EV_NET_HUB_OUT, "net.hub.out", true, true },
	{ DCAPI2_EV_NET_PEER_IN, "net.peer.in", true, true },
	{ DCAPI2_EV_NET_PEER_OUT, "net.peer.out", true, true },
	{ DCAPI2_EV_NET_UDP_IN, "net.udp.in", true, true },
	{ DCAPI2_EV_NET_UDP_OUT, "net.udp.out", true, true },
	{ DCAPI2_EV_HUB_ONLINE, "hub.online", true, false },
	{ DCAPI2_EV_HUB_OFFLINE, "hub.offline", true, false },
	{ DCAPI2_EV_USER_ONLINE, "user.online", true, false },
	{ DCAPI2_EV_USER_OFFLINE, "user.offline", true, false },
	{ DCAPI2_EV_QUEUE_ADDED, "queue.added", true, false },
	{ DCAPI2_EV_QUEUE_MOVED, "queue.moved", true, false },
	{ DCAPI2_EV_QUEUE_REMOVED, "queue.removed", true, false },
	{ DCAPI2_EV_QUEUE_FINISHED, "queue.finished", true, false },
	{ DCAPI2_EV_TIMER_SECOND, "timer.second", true, false },
	{ DCAPI2_EV_TIMER_MINUTE, "timer.minute", true, false },
	{ DCAPI2_EV_UI_READY, "ui.ready", true, false },
	{ DCAPI2_EV_CONFIG_CHANGED, "config.changed", true, false },
};

inline string event_name(int32_t id) {
	for(const auto& e: kEvents) if(e.id == id) return e.name;
	if(id == DCAPI2_EV_DROPPED) return "dropped";
	return "event " + to_string(id);
}

/**
 * The events a word names: a name ("net.hub.in"), a group that is the beginning of names up to a dot ("net" or "net.hub"), or "all".
 * Only those that can be watched (or, with `intercept`, intercepted). Empty when the word names none.
 */
inline vector<int32_t> match_events(string_view word, bool intercept) {
	vector<int32_t> out;
	const string lowered = dcx::to_lower(word);
	for(const auto& e: kEvents) {
		if(!(intercept ? e.intercept : e.observe)) continue;
		const string_view name = e.name;
		const bool group = name.size() > lowered.size() && name.compare(0, lowered.size(), lowered) == 0 && name[lowered.size()] == '.';
		if(lowered == "all" || name == lowered || group) out.push_back(e.id);
	}
	return out;
}

// ---- describing a record ------------------------------------------------------------------------------------

/** "0a 1b ff…": the first `max` bytes in hexadecimal. */
inline string hex(string_view bytes, size_t max) {
	static const char digits[] = "0123456789abcdef";
	string out;
	const size_t n = bytes.size() < max ? bytes.size() : max;
	out.reserve(n * 3 + 4);
	for(size_t i = 0; i < n; ++i) {
		if(i) out += ' ';
		const auto b = static_cast<unsigned char>(bytes[i]);
		out += digits[b >> 4];
		out += digits[b & 15];
	}
	if(bytes.size() > n) out += "\xE2\x80\xA6";
	return out;
}

/** An ADC session ID (four base32 characters packed as they are on the wire) as its text, else its value in hexadecimal. */
inline string sid_text(uint32_t sid) {
	char c[4];
	memcpy(c, &sid, 4);
	bool base32 = true;
	for(const char x: c) if(!((x >= 'A' && x <= 'Z') || (x >= '2' && x <= '7'))) base32 = false;
	if(base32) return string(c, 4);
	char buffer[16];
	snprintf(buffer, sizeof(buffer), "0x%08x", static_cast<unsigned>(sid));
	return buffer;
}

inline string quoted(dcapi2_str s, size_t max) { return "\"" + clean(dcapi2::view(s), max) + "\""; }

inline string too_small(const char* what, uint32_t size) {
	return string("(a ") + (*what ? string(what) + " " : string()) + "record of " + to_string(size) + " bytes: too small to read)";
}

inline string describe_chat(const dcapi2_chat_event& e, size_t max) {
	if(!DCAPI2_HAS(&e, dcapi2_chat_event, text)) return too_small("chat", e.size);
	string out = "hub " + to_string(e.hub) + " user " + to_string(e.user) + " <" + clean(dcapi2::view(e.nick), 64) + "> " + clean(dcapi2::view(e.text), max);
	if(e.flags & DCAPI2_CHATF_THIRD_PERSON) out += " [/me]";
	if(e.flags & DCAPI2_CHATF_RICH_TEXT) out += " [rich text]";
	if(e.flags & DCAPI2_CHATF_SYSTEM) out += " [the program's own line]";
	return out;
}

inline string describe_decorate(const dcapi2_decorate_event& e, size_t max) {
	if(!DCAPI2_HAS(&e, dcapi2_decorate_event, text)) return too_small("decorate", e.size);
	string out = "hub " + to_string(e.hub) + " user " + to_string(e.user) + " <" + clean(dcapi2::view(e.nick), 64) + "> " + clean(dcapi2::view(e.text), max);
	if(e.flags & DCAPI2_CHATF_SYSTEM) out += " [the program's own line]";
	return out;
}

inline string describe_net(const dcapi2_net_event& e, size_t max) {
	if(!DCAPI2_HAS(&e, dcapi2_net_event, payload)) return too_small("network", e.size);
	string out;
	if(e.channel == DCAPI2_NET_HUB) out = "hub " + to_string(e.hub);
	else if(e.channel == DCAPI2_NET_PEER) out = "peer " + to_string(e.peer);
	else out = "udp";
	out += e.protocol == DCAPI2_PROTO_ADC ? " adc" : e.protocol == DCAPI2_PROTO_NMDC ? " nmdc" : "";
	const auto ip = dcapi2::view(e.ip);
	if(!ip.empty()) out += " " + clean(ip, 64) + ":" + to_string(e.port);
	const auto payload = dcapi2::view(e.payload);
	out += ", " + to_string(payload.size()) + " bytes";
	if(e.flags & DCAPI2_NETF_TRUNCATED) out += " of " + to_string(e.original_len);
	if(e.flags & DCAPI2_NETF_TLS) out += ", tls";
	if(e.flags & DCAPI2_NETF_REDACTED) out += ", redacted";
	if(e.flags & DCAPI2_NETF_OUT) out += ", sent";
	const auto encoding = dcapi2::view(e.encoding);
	if(!encoding.empty() && !dcx::iequals(encoding, "utf-8")) out += ", " + clean(encoding, 32);
	if(e.flags & DCAPI2_NETF_BINARY) out += ": " + hex(payload, max / 3 > 8 ? max / 3 : 8);
	else out += ": " + clean(payload, max);
	return out;
}

inline string hub_flags(uint32_t flags) {
	string out;
	if(flags & DCAPI2_HUBF_CONNECTED) out += " connected";
	if(flags & DCAPI2_HUBF_SECURE) out += " tls";
	if(flags & DCAPI2_HUBF_OP) out += " op";
	return out;
}

inline string describe_hub(const dcapi2_hub_info& h) {
	if(!DCAPI2_HAS(&h, dcapi2_hub_info, nick)) return too_small("hub", h.size);
	return "hub " + to_string(h.id) + " " + quoted(h.name, 100) + " " + clean(dcapi2::view(h.url), 200) + ", you are " + quoted(h.nick, 64) + ", " +
		to_string(h.users) + " users," + (h.protocol == DCAPI2_PROTO_ADC ? " adc" : h.protocol == DCAPI2_PROTO_NMDC ? " nmdc" : "") + hub_flags(h.flags);
}

inline string user_flags(uint32_t flags) {
	string out;
	if(flags & DCAPI2_USERF_OP) out += " op";
	if(flags & DCAPI2_USERF_BOT) out += " bot";
	if(flags & DCAPI2_USERF_SELF) out += " you";
	return out;
}

inline string describe_user(const dcapi2_user_info& u) {
	if(!DCAPI2_HAS(&u, dcapi2_user_info, ip)) return too_small("user", u.size);
	string out = "user " + to_string(u.id) + " <" + clean(dcapi2::view(u.nick), 64) + "> on hub " + to_string(u.hub);
	const auto cid = dcapi2::view(u.cid);
	if(!cid.empty()) out += ", cid " + clean(cid, 64);
	if(u.protocol == DCAPI2_PROTO_ADC && u.sid) out += ", sid " + sid_text(u.sid);
	const auto ip = dcapi2::view(u.ip);
	if(!ip.empty()) out += ", ip " + clean(ip, 64);
	return out + user_flags(u.flags);
}

inline string describe_peer(const dcapi2_peer_info& p) {
	if(!DCAPI2_HAS(&p, dcapi2_peer_info, ip)) return too_small("peer", p.size);
	return "peer " + to_string(p.id) + ", user " + (p.user ? to_string(p.user) : string("not yet known")) + "," +
		(p.protocol == DCAPI2_PROTO_ADC ? " adc" : p.protocol == DCAPI2_PROTO_NMDC ? " nmdc" : "") + " " + clean(dcapi2::view(p.ip), 64) + ":" +
		to_string(p.port) + ((p.flags & DCAPI2_NETF_TLS) ? ", tls" : "");
}

inline string describe_queue(const dcapi2_queue_info& q) {
	if(!DCAPI2_HAS(&q, dcapi2_queue_info, source)) return too_small("queue", q.size);
	string out = quoted(q.target, 300) + ", " + format_bytes(q.file_size) + ", " + format_bytes(q.downloaded) + " done, priority " +
		to_string(q.priority) + ", " + to_string(q.sources) + (q.sources == 1 ? " source" : " sources");
	const auto tth = dcapi2::view(q.tth);
	if(!tth.empty()) out += ", tth " + clean(tth, 64);
	if(q.flags & DCAPI2_QUEUEF_FILE_LIST) out += ", a file list";
	const auto source = dcapi2::view(q.source);
	if(!source.empty()) out += ", from " + quoted(q.source, 300);
	return out;
}

/** One line for the record an observer (or interceptor) was given with `event`. `max` bounds the text taken from it. */
inline string describe(int32_t event, const void* payload, size_t max = 200) {
	const string name = event_name(event);
	if(!payload) return name + " (no record)";
	// Every record begins with its size; nothing past what it covers is read.
	uint32_t size = 0;
	memcpy(&size, payload, sizeof(size));
	if(size < 8) return name + " " + too_small("", size);
	switch(event) {
	case DCAPI2_EV_CHAT_IN: case DCAPI2_EV_CHAT_OUT: case DCAPI2_EV_PM_IN: case DCAPI2_EV_PM_OUT:
		return name + " " + describe_chat(*static_cast<const dcapi2_chat_event*>(payload), max);
	case DCAPI2_EV_CHAT_DECORATE:
		return name + " " + describe_decorate(*static_cast<const dcapi2_decorate_event*>(payload), max);
	case DCAPI2_EV_NET_HUB_IN: case DCAPI2_EV_NET_HUB_OUT: case DCAPI2_EV_NET_PEER_IN: case DCAPI2_EV_NET_PEER_OUT:
	case DCAPI2_EV_NET_UDP_IN: case DCAPI2_EV_NET_UDP_OUT:
		return name + " " + describe_net(*static_cast<const dcapi2_net_event*>(payload), max);
	case DCAPI2_EV_HUB_ONLINE: case DCAPI2_EV_HUB_OFFLINE:
		return name + " " + describe_hub(*static_cast<const dcapi2_hub_info*>(payload));
	case DCAPI2_EV_USER_ONLINE: case DCAPI2_EV_USER_OFFLINE:
		return name + " " + describe_user(*static_cast<const dcapi2_user_info*>(payload));
	case DCAPI2_EV_QUEUE_ADDED: case DCAPI2_EV_QUEUE_MOVED: case DCAPI2_EV_QUEUE_REMOVED: case DCAPI2_EV_QUEUE_FINISHED:
		return name + " " + describe_queue(*static_cast<const dcapi2_queue_info*>(payload));
	case DCAPI2_EV_TIMER_SECOND: case DCAPI2_EV_TIMER_MINUTE: {
		const auto& t = *static_cast<const dcapi2_timer_event*>(payload);
		if(!DCAPI2_HAS(&t, dcapi2_timer_event, utc)) return name + " " + too_small("timer", t.size);
		return name + " tick " + to_string(t.tick) + " ms, " + format_utc(t.utc);
	}
	case DCAPI2_EV_UI_READY: {
		const auto& u = *static_cast<const dcapi2_ui_event*>(payload);
		string flags;
		if(u.flags & DCAPI2_UIF_WIN32) flags += " win32";
		if(u.flags & DCAPI2_UIF_QT6) flags += " qt6";
		return name + (flags.empty() ? string(" (no native extension)") : flags);
	}
	case DCAPI2_EV_CONFIG_CHANGED: {
		const auto& c = *static_cast<const dcapi2_config_event*>(payload);
		if(!DCAPI2_HAS(&c, dcapi2_config_event, key)) return name + " " + too_small("config", c.size);
		const auto key = dcapi2::view(c.key);
		return name + (key.empty() ? string(" (several keys)") : " " + clean(key, 64));
	}
	case DCAPI2_EV_DROPPED: {
		const auto& d = *static_cast<const dcapi2_dropped_event*>(payload);
		if(!DCAPI2_HAS(&d, dcapi2_dropped_event, total)) return name + " " + too_small("dropped", d.size);
		return "events were lost: " + to_string(d.dropped) + " (" + to_string(d.total) + " since the start)";
	}
	default:
		return name;
	}
}

// ---- rate ---------------------------------------------------------------------------------------------------

/** Lets `limit` lines through in each second of real time and counts the rest. Thread-safe. */
class LineGate {
public:
	bool allow(uint32_t limit) {
		const auto now = chrono::steady_clock::now();
		lock_guard<mutex> lock(mtx);
		if(now - started >= chrono::seconds(1)) { started = now; used = 0; }
		if(used < limit) { ++used; return true; }
		++held;
		return false;
	}
	/** How many were held back since the last call. */
	uint64_t take_held() {
		lock_guard<mutex> lock(mtx);
		const auto n = held;
		held = 0;
		return n;
	}

private:
	mutex mtx;
	chrono::steady_clock::time_point started {};
	uint32_t used = 0;
	uint64_t held = 0;
};

} // namespace wb

#endif // WB_CORE_HPP

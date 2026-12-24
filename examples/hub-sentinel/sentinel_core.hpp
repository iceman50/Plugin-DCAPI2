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
 * The parts of Hub Sentinel that need no host: protocol text, the lists the user writes, magnet links, the flood counter, the
 * quarantine. Each is a plain function or a small class, so that it can be read and tested on its own (tests/sentinel_units.cpp).
 *
 * Everything here takes text that somebody else chose (a hub, a stranger, a downloaded list) and every size has a limit, so that
 * no input can make it use much time or memory.
 */

#ifndef SENTINEL_CORE_HPP
#define SENTINEL_CORE_HPP

#include "plugin_util.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace sentinel {

using std::string, std::string_view, std::to_string;
using std::deque, std::set, std::unordered_map, std::vector;
using std::optional, std::nullopt;
using std::lock_guard, std::mutex;
using std::min;
using dcx::clean, dcx::trim, dcx::to_lower, dcx::split, dcx::valid_utf8, dcx::is_base32_id;

constexpr size_t kMaxNick = 64;             // bytes of a nick Sentinel keeps
constexpr size_t kMaxWords = 64;            // blocked words, from the setting and the downloaded list together
constexpr size_t kMaxWordBytes = 48;
constexpr size_t kMaxAliases = 32;
constexpr size_t kMaxAliasText = 300;
constexpr size_t kMaxGroups = 16;
constexpr size_t kMaxGroupHubs = 16;
constexpr size_t kMaxHubUrl = 300;
constexpr size_t kMaxBlockEntries = 2000;   // nicks and CIDs of a downloaded list

// ---- small text helpers -----------------------------------------------------------------------------------------

inline bool has_control(string_view s) noexcept {
	for(const char c: s) if(static_cast<unsigned char>(c) < 0x20 || c == 0x7F) return true;
	return false;
}

/** Printable ASCII only (space to tilde): what can go into a raw NMDC line whatever the hub's character set is. */
inline bool printable_ascii(string_view s) noexcept {
	for(const char c: s) if(static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7E) return false;
	return true;
}

/** A nick as Sentinel keeps it: 1 to 64 bytes of UTF-8 without control characters. */
inline bool usable_nick(string_view nick) noexcept {
	return !nick.empty() && nick.size() <= kMaxNick && valid_utf8(nick) && !has_control(nick);
}

/** 64-bit FNV-1a of at most the first 1024 bytes, and the length: enough to tell one message from another. */
inline uint64_t text_hash(string_view s) noexcept {
	uint64_t h = 1469598103934665603ull;
	const size_t n = min<size_t>(s.size(), 1024);
	for(size_t i = 0; i < n; ++i) { h ^= static_cast<unsigned char>(s[i]); h *= 1099511628211ull; }
	h ^= s.size();
	h *= 1099511628211ull;
	return h;
}

// ---- protocol text -----------------------------------------------------------------------------------------------

/** A parameter of an ADC command: space, line feed and backslash written as \s, \n and \\. */
inline string adc_escape(string_view s) {
	string out;
	out.reserve(s.size() + 8);
	for(const char c: s) {
		if(c == ' ') out += "\\s";
		else if(c == '\n') out += "\\n";
		else if(c == '\\') out += "\\\\";
		else out += c;
	}
	return out;
}

/** Chat text on an NMDC hub: &, $ and | written as &amp;, &#36; and &#124;. */
inline string nmdc_escape(string_view s) {
	string out;
	out.reserve(s.size() + 8);
	for(const char c: s) {
		if(c == '&') out += "&amp;";
		else if(c == '$') out += "&#36;";
		else if(c == '|') out += "&#124;";
		else out += c;
	}
	return out;
}

/** An ADC session ID as the host gives it (the four characters, in memory order) as text; nothing unless they are base32. */
inline optional<string> sid_text(uint32_t sid) {
	char chars[4];
	memcpy(chars, &sid, 4);
	for(const char c: chars) if(!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'))) return nullopt;
	return string(chars, 4);
}

/** A nick that can be written into a raw NMDC line as it is: printable ASCII without space, $ or |. */
inline bool nmdc_nick_ok(string_view nick) noexcept {
	if(nick.empty() || nick.size() > kMaxNick || !printable_ascii(nick)) return false;
	return nick.find_first_of(" $|") == string_view::npos;
}

/**
 * The line a hub sends for a public chat message, to hand to hub_emulate, which shows it as if it had arrived. ADC: "BMSG <sid>
 * <text>" (with ME1 for a "/me" message). NMDC: "<nick> text", which only works if every byte means the same in the hub's character
 * set, so it is made for printable ASCII only.
 */
inline optional<string> adc_chat_line(uint32_t sid, string_view text, bool thirdPerson) {
	const auto id = sid_text(sid);
	if(!id || text.empty() || !valid_utf8(text) || has_control(text)) return nullopt;
	return "BMSG " + *id + " " + adc_escape(text) + (thirdPerson ? " ME1" : "");
}
inline optional<string> nmdc_chat_line(string_view nick, string_view text, bool thirdPerson) {
	if(!nmdc_nick_ok(nick) || text.empty() || !printable_ascii(text)) return nullopt;
	return "<" + string(nick) + "> " + (thirdPerson ? "/me " : "") + nmdc_escape(text);
}

// ---- magnet links -------------------------------------------------------------------------------------------------

/** %XX (and, if asked, + for a space) decoded. Bytes come out as they are: the caller checks that they are UTF-8. */
inline string percent_decode(string_view s, bool plusIsSpace) {
	auto hex = [](char c) -> int {
		if(c >= '0' && c <= '9') return c - '0';
		if(c >= 'a' && c <= 'f') return c - 'a' + 10;
		if(c >= 'A' && c <= 'F') return c - 'A' + 10;
		return -1;
	};
	string out;
	for(size_t i = 0; i < s.size(); ++i) {
		if(s[i] == '%' && i + 2 < s.size() && hex(s[i + 1]) >= 0 && hex(s[i + 2]) >= 0) {
			out += static_cast<char>(hex(s[i + 1]) * 16 + hex(s[i + 2]));
			i += 2;
		} else if(plusIsSpace && s[i] == '+') {
			out += ' ';
		} else {
			out += s[i];
		}
	}
	return out;
}

struct Magnet {
	string tth;           // 39 characters of base32, upper case
	uint64_t size = 0;
	string name;          // as the link says (cleaned): may be empty
};

/** magnet:?xt=urn:tree:tiger:<TTH>&xl=<size>&dn=<name>. A link without a root hash or a size (or with more than one) is refused. */
inline optional<Magnet> parse_magnet(string_view uri) {
	if(uri.size() > 4096) return nullopt;
	uri = trim(uri);
	if(uri.size() < 8 || !dcx::iequals(uri.substr(0, 8), "magnet:?")) return nullopt;
	Magnet m;
	bool haveTth = false, haveSize = false;
	for(const auto part: split(uri.substr(8), '&')) {
		const size_t eq = part.find('=');
		if(eq == string_view::npos) continue;
		const string key = to_lower(part.substr(0, eq));
		const string_view value = part.substr(eq + 1);
		if(key == "xt") {
			const string text = percent_decode(value, false);
			static const char prefix[] = "urn:tree:tiger:";
			if(text.size() != sizeof(prefix) - 1 + 39 || !dcx::iequals(string_view(text).substr(0, sizeof(prefix) - 1), prefix)) continue;
			string root = text.substr(sizeof(prefix) - 1);
			for(auto& c: root) if(c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
			if(!is_base32_id(root)) return nullopt;
			if(haveTth && root != m.tth) return nullopt;
			m.tth = root;
			haveTth = true;
		} else if(key == "xl") {
			int64_t size = 0;
			if(!dcx::parse_i64(value, size) || size < 0 || (haveSize && static_cast<uint64_t>(size) != m.size)) return nullopt;
			m.size = static_cast<uint64_t>(size);
			haveSize = true;
		} else if(key == "dn") {
			m.name = clean(percent_decode(value, true), 240);
		}
	}
	if(!haveTth || !haveSize) return nullopt;
	return m;
}

/**
 * A file name that is safe to put after "Sentinel/" in a download target: no folder separators, no characters Windows refuses, no
 * control characters, no name Windows reserves, no two dots together, no leading or trailing dots and spaces, at most 120 bytes. (The host checks that a
 * target stays inside the download folder; this keeps the name itself ordinary.)
 */
inline string safe_file_name(string_view name) {
	string out = clean(name, 120);
	for(auto& c: out) {
		const auto u = static_cast<unsigned char>(c);
		if(u < 0x20 || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') c = '_';
	}
	// No two dots together: "a..b" is harmless as a name, but it looks like a way up to a check that only looks for "..".
	string single;
	for(const char c: out) if(!(c == '.' && !single.empty() && single.back() == '.')) single += c;
	out.swap(single);
	// The ellipsis clean() ends a cut name with is fine in a file name; what is not is a dot or space at either end.
	while(!out.empty() && (out.front() == '.' || out.front() == ' ')) out.erase(out.begin());
	while(!out.empty() && (out.back() == '.' || out.back() == ' ')) out.pop_back();
	if(out.empty()) return "download";
	string stem = to_lower(out.substr(0, out.find('.')));
	while(!stem.empty() && stem.back() == ' ') stem.pop_back();
	static const char* const reserved[] = { "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
		"lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9" };
	for(const auto r: reserved) if(stem == r) return "_" + out;
	return out;
}

// ---- addresses ------------------------------------------------------------------------------------------------------

struct Endpoint {
	string ip;
	uint32_t port = 0;
};

/** "203.0.113.7:514" or "[2001:db8::7]:514". Only the form is checked here; the host decides which addresses it sends to (public ones). */
inline optional<Endpoint> parse_endpoint(string_view text) {
	text = trim(text);
	if(text.empty() || text.size() > 64) return nullopt;
	Endpoint e;
	string_view port;
	if(text.front() == '[') {
		const size_t close = text.find(']');
		if(close == string_view::npos || close + 1 >= text.size() || text[close + 1] != ':') return nullopt;
		e.ip = string(text.substr(1, close - 1));
		port = text.substr(close + 2);
		if(e.ip.empty() || e.ip.find_first_not_of("0123456789abcdefABCDEF:.") != string::npos || e.ip.find(':') == string::npos) return nullopt;
	} else {
		const size_t colon = text.rfind(':');
		if(colon == string_view::npos || text.find(':') != colon) return nullopt;
		e.ip = string(text.substr(0, colon));
		port = text.substr(colon + 1);
		if(e.ip.empty() || e.ip.find_first_not_of("0123456789.") != string::npos) return nullopt;
	}
	int64_t value = 0;
	if(port.empty() || port.size() > 5 || port.find_first_not_of("0123456789") != string_view::npos || !dcx::parse_i64(port, value) ||
		value < 1 || value > 65535) return nullopt;
	e.port = static_cast<uint32_t>(value);
	return e;
}

/**
 * One syslog message (RFC 5424) for UDP: facility "user", the severity given (0 emergency ... 7 debug), the time in UTC, no host name
 * (the "-" of the standard: the receiver knows where it came from, and this plugin does not tell the computer's name), app-name
 * HubSentinel, and the text cleaned to one line of at most 900 bytes, which keeps a datagram well under any path's limit.
 */
inline string syslog_line(int severity, uint64_t utc, string_view text) {
	if(severity < 0) severity = 0;
	if(severity > 7) severity = 7;
	return "<" + to_string(8 + severity) + ">1 " + dcx::format_utc(utc) + " - HubSentinel - - - " + clean(text, 900);
}

// ---- lists the user writes, or downloads ------------------------------------------------------------------------------

/** Nicks separated by line breaks or ';': trimmed, usable, each once (ignoring case), at most `maxCount`. */
inline vector<string> parse_nick_list(string_view text, size_t maxCount) {
	vector<string> out;
	set<string> seen;
	string normalized(text.substr(0, min<size_t>(text.size(), 64 * 1024)));
	for(auto& c: normalized) if(c == '\n' || c == '\r') c = ';';
	for(auto part: split(string_view(normalized), ';')) {
		if(out.size() >= maxCount) break;
		part = trim(part);
		if(!usable_nick(part)) continue;
		if(!seen.insert(to_lower(part)).second) continue;
		out.emplace_back(part);
	}
	return out;
}

inline string join_lines(const vector<string>& lines) {
	string out;
	for(const auto& line: lines) { if(!out.empty()) out += '\n'; out += line; }
	return out;
}

struct Blocklist {
	set<string> nicks;        // lower case
	set<string> cids;         // upper case
	vector<string> words;     // as written; at most kMaxWords
	size_t skipped = 0;       // lines that were not understood, or over a limit
	bool empty() const { return nicks.empty() && cids.empty() && words.empty(); }
	bool hasUsers() const { return !nicks.empty() || !cids.empty(); }
};

/**
 * A downloaded list, one entry a line: "nick:<nick>", "cid:<CID>" or "word:<word or phrase>". Empty lines and lines that begin with
 * '#' are comments. At most kMaxBlockEntries nicks and CIDs and kMaxWords words are taken; the rest are counted as skipped.
 */
inline Blocklist parse_blocklist(string_view text) {
	Blocklist b;
	size_t lines = 0;
	for(auto line: split(text, '\n')) {
		if(++lines > 20000) { ++b.skipped; break; }
		line = trim(line);
		if(line.empty() || line.front() == '#') continue;
		const size_t colon = line.find(':');
		if(colon == string_view::npos || !valid_utf8(line) || has_control(line)) { ++b.skipped; continue; }
		const string kind = to_lower(trim(line.substr(0, colon)));
		const string_view value = trim(line.substr(colon + 1));
		if(kind == "nick" && usable_nick(value) && b.nicks.size() + b.cids.size() < kMaxBlockEntries) {
			b.nicks.insert(to_lower(value));
		} else if(kind == "cid" && b.nicks.size() + b.cids.size() < kMaxBlockEntries) {
			string cid(value);
			for(auto& c: cid) if(c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
			if(is_base32_id(cid)) b.cids.insert(cid); else ++b.skipped;
		} else if(kind == "word" && !value.empty() && value.size() <= kMaxWordBytes && b.words.size() < kMaxWords) {
			b.words.emplace_back(value);
		} else {
			++b.skipped;
		}
	}
	return b;
}

struct Alias {
	string key;      // a-z, 0-9, _ and -, 1 to 16 characters
	string text;
};

inline bool alias_key_char(char c) noexcept { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'; }

/** "brb=be right back; afk=away for a while": at most 32, the text of each cleaned to one line of 300 bytes. A key given twice keeps the first. */
inline vector<Alias> parse_aliases(string_view setting) {
	vector<Alias> out;
	for(auto part: split(setting, ';')) {
		if(out.size() >= kMaxAliases) break;
		const size_t eq = part.find('=');
		if(eq == string_view::npos) continue;
		const string key = to_lower(trim(part.substr(0, eq)));
		const string text = clean(trim(part.substr(eq + 1)), kMaxAliasText);
		if(key.empty() || key.size() > 16 || text.empty()) continue;
		bool ok = true;
		for(const char c: key) if(!alias_key_char(c)) ok = false;
		for(const auto& a: out) if(a.key == key) ok = false;
		if(ok) out.push_back({ key, text });
	}
	return out;
}

/**
 * ";;key" in a message, where key is an alias and the next character is not part of a key, becomes the alias's text. Nothing if no
 * alias was used. The result is never longer than 4096 bytes: past that, the rest of the message is left as it is.
 */
inline optional<string> expand_aliases(string_view message, const vector<Alias>& aliases) {
	if(aliases.empty() || message.find(";;") == string_view::npos || message.size() > 4096) return nullopt;
	string out;
	bool used = false;
	size_t i = 0;
	while(i < message.size()) {
		if(message.compare(i, 2, ";;") == 0) {
			size_t j = i + 2;
			while(j < message.size() && j - i - 2 < 16 && alias_key_char(dcx::lower_char(message[j]))) ++j;
			const bool endsKey = j == message.size() || !alias_key_char(dcx::lower_char(message[j]));
			const string key = to_lower(message.substr(i + 2, j - i - 2));
			const Alias* found = nullptr;
			if(endsKey && !key.empty()) for(const auto& a: aliases) if(a.key == key) found = &a;
			if(found && out.size() + found->text.size() + (message.size() - j) <= 4096) {
				out += found->text;
				used = true;
				i = j;
				continue;
			}
		}
		out += message[i++];
	}
	if(!used) return nullopt;
	return out;
}

struct Group {
	string name;
	vector<string> urls;
};

/** A hub address Sentinel will open: adc, adcs, dchub, nmdc or nmdcs, no white space or control characters, at most 300 bytes. */
inline bool hub_url_ok(string_view url) {
	if(url.empty() || url.size() > kMaxHubUrl || !valid_utf8(url) || has_control(url) || url.find(' ') != string_view::npos) return false;
	const string lower = to_lower(url);
	for(const char* scheme: { "adc://", "adcs://", "dchub://", "nmdc://", "nmdcs://" }) {
		const size_t n = strlen(scheme);
		if(lower.size() > n && lower.compare(0, n, scheme) == 0) return true;
	}
	return false;
}

/** "ops = adcs://a.example:1511 adcs://b.example:1511; friends = dchub://c.example": names of a-z, 0-9, _ and - (24 at most). */
inline vector<Group> parse_groups(string_view setting) {
	vector<Group> out;
	for(auto part: split(setting, ';')) {
		if(out.size() >= kMaxGroups) break;
		const size_t eq = part.find('=');
		if(eq == string_view::npos) continue;
		Group g;
		g.name = to_lower(trim(part.substr(0, eq)));
		bool ok = !g.name.empty() && g.name.size() <= 24;
		for(const char c: g.name) if(!alias_key_char(c)) ok = false;
		for(const auto& other: out) if(other.name == g.name) ok = false;
		if(!ok) continue;
		string list(part.substr(eq + 1));
		for(auto& c: list) if(c == '\t' || c == ',') c = ' ';
		for(const auto url: split(string_view(list), ' ')) {
			if(g.urls.size() >= kMaxGroupHubs) break;
			if(hub_url_ok(url)) g.urls.emplace_back(url);
		}
		if(!g.urls.empty()) out.push_back(std::move(g));
	}
	return out;
}

/** A hub command for kicking on ADC hubs ("+kick %[nick] %[reason]"): the two names filled in, the result one clean line. */
inline string expand_kick(string_view pattern, string_view nick, string_view reason) {
	string out;
	for(size_t i = 0; i < pattern.size();) {
		if(pattern.compare(i, 7, "%[nick]") == 0) { out += nick; i += 7; }
		else if(pattern.compare(i, 9, "%[reason]") == 0) { out += reason; i += 9; }
		else out += pattern[i++];
		if(out.size() > 2000) break;
	}
	return string(trim(clean(out, 1000)));
}

// ---- flood -------------------------------------------------------------------------------------------------------

/** The key of a sender for the flood counter: the user's ID where the host gave one, or else the nick, on that hub. */
inline uint64_t sender_key(uint64_t hub, uint64_t user, string_view nick) {
	uint64_t h = text_hash(to_lower(nick.substr(0, min<size_t>(nick.size(), kMaxNick))));
	h ^= hub * 0x9E3779B97F4A7C15ull;
	if(user) h = (user * 0xC2B2AE3D27D4EB4Full) ^ (hub * 0x9E3779B97F4A7C15ull) ^ 0x5bd1e995u;
	return h;
}

/**
 * Who says too much, too fast: more than `maxMessages` messages in `windowSeconds`, or the same text more than `maxRepeats` times in
 * a row. Thread-safe (the interceptors that ask run on whichever thread made the message). At most 4096 senders are remembered; when
 * a new one comes and there is no room, the one heard from least recently is forgotten.
 */
class FloodGuard {
public:
	struct Verdict { bool flood = false, repeat = false; };

	Verdict check(uint64_t key, string_view text, int64_t nowMs, unsigned maxMessages, unsigned windowSeconds, unsigned maxRepeats) {
		Verdict v;
		const uint64_t hash = text_hash(text);
		const int64_t window = static_cast<int64_t>(windowSeconds) * 1000;
		lock_guard<mutex> lock(mtx);
		auto it = tracks.find(key);
		if(it == tracks.end()) {
			if(tracks.size() >= kMaxTracks) evictOne(nowMs, window);
			it = tracks.emplace(key, Track()).first;
		}
		Track& t = it->second;
		t.lastSeen = nowMs;
		while(!t.times.empty() && nowMs - t.times.front() >= window) t.times.pop_front();
		t.times.push_back(nowMs);
		while(t.times.size() > static_cast<size_t>(maxMessages) + 1) t.times.pop_front();
		if(maxMessages > 0 && t.times.size() > maxMessages) v.flood = true;
		if(t.hash == hash && t.repeats < 1000000) ++t.repeats; else { t.hash = hash; t.repeats = 1; }
		if(maxRepeats > 0 && t.repeats > maxRepeats) v.repeat = true;
		return v;
	}

	/** Forget senders not heard from for `ageMs`. */
	void forgetOlder(int64_t nowMs, int64_t ageMs) {
		lock_guard<mutex> lock(mtx);
		for(auto it = tracks.begin(); it != tracks.end();) {
			if(nowMs - it->second.lastSeen >= ageMs) it = tracks.erase(it); else ++it;
		}
	}

	size_t size() const {
		lock_guard<mutex> lock(mtx);
		return tracks.size();
	}

	void clear() {
		lock_guard<mutex> lock(mtx);
		tracks.clear();
	}

	static constexpr size_t kMaxTracks = 4096;

private:
	struct Track {
		deque<int64_t> times;
		uint64_t hash = 0;
		unsigned repeats = 0;
		int64_t lastSeen = 0;
	};

	void evictOne(int64_t nowMs, int64_t window) {
		// First everybody whose window has passed; if that frees nothing, the one heard from least recently.
		for(auto it = tracks.begin(); it != tracks.end();) {
			if(nowMs - it->second.lastSeen >= window) it = tracks.erase(it); else ++it;
		}
		if(tracks.size() < kMaxTracks) return;
		auto oldest = tracks.begin();
		for(auto it = tracks.begin(); it != tracks.end(); ++it) if(it->second.lastSeen < oldest->second.lastSeen) oldest = it;
		tracks.erase(oldest);
	}

	mutable mutex mtx;
	unordered_map<uint64_t, Track> tracks;
};

/** At most `limit` events a second for each key (a hub), in windows of one second. Thread-safe; at most 256 keys. */
class PerSecond {
public:
	bool allow(uint64_t key, int64_t nowMs, unsigned limit) {
		lock_guard<mutex> lock(mtx);
		auto it = windows.find(key);
		if(it == windows.end()) {
			if(windows.size() >= 256) windows.clear();
			it = windows.emplace(key, Window()).first;
		}
		Window& w = it->second;
		if(nowMs - w.start >= 1000 || nowMs < w.start) { w.start = nowMs; w.count = 0; }
		if(w.count >= limit) return false;
		++w.count;
		return true;
	}

private:
	struct Window { int64_t start = 0; unsigned count = 0; };
	mutex mtx;
	unordered_map<uint64_t, Window> windows;
};

// ---- the quarantine --------------------------------------------------------------------------------------------------

/** A public chat message Sentinel dropped, kept so that the user can see it, and show it after all. */
struct Held {
	uint64_t hub = 0, user = 0;
	uint32_t sid = 0;            // the sender's ADC session ID, when known (0 on NMDC)
	int32_t protocol = 0;
	string nick, text, why;
	bool thirdPerson = false;
	uint64_t utc = 0;
	uint64_t serial = 0;         // a number the user can give to /sentinel release
};

/** The last `kCapacity` held messages, of all hubs together. Thread-safe. */
class Quarantine {
public:
	static constexpr size_t kCapacity = 50;
	static constexpr size_t kMaxText = 2048;

	uint64_t hold(Held h) {
		if(h.text.size() > kMaxText) h.text = string(dcx::truncate_utf8(h.text, kMaxText));
		lock_guard<mutex> lock(mtx);
		h.serial = ++next;
		held.push_back(std::move(h));
		while(held.size() > kCapacity) held.pop_front();
		return next;
	}

	/** Those of a hub, oldest first. */
	vector<Held> of(uint64_t hub) const {
		lock_guard<mutex> lock(mtx);
		vector<Held> out;
		for(const auto& h: held) if(h.hub == hub) out.push_back(h);
		return out;
	}

	/** Take one out (by its number, or the latest of the hub when serial is 0). */
	optional<Held> take(uint64_t hub, uint64_t serial) {
		lock_guard<mutex> lock(mtx);
		for(auto it = held.end(); it != held.begin();) {
			--it;
			if(it->hub != hub || (serial && it->serial != serial)) continue;
			Held h = std::move(*it);
			held.erase(it);
			return h;
		}
		return nullopt;
	}

	/** Put back one that take() gave out (it could not be shown), with its number, where it was in the order. Not if it would be the oldest of a full quarantine. */
	void restore(Held h) {
		lock_guard<mutex> lock(mtx);
		if(!h.serial || h.serial > next) return;
		auto at = held.begin();
		while(at != held.end() && at->serial < h.serial) ++at;
		if(at != held.end() && at->serial == h.serial) return;
		if(held.size() >= kCapacity && at == held.begin()) return;
		held.insert(at, std::move(h));
		while(held.size() > kCapacity) held.pop_front();
	}

	void forgetHub(uint64_t hub) {
		lock_guard<mutex> lock(mtx);
		held.erase(std::remove_if(held.begin(), held.end(), [hub](const Held& h) { return h.hub == hub; }), held.end());
	}

	size_t size() const {
		lock_guard<mutex> lock(mtx);
		return held.size();
	}

private:
	mutable mutex mtx;
	deque<Held> held;
	uint64_t next = 0;
};

} // namespace sentinel

#endif // SENTINEL_CORE_HPP

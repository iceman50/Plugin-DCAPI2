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
 * Small, dependency-free helpers shared by the example plugins. Nothing here calls the plugin API: these are plain
 * functions on text and numbers, so each of them can be read (and tested) on its own. Copy what a plugin of your own needs.
 *
 * The two that matter most for a plugin that handles what other people type:
 *
 *  - clean():  everything that comes from a hub (nicks, chat, hub names, file names) is text a stranger chose. The host refuses
 *              text that is not valid UTF-8 or that holds control characters (the call fails with DCAPI2_E_ARG), and a
 *              notification or a log line is a place where such text can mislead (a right-to-left override reverses what
 *              follows it). clean() makes any bytes into text that is safe to hand back, cut to a size the host accepts.
 *  - Needle:   a case-insensitive substring search that always runs in time proportional to the text, so a pattern a user
 *              wrote (or a message an attacker sent) cannot make an interceptor, which sits on the path of every
 *              message, run for long. std::regex is avoided for the same reason: it can recurse deeply and backtrack badly.
 */

#ifndef DCX_PLUGIN_UTIL_HPP
#define DCX_PLUGIN_UTIL_HPP

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <vector>

namespace dcx {

// ---- UTF-8 ----------------------------------------------------------------------------------------------

/** Decode the code point that begins at s[i]. Returns its length in bytes, or 0 when the bytes are not well-formed UTF-8
 (an overlong form, a surrogate, a value past U+10FFFF, a truncated sequence). The same rules as the host's. */
inline size_t utf8_decode(std::string_view s, size_t i, uint32_t& cp) noexcept {
	const auto c = static_cast<unsigned char>(s[i]);
	if(c < 0x80) { cp = c; return 1; }
	size_t extra;
	uint32_t code;
	if(c >= 0xC2 && c <= 0xDF) { extra = 1; code = c & 0x1Fu; }
	else if(c >= 0xE0 && c <= 0xEF) { extra = 2; code = c & 0x0Fu; }
	else if(c >= 0xF0 && c <= 0xF4) { extra = 3; code = c & 0x07u; }
	else return 0;
	if(i + extra >= s.size()) return 0;
	for(size_t k = 1; k <= extra; ++k) {
		const auto cc = static_cast<unsigned char>(s[i + k]);
		if((cc & 0xC0) != 0x80) return 0;
		code = (code << 6) | (cc & 0x3Fu);
	}
	if((extra == 2 && code < 0x800) || (extra == 3 && (code < 0x10000 || code > 0x10FFFF))) return 0;
	if(code >= 0xD800 && code <= 0xDFFF) return 0;
	cp = code;
	return extra + 1;
}

inline bool valid_utf8(std::string_view s) noexcept {
	for(size_t i = 0; i < s.size();) {
		uint32_t cp = 0;
		const size_t n = utf8_decode(s, i, cp);
		if(!n) return false;
		i += n;
	}
	return true;
}

/** What the host accepts as text from a plugin: UTF-8, with no control character other than tab, CR and LF (and no DEL). */
inline bool valid_plugin_text(std::string_view s) noexcept {
	for(const char c: s) {
		const auto u = static_cast<unsigned char>(c);
		if((u < 0x20 && u != '\t' && u != '\r' && u != '\n') || u == 0x7F) return false;
	}
	return valid_utf8(s);
}

/** Characters that change how the text around them is laid out, or that break a line: they have no business in a one-line
 notification or log entry, and the right-to-left overrides are used to make text read as something it is not. */
inline bool is_layout_control(uint32_t cp) noexcept {
	return cp == 0x061C || cp == 0x200E || cp == 0x200F || (cp >= 0x202A && cp <= 0x202E) || cp == 0x2028 || cp == 0x2029 ||
		(cp >= 0x2066 && cp <= 0x2069) || cp == 0xFEFF;
}

/** `s` cut to at most `max` bytes, never in the middle of a character. */
inline std::string_view truncate_utf8(std::string_view s, size_t max) noexcept {
	if(s.size() <= max) return s;
	size_t cut = max;
	while(cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) --cut;
	return s.substr(0, cut);
}

/**
 * Text that came from outside, made fit to show and to hand to the host: bytes that are not UTF-8 become U+FFFD, control
 * characters become a space (tab and line breaks too when `single_line`; otherwise tab and LF stay and CR goes), the layout
 * controls are dropped, and the result is cut to `max_bytes` (0: no limit) at a character boundary, ending in "…" when it was.
 * Only about max_bytes of the input are looked at, so a huge message costs no more than a small one.
 */
inline std::string clean(std::string_view in, size_t max_bytes = 0, bool single_line = true) {
	std::string out;
	out.reserve(max_bytes ? std::min(in.size(), max_bytes + 4) : in.size());
	for(size_t i = 0; i < in.size();) {
		if(max_bytes && out.size() > max_bytes) break;
		uint32_t cp = 0;
		const size_t n = utf8_decode(in, i, cp);
		if(!n) { out += "\xEF\xBF\xBD"; ++i; continue; }
		i += n;
		if(cp < 0x20) {
			if(!single_line && cp == '\n') out += '\n';
			else if(!single_line && cp == '\t') out += '\t';
			else if(!single_line && cp == '\r') { /* dropped */ }
			else out += ' ';
		} else if(cp == 0x7F || (cp >= 0x80 && cp <= 0x9F)) {
			out += ' ';
		} else if(!is_layout_control(cp)) {
			out.append(in.data() + (i - n), n);
		}
	}
	if(max_bytes && out.size() > max_bytes) {
		const auto kept = truncate_utf8(out, max_bytes >= 3 ? max_bytes - 3 : max_bytes);
		std::string cut(kept);
		if(max_bytes >= 3) cut += "\xE2\x80\xA6";
		return cut;
	}
	return out;
}

// ---- ASCII text -----------------------------------------------------------------------------------------

inline char lower_char(char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

inline std::string to_lower(std::string_view s) {
	std::string out(s);
	for(auto& c: out) c = lower_char(c);
	return out;
}

inline bool iequals(std::string_view a, std::string_view b) noexcept {
	if(a.size() != b.size()) return false;
	for(size_t i = 0; i < a.size(); ++i) if(lower_char(a[i]) != lower_char(b[i])) return false;
	return true;
}

inline bool is_space(char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

inline std::string_view trim(std::string_view s) noexcept {
	while(!s.empty() && is_space(s.front())) s.remove_prefix(1);
	while(!s.empty() && is_space(s.back())) s.remove_suffix(1);
	return s;
}

/**
 * Split on one separator character. Empty parts are kept only when asked for. The parts are views into `s`: it must outlive them.
 * (A std::string that is a temporary does not, so that is refused when the code is compiled; keep the string in a variable.)
 */
inline std::vector<std::string_view> split(std::string_view s, char separator, bool keep_empty = false) {
	std::vector<std::string_view> parts;
	size_t start = 0;
	for(;;) {
		const size_t end = s.find(separator, start);
		const auto part = s.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start);
		if(keep_empty || !part.empty()) parts.push_back(part);
		if(end == std::string_view::npos) break;
		start = end + 1;
	}
	return parts;
}
template<class S, class = std::enable_if_t<std::is_same_v<S, std::string>>>
std::vector<std::string_view> split(S&&, char, bool = false) = delete;

/** A whole decimal number, optionally signed, and nothing else (surrounding white space is ignored). */
inline bool parse_i64(std::string_view s, int64_t& out) noexcept {
	s = trim(s);
	if(s.empty()) return false;
	int64_t value = 0;
	const char* end = s.data() + s.size();
	const auto result = std::from_chars(s.data(), end, value);
	if(result.ec != std::errc() || result.ptr != end) return false;
	out = value;
	return true;
}

/** Letters, digits and the bytes of non-ASCII characters count as part of a word; spaces and punctuation do not. */
inline bool is_word_char(char c) noexcept {
	const auto u = static_cast<unsigned char>(c);
	return (u >= '0' && u <= '9') || (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || u == '_' || u >= 0x80;
}

/** 39 characters of RFC 4648 base32 (A-Z, 2-7): the form of a CID and of a root hash (TTH) on the wire. */
inline bool is_base32_id(std::string_view s) noexcept {
	if(s.size() != 39) return false;
	for(const char c: s) if(!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'))) return false;
	return true;
}

// ---- searching ------------------------------------------------------------------------------------------

/**
 * A pattern to look for in text that was lower-cased with to_lower(): a case-insensitive substring, or (with `whole_word`) a
 * whole word. The search is Knuth-Morris-Pratt, so it takes time proportional to the text, however the pattern and the text
 * are made. Case is folded for ASCII only; other characters must match exactly.
 */
class Needle {
public:
	Needle() = default;
	explicit Needle(std::string_view pattern, bool whole_word = false) : pattern_(to_lower(pattern)), whole_word_(whole_word) {
		fail_.assign(pattern_.size(), 0);
		for(size_t i = 1, k = 0; i < pattern_.size(); ++i) {
			while(k > 0 && pattern_[i] != pattern_[k]) k = fail_[k - 1];
			if(pattern_[i] == pattern_[k]) ++k;
			fail_[i] = static_cast<uint32_t>(k);
		}
	}

	bool empty() const noexcept { return pattern_.empty(); }
	const std::string& text() const noexcept { return pattern_; }
	bool whole_word() const noexcept { return whole_word_; }
	size_t size() const noexcept { return pattern_.size(); }

	/** The first match that starts at `from` or later in `haystack` (lower-cased by the caller), or npos. */
	size_t find(std::string_view haystack, size_t from = 0) const noexcept {
		const size_t m = pattern_.size();
		if(m == 0 || haystack.size() < m || from > haystack.size() - m) return std::string_view::npos;
		size_t k = 0;
		for(size_t i = from; i < haystack.size(); ++i) {
			while(k > 0 && haystack[i] != pattern_[k]) k = fail_[k - 1];
			if(haystack[i] == pattern_[k]) ++k;
			if(k == m) {
				const size_t start = i + 1 - m;
				if(boundaries_ok(haystack, start)) return start;
				k = fail_[k - 1];       // go on: another match may overlap this one
			}
		}
		return std::string_view::npos;
	}

private:
	// A word match must not touch a word on either side. An edge of the pattern that is punctuation (a nick like "[PT]Bob"
	// begins with one) needs no gap: it is a boundary already.
	bool boundaries_ok(std::string_view haystack, size_t start) const noexcept {
		if(!whole_word_) return true;
		const size_t end = start + pattern_.size();
		if(start > 0 && is_word_char(pattern_.front()) && is_word_char(haystack[start - 1])) return false;
		if(end < haystack.size() && is_word_char(pattern_.back()) && is_word_char(haystack[end])) return false;
		return true;
	}

	std::string pattern_;
	std::vector<uint32_t> fail_;
	bool whole_word_ = false;
};

/**
 * The patterns of a setting written as a list: parts separated by `separator`, a part that begins with '=' matches whole words
 * only. Empty parts, text that is not UTF-8 and parts of more than `max_len` bytes are skipped, and no more than `max_count`
 * are taken, so the cost of looking for them has an upper bound whatever the user typed.
 */
inline std::vector<Needle> parse_needles(std::string_view list, char separator, size_t max_count, size_t max_len) {
	std::vector<Needle> needles;
	for(auto part: split(list, separator)) {
		if(needles.size() >= max_count) break;
		part = trim(part);
		bool word = false;
		if(!part.empty() && part.front() == '=') { word = true; part = trim(part.substr(1)); }
		if(part.empty() || part.size() > max_len || !valid_utf8(part)) continue;
		bool control = false;
		for(const char c: part) if(static_cast<unsigned char>(c) < 0x20 || c == 0x7F) control = true;
		if(!control) needles.emplace_back(part, word);
	}
	return needles;
}

// ---- looking for things in chat -------------------------------------------------------------------------

struct Range { size_t start = 0, end = 0; };

/** Every bare root hash (a whole word of 39 base32 characters, as pasted into chat) in `text`. */
inline std::vector<Range> find_tth(std::string_view text) {
	std::vector<Range> found;
	size_t i = 0;
	while(i < text.size()) {
		if(!is_word_char(text[i])) { ++i; continue; }
		size_t j = i;
		while(j < text.size() && is_word_char(text[j])) ++j;
		if(is_base32_id(text.substr(i, j - i))) found.push_back({ i, j });
		i = j;
	}
	return found;
}

/** An issue or ticket number as written in chat: '#' and one to seven digits, standing alone ("see #123", "(#45)", "#7.").
 Not "a#9", not "##3" (a heading), not "#12ab". */
struct Reference { Range range; uint32_t number = 0; };
inline std::vector<Reference> find_references(std::string_view text) {
	std::vector<Reference> found;
	for(size_t i = 0; i < text.size(); ++i) {
		if(text[i] != '#' || (i > 0 && (is_word_char(text[i - 1]) || text[i - 1] == '#'))) continue;
		size_t j = i + 1;
		uint32_t number = 0;
		while(j < text.size() && text[j] >= '0' && text[j] <= '9' && j - i - 1 < 7) number = number * 10 + static_cast<uint32_t>(text[j++] - '0');
		if(j == i + 1 || number == 0) continue;
		if(j < text.size() && is_word_char(text[j])) continue;         // "#12ab" or eight digits: not a reference
		found.push_back({ { i, j }, number });
		i = j - 1;
	}
	return found;
}

// ---- numbers for people ---------------------------------------------------------------------------------

/** 1536 -> "1.50 KiB". */
inline std::string format_bytes(uint64_t n) {
	static const char* const units[] = { "B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB" };
	if(n < 1024) return std::to_string(n) + " B";
	double value = static_cast<double>(n);
	size_t unit = 0;
	while(value >= 1024.0 && unit + 1 < sizeof(units) / sizeof(units[0])) { value /= 1024.0; ++unit; }
	char buffer[48];
	std::snprintf(buffer, sizeof(buffer), "%.2f %s", value, units[unit]);
	return buffer;
}

inline std::string format_rate(uint64_t bytes_per_second) { return format_bytes(bytes_per_second) + "/s"; }

/** 1234567 -> "1,234,567". */
inline std::string format_count(uint64_t n) {
	std::string digits = std::to_string(n), out;
	for(size_t i = 0; i < digits.size(); ++i) {
		if(i > 0 && (digits.size() - i) % 3 == 0) out += ',';
		out += digits[i];
	}
	return out;
}

/** 90061 -> "1d 1h 1m"; 3725 -> "1h 2m"; 125 -> "2m 5s"; 45 -> "45s". Seconds are left out once the time is an hour or more. */
inline std::string format_duration(uint64_t seconds) {
	const uint64_t days = seconds / 86400, hours = seconds % 86400 / 3600, minutes = seconds % 3600 / 60, secs = seconds % 60;
	std::string out;
	if(days) out += std::to_string(days) + "d ";
	if(days || hours) out += std::to_string(hours) + "h ";
	if(days || hours || minutes) out += std::to_string(minutes) + "m";
	if(!days && !hours) out += (minutes ? " " : "") + std::to_string(secs) + "s";
	while(!out.empty() && out.back() == ' ') out.pop_back();
	return out;
}

// ---- time -----------------------------------------------------------------------------------------------

struct DateTime { int year = 1970; unsigned month = 1, day = 1, hour = 0, minute = 0, second = 0; };

/** Seconds since 1970 (UTC) as a calendar date and time. No time zone database, no locale, and no shared state, so it is
 safe on any thread (gmtime is not). Days are counted with Howard Hinnant's civil_from_days. */
inline DateTime utc_from_unix(uint64_t seconds) noexcept {
	const int64_t days = static_cast<int64_t>(seconds / 86400) + 719468;
	const int64_t era = (days >= 0 ? days : days - 146096) / 146097;
	const unsigned doe = static_cast<unsigned>(days - era * 146097);
	const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	const unsigned mp = (5 * doy + 2) / 153;
	DateTime t;
	t.day = doy - (153 * mp + 2) / 5 + 1;
	t.month = mp < 10 ? mp + 3 : mp - 9;
	t.year = static_cast<int>(yoe) + static_cast<int>(era) * 400 + (t.month <= 2 ? 1 : 0);
	const unsigned rest = static_cast<unsigned>(seconds % 86400);
	t.hour = rest / 3600;
	t.minute = rest % 3600 / 60;
	t.second = rest % 60;
	return t;
}

/** "2026-12-23T14:05:09Z". */
inline std::string format_utc(uint64_t seconds) {
	const auto t = utc_from_unix(seconds);
	char buffer[80];       // (a time has 20 characters; the room is for the compiler, which cannot know the ranges of the fields)
	std::snprintf(buffer, sizeof(buffer), "%04d-%02u-%02uT%02u:%02u:%02uZ", t.year, t.month, t.day, t.hour, t.minute, t.second);
	return buffer;
}

} // namespace dcx

#endif // DCX_PLUGIN_UTIL_HPP

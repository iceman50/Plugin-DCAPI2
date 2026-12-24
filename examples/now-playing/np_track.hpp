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
 * What Now Playing knows about a track, and what it does with that knowledge. Nothing in this file talks to the host or to a media
 * player, so all of it is tested on its own:
 *
 *  - Track        what a source (a player, a file, a web service) reported, after sanitize() has made it safe to show.
 *  - Template     the line that is sent to the chat: "NP: [{artist} - ]{title}[ ({album})]". {name} is a value; [ ... ] is a part
 *                 that is left out when a value inside it is empty; {name:N} cuts text to N characters (the width of {bar}).
 *  - Pattern      a template run backwards: it takes the fields out of the title of a window or the line of a file.
 *                 "{track} - VLC media player" matches "Song - Artist - VLC media player". No regular expressions: a pattern
 *                 is literal text and captures, and matching it costs time proportional to the text.
 *  - finish_message()  the last step before a line is said in a chat: one line, bounded, and not a command for a hub's bot.
 *
 * Everything that reaches a Track came from a stranger (the tags of a file somebody sent you, the name of a stream), so the fields
 * are cleaned and cut to a length at the door, and every function here is bounded by the length of its input.
 */

#ifndef NP_TRACK_HPP
#define NP_TRACK_HPP

#include "plugin_util.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace np {

using std::string, std::string_view, std::to_string;
using std::vector;
using std::clamp, std::min;

// ---- the track ------------------------------------------------------------------------------------------

/** How sure a source is that something plays. The order matters: a source that says Playing beats one that cannot tell. */
enum class State { Stopped = 0, Paused = 1, Unknown = 2, Playing = 3 };

inline const char* state_word(State state) noexcept {
	switch(state) {
	case State::Stopped: return "stopped";
	case State::Paused: return "paused";
	default: return "playing";      // Unknown is a title in a window that does not say whether it was paused
	}
}

constexpr size_t kMaxArtist = 120, kMaxTitle = 160, kMaxAlbum = 120, kMaxGenre = 40, kMaxPlayer = 60, kMaxApp = 40;
constexpr int64_t kMaxSeconds = 360000;   // 100 hours: a longer track is a mistake of the player, not a track

struct Track {
	string source;                             // the backend that saw it: "mpris", "winamp", "windows", "vlc", "mpd", "file", "listenbrainz", "lastfm"
	string app;                                // the program, lower case, for the ignore list: "vlc", "spotify", "firefox"
	string player;                             // the program's name as it is shown: "VLC media player"
	string artist, title, album, genre, year;
	int track_no = 0;
	State state = State::Stopped;
	int64_t position_s = -1, length_s = -1;    // -1: not known
	int bitrate = 0;                           // kbit/s, 0: not known

	/** Something that can be shown: it has a title and is not stopped. */
	bool active() const noexcept { return state != State::Stopped && !title.empty(); }
};

/** `in` with controls and direction marks gone, runs of spaces made one, and at most `max_bytes` long (cut at a character). */
inline string tidy(string_view in, size_t max_bytes) {
	const auto head = dcx::truncate_utf8(in, max_bytes * 2 + 16);          // only the part that can matter is looked at
	const string cleaned = dcx::clean(head, 0);
	string out;
	out.reserve(cleaned.size());
	for(const char c: cleaned) {
		if(c == ' ' && (out.empty() || out.back() == ' ')) continue;
		out += c;
	}
	while(!out.empty() && out.back() == ' ') out.pop_back();
	return out.size() > max_bytes ? dcx::clean(out, max_bytes) : out;
}

/** Make a Track from a source safe to keep and show. Every source calls this once, on every track it reports. */
inline void sanitize(Track& t) {
	t.artist = tidy(t.artist, kMaxArtist);
	t.title = tidy(t.title, kMaxTitle);
	t.album = tidy(t.album, kMaxAlbum);
	t.genre = tidy(t.genre, kMaxGenre);
	t.player = tidy(t.player, kMaxPlayer);
	// A year is four digits at the start of whatever the player calls a date ("2019", "2019-03-01").
	string year = tidy(t.year, 16);
	bool four_digits = year.size() >= 4;
	for(size_t i = 0; i < 4 && four_digits; ++i) four_digits = year[i] >= '0' && year[i] <= '9';
	t.year = four_digits ? year.substr(0, 4) : string();
	// The program's id is used to match a list of names, so it is plain: lower case letters, digits, '.', '_', '-'.
	string app;
	for(const char c: t.app) {
		const char l = dcx::lower_char(c);
		if((l >= 'a' && l <= 'z') || (l >= '0' && l <= '9') || l == '.' || l == '_' || l == '-') app += l;
		if(app.size() >= kMaxApp) break;
	}
	t.app = app;
	t.track_no = clamp(t.track_no, 0, 9999);
	if(t.length_s < 0 || t.length_s > kMaxSeconds) t.length_s = -1;
	if(t.position_s < 0 || t.position_s > kMaxSeconds) t.position_s = -1;
	if(t.length_s >= 0 && t.position_s > t.length_s) t.position_s = t.length_s;
	if(t.bitrate < 0 || t.bitrate > 9999) t.bitrate = 0;
}

/** What makes two reports the same track: the same program playing the same words. (Time and state are not part of it.) */
inline string identity(const Track& t) {
	string key = t.app + '\x1f' + t.artist + '\x1f' + t.title + '\x1f' + t.album;
	return key;
}

/** "3:07", or "1:02:03" from an hour on; empty for a time that is not known. */
inline string clock_text(int64_t seconds) {
	if(seconds < 0) return {};
	const int64_t h = seconds / 3600, m = seconds % 3600 / 60, s = seconds % 60;
	string out;
	if(h) out = to_string(h) + ":" + (m < 10 ? "0" : "");
	out += to_string(m) + ":" + (s < 10 ? "0" : "") + to_string(s);
	return out;
}

// ---- the progress bar -----------------------------------------------------------------------------------

enum class BarStyle { Ascii, Blocks, Dots };

inline BarStyle bar_style_by_name(string_view name) noexcept {
	if(dcx::iequals(name, "blocks")) return BarStyle::Blocks;
	if(dcx::iequals(name, "dots")) return BarStyle::Dots;
	return BarStyle::Ascii;
}

/** `width` cells (4 to 40) with the position `percent` marked: "[----|-----]", "▰▰▰▱▱▱▱" or "───●────". */
inline string make_bar(int64_t percent, size_t width, BarStyle style) {
	width = clamp<size_t>(width, 4, 40);
	percent = clamp<int64_t>(percent, 0, 100);
	const size_t mark = min(width - 1, static_cast<size_t>(percent) * width / 100);
	string out;
	switch(style) {
	case BarStyle::Blocks: {
		const size_t filled = (static_cast<size_t>(percent) * width + 50) / 100;
		for(size_t i = 0; i < width; ++i) out += i < filled ? "\xE2\x96\xB0" : "\xE2\x96\xB1";
		break;
	}
	case BarStyle::Dots:
		for(size_t i = 0; i < width; ++i) out += i == mark ? "\xE2\x97\x8F" : "\xE2\x94\x80";
		break;
	default:
		out = "[";
		for(size_t i = 0; i < width; ++i) out += i == mark ? '|' : '-';
		out += "]";
		break;
	}
	return out;
}

/** The first `chars` characters of `text` (not bytes), with "…" in place of the rest. */
inline string cut_chars(string_view text, size_t chars) {
	if(chars == 0) return string(text);
	size_t i = 0, seen = 0;
	while(i < text.size() && seen < chars) {
		uint32_t cp = 0;
		const size_t n = dcx::utf8_decode(text, i, cp);
		i += n ? n : 1;
		++seen;
	}
	if(i >= text.size()) return string(text);
	return string(text.substr(0, i)) + "\xE2\x80\xA6";
}

// ---- templates ------------------------------------------------------------------------------------------

enum class Field { None, Artist, Title, Album, Genre, Year, TrackNo, Player, Source, State, Elapsed, Remaining, Length, Percent, Bar, Bitrate };

struct FieldName { const char* name; Field field; };
inline const FieldName* field_names(size_t& count) noexcept {
	static const FieldName names[] = {
		{ "artist", Field::Artist }, { "title", Field::Title }, { "album", Field::Album }, { "genre", Field::Genre }, { "year", Field::Year },
		{ "track", Field::TrackNo }, { "player", Field::Player }, { "source", Field::Source }, { "state", Field::State },
		{ "elapsed", Field::Elapsed }, { "remaining", Field::Remaining }, { "length", Field::Length }, { "percent", Field::Percent },
		{ "bar", Field::Bar }, { "bitrate", Field::Bitrate },
	};
	count = sizeof(names) / sizeof(names[0]);
	return names;
}

constexpr size_t kMaxTemplate = 300;
constexpr size_t kMaxMessage = 400;       // bytes of one line in a chat; far under what a hub takes, and what a person wants to read

class Template {
public:
	/** Read a template. What is wrong with it is left out of the result and described in `problems` (at most four). */
	static Template parse(string_view text, vector<string>* problems = nullptr) {
		Template t;
		text = dcx::truncate_utf8(text, kMaxTemplate);
		string literal;
		bool in_group = false;
		auto problem = [problems](string message) { if(problems && problems->size() < 4) problems->push_back(std::move(message)); };
		auto flush = [&] {
			if(!literal.empty()) { t.items.push_back({ Item::Literal, literal, Field::None, 0 }); literal.clear(); }
		};
		for(size_t i = 0; i < text.size(); ++i) {
			const char c = text[i];
			if(c == '\\' && i + 1 < text.size()) { literal += text[++i]; continue; }
			if(c == '{') {
				const size_t close = text.find('}', i);
				if(close == string_view::npos) { problem("a { is never closed"); literal.append(text.substr(i)); break; }
				string_view body = text.substr(i + 1, close - i - 1);
				int arg = 0;
				const size_t colon = body.find(':');
				if(colon != string_view::npos) {
					int64_t width = 0;
					if(!dcx::parse_i64(body.substr(colon + 1), width) || width < 1 || width > 99) problem("the number after : in {" + dcx::clean(body, 30) + "} must be 1 to 99");
					else arg = static_cast<int>(width);
					body = body.substr(0, colon);
				}
				Field field = Field::None;
				size_t count = 0;
				const FieldName* names = field_names(count);
				for(size_t k = 0; k < count; ++k) {
					if(dcx::iequals(body, names[k].name)) field = names[k].field;
				}
				if(field == Field::None) problem("{" + dcx::clean(body, 30) + "} is not a value (try artist, title, album, elapsed, length, bar)");
				flush();
				t.items.push_back({ Item::Value, string(), field, arg });
				i = close;
				continue;
			}
			if(c == '[') {
				if(in_group) { problem("[ inside [ ] is not supported"); literal += c; continue; }
				flush();
				t.items.push_back({ Item::Open, string(), Field::None, 0 });
				in_group = true;
				continue;
			}
			if(c == ']') {
				if(!in_group) { problem("] without a ["); literal += c; continue; }
				flush();
				t.items.push_back({ Item::Close, string(), Field::None, 0 });
				in_group = false;
				continue;
			}
			literal += c;
		}
		flush();
		if(in_group) { problem("a [ is never closed"); t.items.push_back({ Item::Close, string(), Field::None, 0 }); }
		return t;
	}

	bool empty() const noexcept { return items.empty(); }

	/** Fill the template in with a track. A [ ... ] part is dropped when a value inside it is empty. */
	string render(const Track& t, BarStyle style = BarStyle::Ascii) const {
		string out;
		size_t group_start = string::npos;
		bool group_empty = false;
		for(const Item& item: items) {
			switch(item.kind) {
			case Item::Literal: out += item.text; break;
			case Item::Open: group_start = out.size(); group_empty = false; break;
			case Item::Close:
				if(group_empty && group_start != string::npos) out.resize(group_start);
				group_start = string::npos;
				break;
			case Item::Value: {
				const string value = value_of(t, item.field, item.arg, style);
				if(value.empty() && group_start != string::npos) group_empty = true;
				out += value;
				break;
			}
			}
		}
		return out;
	}

private:
	struct Item { enum Kind { Literal, Value, Open, Close } kind; string text; Field field; int arg; };

	static string text_field(const string& value, int width) { return width > 0 ? cut_chars(value, static_cast<size_t>(width)) : value; }

	static string value_of(const Track& t, Field field, int arg, BarStyle style) {
		const bool timed = t.length_s > 0 && t.position_s >= 0;
		switch(field) {
		case Field::Artist: return text_field(t.artist, arg);
		case Field::Title: return text_field(t.title, arg);
		case Field::Album: return text_field(t.album, arg);
		case Field::Genre: return text_field(t.genre, arg);
		case Field::Year: return t.year;
		case Field::TrackNo: return t.track_no > 0 ? to_string(t.track_no) : string();
		case Field::Player: return text_field(t.player, arg);
		case Field::Source: return t.source;
		case Field::State: return state_word(t.state);
		case Field::Elapsed: return clock_text(t.position_s);
		case Field::Remaining: return timed ? clock_text(t.length_s - t.position_s) : string();
		case Field::Length: return t.length_s > 0 ? clock_text(t.length_s) : string();
		case Field::Percent: return timed ? to_string(clamp<int64_t>(t.position_s * 100 / t.length_s, 0, 100)) + "%" : string();
		case Field::Bar: return timed ? make_bar(t.position_s * 100 / t.length_s, arg > 0 ? static_cast<size_t>(arg) : 10, style) : string();
		case Field::Bitrate: return t.bitrate > 0 ? to_string(t.bitrate) + "kbps" : string();
		default: return {};
		}
	}

	vector<Item> items;
};

/**
 * A line made from a template, ready for a chat: spaces collapsed, at most kMaxMessage bytes, and never one that a hub's bot or the
 * program might take for a command. Text that begins with / ! + # . ~ or - gets "NP: " in front: a song called "!kick" must not
 * become a command in a hub, whatever the template was. Empty when there is nothing to say.
 */
inline string finish_message(string_view text) {
	string line = tidy(text, kMaxMessage);
	if(line.empty()) return line;
	if(string_view("/!+#.~-").find(line.front()) != string_view::npos) line = "NP: " + line;
	return tidy(line, kMaxMessage);
}

// ---- patterns: a template run backwards -------------------------------------------------------------------

/** "Artist - Title" (a hyphen or an en dash with a space either side) cut in two at the first such mark; with none, all is the title. */
inline void split_track(string_view text, string& artist, string& title) {
	text = dcx::trim(text);
	size_t at = text.find(" - "), skip = 3;
	const size_t en = text.find(" \xE2\x80\x93 ");
	if(en != string_view::npos && (at == string_view::npos || en < at)) { at = en; skip = 5; }
	if(at != string_view::npos && at > 0 && at + skip < text.size()) {
		artist = string(dcx::trim(text.substr(0, at)));
		title = string(dcx::trim(text.substr(at + skip)));
	} else {
		artist.clear();
		title = string(text);
	}
}

class Pattern {
public:
	/** Compile "literal {artist} literal {title} literal". Captures: artist, title, album, track ("Artist - Title" in one), any (skipped). */
	static bool compile(string_view text, Pattern& out, string* problem = nullptr) {
		Pattern p;
		if(text.size() > 200) return fail(problem, "a pattern is at most 200 bytes");
		string literal;
		bool useful = false;
		for(size_t i = 0; i < text.size(); ++i) {
			const char c = text[i];
			if(c == '\\' && i + 1 < text.size()) { literal += text[++i]; continue; }
			if(c != '{') { literal += c; continue; }
			const size_t close = text.find('}', i);
			if(close == string_view::npos) return fail(problem, "a { is never closed");
			const string_view name = text.substr(i + 1, close - i - 1);
			Cap cap;
			if(dcx::iequals(name, "artist")) cap = Cap::Artist;
			else if(dcx::iequals(name, "title")) cap = Cap::Title;
			else if(dcx::iequals(name, "album")) cap = Cap::Album;
			else if(dcx::iequals(name, "track")) cap = Cap::Track;
			else if(dcx::iequals(name, "any")) cap = Cap::Any;
			else return fail(problem, "{" + dcx::clean(name, 30) + "} is not one of artist, title, album, track, any");
			if(cap != Cap::Any) useful = true;
			// Two captures with nothing between them cannot be told apart: where does the first one end?
			if(literal.empty() && !p.caps.empty() && p.lits.size() == p.caps.size()) return fail(problem, "two {values} need text between them");
			p.lits.push_back(dcx::to_lower(literal));
			literal.clear();
			p.caps.push_back(cap);
			i = close;
			if(p.caps.size() > 6) return fail(problem, "a pattern has at most 6 values");
		}
		p.lits.push_back(dcx::to_lower(literal));
		if(p.caps.empty() || !useful) return fail(problem, "a pattern needs {artist}, {title}, {album} or {track}");
		out = std::move(p);
		return true;
	}

	/**
	 * Does `text` have this form? The whole text must: it starts with the first literal and ends with the last, and each value
	 * runs up to the first place the next literal is found (ignoring case, ASCII only). The fields are put in `out`; a pattern
	 * that finds no title does not match.
	 */
	bool match(string_view text, Track& out) const {
		if(caps.empty() || text.size() > 1024) return false;
		const string low = dcx::to_lower(text);
		size_t begin = 0, end = low.size();
		const string& first = lits.front();
		if(low.compare(0, first.size(), first) != 0 || first.size() > low.size()) return false;
		begin = first.size();
		const string& last = lits.back();
		if(!last.empty()) {
			if(end - begin < last.size() || low.compare(end - last.size(), last.size(), last) != 0) return false;
			end -= last.size();
		}
		Track found;
		size_t pos = begin;
		for(size_t i = 0; i < caps.size(); ++i) {
			size_t stop = end;
			if(i + 1 < caps.size()) {
				const string& next = lits[i + 1];
				const size_t at = low.find(next, pos);
				if(at == string::npos || at + next.size() > end) return false;
				stop = at;
				const string_view value = text.substr(pos, stop - pos);
				store(caps[i], value, found);
				pos = at + next.size();
			} else {
				store(caps[i], text.substr(pos, end - pos), found);
			}
		}
		if(found.title.empty()) return false;
		out.artist = found.artist.empty() ? out.artist : found.artist;
		out.title = found.title;
		if(!found.album.empty()) out.album = found.album;
		return true;
	}

private:
	enum class Cap { Artist, Title, Album, Track, Any };

	static bool fail(string* problem, string message) {
		if(problem) *problem = std::move(message);
		return false;
	}

	static void store(Cap cap, string_view value, Track& t) {
		value = dcx::trim(value);
		switch(cap) {
		case Cap::Artist: t.artist = string(value); break;
		case Cap::Title: t.title = string(value); break;
		case Cap::Album: t.album = string(value); break;
		case Cap::Track: split_track(value, t.artist, t.title); break;
		default: break;
		}
	}

	vector<string> lits;      // lits[i] is the text before caps[i]; the last one is the text after the last capture
	vector<Cap> caps;
};

// ---- the user's list of things not to say ---------------------------------------------------------------

/** Does anything the track says match one of the needles (case-insensitive; "=word" matches whole words)? */
inline bool hidden_by(const Track& t, const vector<dcx::Needle>& needles) {
	if(needles.empty()) return false;
	const string all = dcx::to_lower(t.artist + '\x1f' + t.title + '\x1f' + t.album + '\x1f' + t.genre);
	for(const auto& needle: needles) {
		if(needle.find(all) != string_view::npos) return true;
	}
	return false;
}

} // namespace np

#endif // NP_TRACK_HPP

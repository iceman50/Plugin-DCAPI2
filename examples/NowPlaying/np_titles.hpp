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
 * Players that say what they play only in the title of their window (on Windows). The rules are data, not code: a program's
 * executable name, an optional window class, and a Pattern for the title ("{track} - VLC media player"). This file has no
 * calls to the system, so the rules are tested here on titles written down; np_system.hpp is what looks at real windows.
 *
 * A word on what these rules are worth. They are written from what the programs are known to put in their titles, and tested here
 * against titles of that form. They have not been run against the programs themselves, and a program that is set up to show another
 * title (foobar2000 lets you choose it) needs a rule of your own: the setting "Window title rules" takes
 *     musicbee.exe = {artist} - {title} - MusicBee ; aimp.exe = {track}
 * and its rules are tried before these.
 *
 * A title cannot say that a player is paused (most do not change it), so a rule for a player like that gives State::Unknown: shown
 * as playing, but behind a source that does know.
 */

#ifndef NP_TITLES_HPP
#define NP_TITLES_HPP

#include "np_track.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace np {

using std::string, std::string_view;
using std::vector;

struct BuiltinTitleRule {
	const char* exe;        // lower case, with ".exe"
	const char* window;     // the class of the window, or "" for any
	const char* pattern;
	State state;            // the state of a track that matches
	const char* app;        // for the ignore list
	const char* player;     // as shown
};

/** In order: the first rule of a program that matches wins, so a rule for the idle title comes after the one for a track. */
inline const BuiltinTitleRule* builtin_title_rules(size_t& count) noexcept {
	static const BuiltinTitleRule rules[] = {
		// foobar2000 shows what its "window title" format says; the default ends in "[foobar2000]", an idle one is "foobar2000 v2.x".
		{ "foobar2000.exe", "", "{track}  [foobar2000{any}]", State::Unknown, "foobar2000", "foobar2000" },
		{ "foobar2000.exe", "", "{track} [foobar2000{any}]", State::Unknown, "foobar2000", "foobar2000" },
		{ "foobar2000.exe", "", "{track} - foobar2000{any}", State::Unknown, "foobar2000", "foobar2000" },
		// VLC: "<title> - VLC media player"; with nothing open the title is "VLC media player".
		{ "vlc.exe", "", "{track} - VLC media player", State::Unknown, "vlc", "VLC media player" },
		// Media Player Classic: "<file> - MPC-HC 1.9" or just the file, depending on the title bar option; idle "MPC-HC 1.9".
		{ "mpc-hc.exe", "", "{track} - MPC-HC{any}", State::Unknown, "mpc-hc", "MPC-HC" },
		{ "mpc-hc64.exe", "", "{track} - MPC-HC{any}", State::Unknown, "mpc-hc", "MPC-HC" },
		{ "mpc-be.exe", "", "{track} - MPC-BE{any}", State::Unknown, "mpc-be", "MPC-BE" },
		{ "mpc-be64.exe", "", "{track} - MPC-BE{any}", State::Unknown, "mpc-be", "MPC-BE" },
		// mpv: its default title is "${media-title} - mpv".
		{ "mpv.exe", "", "{track} - mpv", State::Unknown, "mpv", "mpv" },
		// PotPlayer: "<file> - PotPlayer".
		{ "potplayermini64.exe", "", "{track} - PotPlayer", State::Unknown, "potplayer", "PotPlayer" },
		{ "potplayermini.exe", "", "{track} - PotPlayer", State::Unknown, "potplayer", "PotPlayer" },
		{ "potplayer64.exe", "", "{track} - PotPlayer", State::Unknown, "potplayer", "PotPlayer" },
		// Spotify: the window is called "Artist - Title" while a track plays and "Spotify" / "Spotify Free" / "Spotify Premium"
		// when it does not, so a title means playing, which is more than most of these can say. (Its helper windows have other classes.)
		{ "spotify.exe", "Chrome_WidgetWin_1", "Spotify", State::Paused, "spotify", "Spotify" },
		{ "spotify.exe", "Chrome_WidgetWin_1", "Spotify Free", State::Paused, "spotify", "Spotify" },
		{ "spotify.exe", "Chrome_WidgetWin_1", "Spotify Premium", State::Paused, "spotify", "Spotify" },
		{ "spotify.exe", "Chrome_WidgetWin_1", "{track}", State::Playing, "spotify", "Spotify" },
	};
	count = sizeof(rules) / sizeof(rules[0]);
	return rules;
}

class TitleRules {
public:
	/** The rules above (Spotify's idle titles are written as patterns without a capture, which Pattern does not allow: they are checked as plain text). */
	TitleRules() {
		size_t count = 0;
		const BuiltinTitleRule* rules = builtin_title_rules(count);
		for(size_t i = 0; i < count; ++i) {
			Rule rule;
			rule.exe = rules[i].exe;
			rule.window = rules[i].window;
			rule.state = rules[i].state;
			rule.app = rules[i].app;
			rule.player = rules[i].player;
			if(string_view(rules[i].pattern).find('{') == string_view::npos) {
				rule.plain = dcx::to_lower(rules[i].pattern);
			} else if(!Pattern::compile(rules[i].pattern, rule.pattern)) {
				continue;       // cannot happen: the table is tested
			}
			builtin.push_back(std::move(rule));
		}
	}

	/** Rules of the user: "exe = pattern ; exe = pattern" (at most 12; a bad one is skipped and described in `problems`). They go first. */
	void set_custom(string_view text, vector<string>* problems = nullptr) {
		custom.clear();
		text = dcx::truncate_utf8(text, 2000);
		for(const auto part: dcx::split(text, ';')) {
			if(custom.size() >= 12) { if(problems) problems->push_back("at most 12 title rules are used"); break; }
			const size_t eq = part.find('=');
			if(eq == string_view::npos) { if(problems) problems->push_back("a title rule is \"program.exe = pattern\": " + dcx::clean(part, 40)); continue; }
			const string exe = dcx::to_lower(dcx::trim(part.substr(0, eq)));
			bool name_ok = !exe.empty() && exe.size() <= 64;
			for(const char c: exe) name_ok = name_ok && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ' ');
			Rule rule;
			string problem;
			if(!name_ok || !Pattern::compile(dcx::trim(part.substr(eq + 1)), rule.pattern, &problem)) {
				if(problems) problems->push_back("title rule for " + dcx::clean(exe, 30) + ": " + (name_ok ? problem : string("not a program name")));
				continue;
			}
			rule.exe = exe;
			rule.state = State::Unknown;
			string app = exe.size() > 4 && exe.compare(exe.size() - 4, 4, ".exe") == 0 ? exe.substr(0, exe.size() - 4) : exe;
			rule.app = app;
			rule.player = app;
			custom.push_back(std::move(rule));
		}
	}

	/** Does any rule apply to this program? (Lets a caller skip the windows of everything else without looking at them.) */
	bool wants(string_view exe_lower) const {
		for(const auto& r: custom) if(r.exe == exe_lower) return true;
		for(const auto& r: builtin) if(r.exe == exe_lower) return true;
		return false;
	}

	/** A track out of the title of a window of `exe_lower` (the program's file name in lower case) of class `window`. */
	bool match(string_view exe_lower, string_view window, string_view title, Track& out) const {
		return match_in(custom, exe_lower, window, title, out) || match_in(builtin, exe_lower, window, title, out);
	}

private:
	struct Rule {
		string exe, window, plain, app, player;
		Pattern pattern;
		State state = State::Unknown;
	};

	static bool match_in(const vector<Rule>& rules, string_view exe, string_view window, string_view title, Track& out) {
		for(const auto& rule: rules) {
			if(rule.exe != exe) continue;
			if(!rule.window.empty() && rule.window != window) continue;
			Track found;
			if(!rule.plain.empty()) {
				if(dcx::to_lower(dcx::trim(title)) != rule.plain) continue;
				// "Spotify" and its like: the program is there and says nothing is playing.
				out = Track();
				out.app = rule.app;
				out.player = rule.player;
				out.state = rule.state;
				return true;
			}
			if(!rule.pattern.match(title, found)) continue;
			found.app = rule.app;
			found.player = rule.player;
			found.state = rule.state;
			out = std::move(found);
			return true;
		}
		return false;
	}

	vector<Rule> builtin, custom;
};

/**
 * The title of a Winamp window ("12. Artist - Title - Winamp", "... - Winamp [Paused]") as a track. The state and the times are
 * not here: Winamp answers those itself (np_system.hpp). The scrolling marks of an old Winamp ("***") are dropped.
 */
inline bool parse_winamp_title(string_view raw, Track& out) {
	string title(dcx::truncate_utf8(raw, 512));
	for(size_t at; (at = title.find("***")) != string::npos;) title.erase(at, 3);
	const size_t suffix = title.rfind(" - Winamp");
	if(suffix != string::npos) title.erase(suffix);
	else if(title.rfind("Winamp", 0) == 0) return false;        // "Winamp 5.9": nothing is loaded
	// "12. " in front: the number of the entry in the playlist.
	size_t digits = 0;
	while(digits < title.size() && title[digits] >= '0' && title[digits] <= '9') ++digits;
	if(digits > 0 && digits < 6 && title.compare(digits, 2, ". ") == 0) title.erase(0, digits + 2);
		else if(digits > 0 && digits < 6 && title.size() == digits + 1 && title[digits] == '.') return false;      // "7." and nothing after it
	Track t;
	split_track(title, t.artist, t.title);
	if(dcx::trim(t.title).empty()) return false;
	out.artist = t.artist;
	out.title = t.title;
	return true;
}

} // namespace np

#endif // NP_TITLES_HPP

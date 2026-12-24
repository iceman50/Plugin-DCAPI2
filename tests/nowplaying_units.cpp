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

// Tests of the parts of Now Playing that do not need the host: templates and patterns, the rules for window titles, the D-Bus
// codec (against replies of a real daemon), the parsers of VLC, MPD, ListenBrainz and Last.fm, the sockets (against servers
// in this program), the file source and the poller thread. With NP_TEST_MPRIS_STATE set (tests/run_mpris_test.sh) it also asks a
// pretend player on a real session bus.
#include "np_sources.hpp"

#include "nowplaying_fixtures.hpp"
#include "np_fake_servers.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <random>
#include <thread>

#ifndef _WIN32
#include <sys/stat.h>
#endif

using std::string, std::to_string, std::wstring;
using std::vector;
using std::make_shared, std::shared_ptr;
using std::atomic, std::lock_guard, std::mutex;
using std::function;
using std::error_code;
using std::cerr, std::cout, std::ios, std::ofstream;
using std::mt19937;
namespace chrono = std::chrono;
namespace fs = std::filesystem;
namespace this_thread = std::this_thread;

static int failures = 0, checks = 0;
#define CHECK(cond) do { ++checks; if(!(cond)) { ++failures; std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond "\n"; } } while(0)
#define CHECK_EQ(a, b) do { ++checks; auto va = (a); auto vb = (b); if(!(va == vb)) { ++failures; std::cerr << __FILE__ << ":" << __LINE__ << ": " #a " == " #b " failed: [" << va << "] vs [" << vb << "]\n"; } } while(0)

using namespace np;
using Ms = chrono::milliseconds;

static Track make(const char* artist, const char* title, const char* album = "", int64_t position = -1, int64_t length = -1) {
	Track t;
	t.artist = artist; t.title = title; t.album = album;
	t.position_s = position; t.length_s = length;
	t.state = State::Playing;
	t.player = "Test Player";
	t.source = "test";
	return t;
}

static string render(const char* text, const Track& t, BarStyle style = BarStyle::Ascii) { return Template::parse(text).render(t, style); }

// ---- the track and its template -------------------------------------------------------------------------

static void test_template() {
	const Track full = make("Artist", "Title", "Album", 75, 215);
	CHECK_EQ(render("NP: [{artist} - ]{title}[ ({album})]", full), string("NP: Artist - Title (Album)"));
	CHECK_EQ(render("NP: [{artist} - ]{title}[ ({album})]", make("", "Title", "Album")), string("NP: Title (Album)"));
	CHECK_EQ(render("NP: [{artist} - ]{title}[ ({album})]", make("Artist", "Title", "")), string("NP: Artist - Title"));
	CHECK_EQ(render("{title:5}", make("", "Hello World")), string("Hello\xE2\x80\xA6"));
	CHECK_EQ(render("{title:3}", make("", "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E\xE3\x83\x86")), string("\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E\xE2\x80\xA6"));
	CHECK_EQ(render("{title:50}", make("", "short")), string("short"));
	CHECK_EQ(render("\\{x\\} \\[y\\] \\\\", full), string("{x} [y] \\"));
	CHECK_EQ(render("{elapsed}/{length} -{remaining} {percent}", full), string("1:15/3:35 -2:20 34%"));
	CHECK_EQ(render("{bar}", full), string("[---|------]"));
	CHECK_EQ(render("{bar:20}", full), string("[------|-------------]"));
	CHECK_EQ(render("{bar}", full, BarStyle::Blocks), string("\xE2\x96\xB0\xE2\x96\xB0\xE2\x96\xB0\xE2\x96\xB1\xE2\x96\xB1\xE2\x96\xB1\xE2\x96\xB1\xE2\x96\xB1\xE2\x96\xB1\xE2\x96\xB1"));
	CHECK_EQ(render("{bar:4}", full, BarStyle::Dots), string("\xE2\x94\x80\xE2\x97\x8F\xE2\x94\x80\xE2\x94\x80"));
	// Without a length these have nothing to say, and a group around them goes.
	const Track live = make("A", "T", "", 30, -1);
	CHECK_EQ(render("{title}[ {bar} {elapsed}/{length}]", live), string("T"));
	CHECK_EQ(render("{title}[ {elapsed}]", live), string("T 0:30"));
	CHECK_EQ(render("{elapsed}", make("", "x", "", 3725, 4000)), string("1:02:05"));
	CHECK_EQ(render("{bar}", make("", "x", "", 0, 100)), string("[|---------]"));
	CHECK_EQ(render("{bar}", make("", "x", "", 100, 100)), string("[---------|]"));
	CHECK_EQ(render("{percent}", make("", "x", "", 500, 100)), string("100%"));        // a player that is past the end
	Track meta = make("A", "T");
	meta.genre = "Rock"; meta.year = "2019"; meta.track_no = 7; meta.bitrate = 320; meta.state = State::Paused;
	CHECK_EQ(render("{genre} {year} #{track} {bitrate} {player} {source} {state}", meta), string("Rock 2019 #7 320kbps Test Player test paused"));
	CHECK_EQ(render("[{genre} ]x", make("A", "T")), string("x"));
	CHECK_EQ(render("a [{genre}]b[{title}]c", make("A", "T")), string("a bTc"));

	vector<string> problems;
	Template::parse("{nope} {title", &problems);
	CHECK(problems.size() >= 2);
	problems.clear(); Template::parse("[{title}", &problems); CHECK_EQ(problems.size(), size_t(1));
	problems.clear(); Template::parse("a]b", &problems); CHECK_EQ(problems.size(), size_t(1));
	problems.clear(); Template::parse("[ [ ] ]", &problems); CHECK(!problems.empty());
	problems.clear(); Template::parse("{title:abc}{title:0}{title:100}", &problems); CHECK_EQ(problems.size(), size_t(3));
	problems.clear(); Template::parse("{a}{b}{c}{d}{e}{f}{g}", &problems); CHECK_EQ(problems.size(), size_t(4));      // no more than four
	CHECK_EQ(render("{nope}x", full), string("x"));
	// A template of any length is cut to what is read.
	CHECK(render(string(5000, '{').c_str(), full).size() < 1000);
	CHECK(render(string(5000, 'a').c_str(), full).size() <= kMaxTemplate);
	CHECK_EQ(render("", full), string());
}

static void test_finish_message() {
	CHECK_EQ(finish_message("  hello   world  "), string("hello world"));
	CHECK_EQ(finish_message(""), string());
	CHECK_EQ(finish_message("   "), string());
	// What would be a command in a hub or the program gets a prefix.
	for(const char* text: { "/me hacks", "!kick x", "+kick x", "#1", ".x", "~x", "-x" }) CHECK_EQ(finish_message(text), "NP: " + string(text));
	CHECK_EQ(finish_message("a/b"), string("a/b"));
	CHECK_EQ(finish_message("NP: /me"), string("NP: /me"));
	CHECK(finish_message(string(10000, 'a')).size() <= kMaxMessage);
	CHECK(dcx::valid_utf8(finish_message(string(399, 'a') + "\xE2\x82\xAC\xE2\x82\xAC")));          // never cut inside a character
	CHECK_EQ(finish_message(string("a\0b\x01\x1b" "c", 6)), string("a b c"));
	CHECK_EQ(finish_message("a\xE2\x80\xAE" "b"), string("ab"));                                    // a right-to-left override is dropped
	CHECK_EQ(finish_message("\xFF\xFE"), string("\xEF\xBF\xBD\xEF\xBF\xBD"));                       // bytes that are not text
}

static void test_sanitize() {
	Track t;
	t.artist = string(1000, 'x') + "\xE2\x82\xAC";
	t.title = "T\x01\x02 \xE2\x80\xAE" "itle\n\ttwo   spaces ";
	t.album = "\xFF";
	t.year = "2019-03-01";
	t.app = "VLC!/..";
	t.player = "P";
	t.position_s = 500; t.length_s = 100; t.bitrate = 100000; t.track_no = 70000;
	sanitize(t);
	CHECK(t.artist.size() <= kMaxArtist && dcx::valid_utf8(t.artist));
	CHECK_EQ(t.title, string("T itle two spaces"));
	CHECK_EQ(t.album, string("\xEF\xBF\xBD"));
	CHECK_EQ(t.year, string("2019"));
	CHECK_EQ(t.app, string("vlc.."));
	CHECK_EQ(t.position_s, int64_t(100));
	CHECK_EQ(t.bitrate, 0);
	CHECK_EQ(t.track_no, 9999);
	Track u;
	u.year = "99"; u.length_s = -5; u.position_s = kMaxSeconds + 1;
	sanitize(u);
	CHECK_EQ(u.year, string());
	CHECK_EQ(u.length_s, int64_t(-1));
	CHECK_EQ(u.position_s, int64_t(-1));
	u.year = "abcd"; sanitize(u); CHECK_EQ(u.year, string());
	u.app = string(500, 'a'); sanitize(u); CHECK_EQ(u.app.size(), kMaxApp);
	// The same track is the same track whatever the time says.
	Track a = make("A", "T", "Al", 10, 100), b = make("A", "T", "Al", 99, 100);
	CHECK_EQ(identity(a), identity(b));
	b.title = "U";
	CHECK(identity(a) != identity(b));
	CHECK(!Track().active());
	Track paused = make("A", "T"); paused.state = State::Paused; CHECK(paused.active());
	paused.state = State::Stopped; CHECK(!paused.active());
	CHECK_EQ(clock_text(0), string("0:00"));
	CHECK_EQ(clock_text(59), string("0:59"));
	CHECK_EQ(clock_text(3600), string("1:00:00"));
	CHECK_EQ(clock_text(-1), string());
}

static void test_hidden() {
	const auto needles = dcx::parse_needles("secret; =ace; guilty pleasure", ';', 8, 40);
	CHECK(hidden_by(make("Someone", "My Secret Song"), needles));
	CHECK(hidden_by(make("Ace", "x"), needles));
	CHECK(!hidden_by(make("Grace", "x"), needles));                    // =ace is a whole word
	CHECK(hidden_by(make("x", "y", "A Guilty Pleasure"), needles));
	CHECK(!hidden_by(make("Someone", "Fine"), needles));
	CHECK(!hidden_by(make("Someone", "Fine"), {}));
	// The fields do not run into one another: "ab" + "cd" is not "abcd".
	CHECK(!hidden_by(make("ab", "cd"), dcx::parse_needles("abcd", ';', 8, 40)));
}

// ---- patterns and the rules for window titles -----------------------------------------------------------

static bool matches(const char* pattern, const char* text, Track& out) {
	Pattern p;
	string problem;
	if(!Pattern::compile(pattern, p, &problem)) { cerr << "pattern did not compile: " << pattern << ": " << problem << "\n"; return false; }
	return p.match(text, out);
}

static void test_pattern() {
	Track t;
	CHECK(matches("{track} - VLC media player", "Artist - Title - VLC media player", t));
	CHECK_EQ(t.artist, string("Artist")); CHECK_EQ(t.title, string("Title"));
	t = Track();
	CHECK(matches("{track} - vlc MEDIA player", "Artist - Title - VLC media PLAYER", t));                                // case is ignored (ASCII)
	CHECK_EQ(t.title, string("Title"));
	t = Track();
	CHECK(matches("{track} - VLC media player", "Only A Title - VLC media player", t));
	CHECK_EQ(t.artist, string()); CHECK_EQ(t.title, string("Only A Title"));
	t = Track();
	CHECK(matches("{artist} - {title} - MusicBee", "A - B - C - MusicBee", t));                                          // an inner value ends at the first match
	CHECK_EQ(t.artist, string("A")); CHECK_EQ(t.title, string("B - C"));
	t = Track();
	CHECK(matches("Now playing: {title} by {artist}", "Now playing: Song Name by Some Band", t));
	CHECK_EQ(t.title, string("Song Name")); CHECK_EQ(t.artist, string("Some Band"));
	t = Track();
	CHECK(matches("{track}  [foobar2000{any}]", "Artist - Title  [foobar2000 v2.1.5]", t));
	CHECK_EQ(t.title, string("Title"));
	t = Track();
	CHECK(matches("{title}", "anything at all", t));
	CHECK_EQ(t.title, string("anything at all"));
	t = Track();
	CHECK(matches("{album}: {title}", "Al: Ti", t)); CHECK_EQ(t.album, string("Al"));
	t = Track();
	CHECK(matches("{title} \xE2\x80\x93 {artist}", "T \xE2\x80\x93 A", t)); CHECK_EQ(t.artist, string("A"));
	t = Track();
	CHECK(matches("{track}", "A \xE2\x80\x93 T", t)); CHECK_EQ(t.artist, string("A")); CHECK_EQ(t.title, string("T"));   // an en dash splits too
	// What does not match.
	CHECK(!matches("{track} - VLC media player", "Artist - Title", t));
	CHECK(!matches("{track} - VLC media player", "VLC media player", t));
	CHECK(!matches("{track} - VLC media player", " - VLC media player", t));                         // no title
	CHECK(!matches("x {title}", "y z", t));
	CHECK(!matches("{title} x", "z y", t));
	CHECK(!matches("{title} x {artist} y", "a x b", t));
	CHECK(!matches("{title}", string(2000, 'a').c_str(), t));                                        // too long to look at
	CHECK(!matches("ab{title}ba", "aba", t));                                                        // the literals would overlap
	// What does not compile.
	Pattern p;
	string why;
	CHECK(!Pattern::compile("{track}{title}", p, &why));
	CHECK(!Pattern::compile("no captures", p, &why));
	CHECK(!Pattern::compile("{any}", p, &why));
	CHECK(!Pattern::compile("{nope}", p, &why));
	CHECK(!Pattern::compile("{title", p, &why));
	CHECK(!Pattern::compile("{title} - {artist} - {album} - {track} - {any} - {any} - {any}", p, &why));
	CHECK(!Pattern::compile(string(300, 'a') + "{title}", p, &why));
	CHECK(Pattern::compile("\\{{title}\\}", p, &why));
	Track q;
	CHECK(p.match("{x}", q)); CHECK_EQ(q.title, string("x"));
}

static void test_titles() {
	TitleRules rules;
	Track t;
	CHECK(rules.match("vlc.exe", "", "Artist - Title - VLC media player", t));
	CHECK_EQ(t.artist, string("Artist")); CHECK_EQ(t.title, string("Title")); CHECK_EQ(t.app, string("vlc"));
	CHECK(t.state == State::Unknown);
	CHECK(!rules.match("vlc.exe", "", "VLC media player", t));
	CHECK(rules.match("foobar2000.exe", "", "Artist - Title  [foobar2000]", t));
	CHECK_EQ(t.title, string("Title"));
	CHECK(rules.match("foobar2000.exe", "", "Artist - Title [foobar2000 v2.1.5]", t));
	CHECK(!rules.match("foobar2000.exe", "", "foobar2000 v2.1.5", t));
	CHECK(rules.match("mpc-hc64.exe", "", "movie.mkv - MPC-HC 1.9.20", t)); CHECK_EQ(t.title, string("movie.mkv"));
	CHECK(!rules.match("mpc-hc64.exe", "", "MPC-HC 1.9.20", t));
	CHECK(rules.match("mpv.exe", "", "Some Song - mpv", t));
	CHECK(rules.match("potplayermini64.exe", "", "file.mp3 - PotPlayer", t));
	// Spotify: a track in the title means it plays; its idle titles mean it does not; only its main window counts.
	CHECK(rules.match("spotify.exe", "Chrome_WidgetWin_1", "Some Band - Some Song", t));
	CHECK(t.state == State::Playing); CHECK_EQ(t.artist, string("Some Band"));
	CHECK(rules.match("spotify.exe", "Chrome_WidgetWin_1", "Spotify Premium", t));
	CHECK(t.state == State::Paused); CHECK(t.title.empty()); CHECK(!t.active());
	CHECK(rules.match("spotify.exe", "Chrome_WidgetWin_1", "spotify", t)); CHECK(!t.active());
	CHECK(!rules.match("spotify.exe", "SomethingElse", "Some Band - Some Song", t));
	CHECK(!rules.match("notepad.exe", "", "Artist - Title - VLC media player", t));
	CHECK(rules.wants("vlc.exe")); CHECK(!rules.wants("notepad.exe")); CHECK(!rules.wants(""));

	TitleRules mine;
	vector<string> problems;
	mine.set_custom("MusicBee.exe = {title} - {artist} - MusicBee ; nonsense ; ../evil = {track} ; ok.exe = {nothing} ; vlc.exe = {title} ## VLC", &problems);
	CHECK_EQ(problems.size(), size_t(3));
	CHECK(mine.wants("musicbee.exe"));
	CHECK(!mine.wants("../evil"));
	CHECK(mine.match("musicbee.exe", "", "Song - Band - MusicBee", t));
	CHECK_EQ(t.title, string("Song")); CHECK_EQ(t.artist, string("Band")); CHECK_EQ(t.app, string("musicbee"));
	// A rule of the user goes before the built-in one for the same program.
	CHECK(mine.match("vlc.exe", "", "Song ## VLC", t)); CHECK_EQ(t.title, string("Song"));
	CHECK(mine.match("vlc.exe", "", "Artist - Title - VLC media player", t)); CHECK_EQ(t.title, string("Title"));
	problems.clear();
	string many;
	for(int i = 0; i < 30; ++i) many += "p" + to_string(i) + ".exe = {track} ; ";
	mine.set_custom(many, &problems);
	CHECK(mine.wants("p11.exe")); CHECK(!mine.wants("p12.exe")); CHECK(!problems.empty());
	mine.set_custom("");
	CHECK(!mine.wants("p0.exe"));

	CHECK(parse_winamp_title("1. Artist - Title - Winamp", t) && t.artist == "Artist" && t.title == "Title");
	CHECK(parse_winamp_title("123. Song - Winamp [Paused]", t) && t.title == "Song" && t.artist.empty());
	CHECK(parse_winamp_title("*** Artist - Title *** - Winamp", t) && t.title == "Title");
	CHECK(parse_winamp_title("Artist - Title", t) && t.title == "Title");                                 // no suffix: taken as it is
	CHECK(!parse_winamp_title("Winamp 5.666", t));
	CHECK(!parse_winamp_title("", t));
	CHECK(!parse_winamp_title(" - Winamp", t));
	CHECK(!parse_winamp_title("7. - Winamp", t));
	CHECK(parse_winamp_title("1234567. x - Winamp", t) && t.title == "1234567. x");                       // not a playlist number
}

// ---- D-Bus ------------------------------------------------------------------------------------------------

static dbus::Value text_value(char type, const string& s) { dbus::Value v; v.type = type; v.s = s; return v; }
static dbus::Value int_value(char type, int64_t i) { dbus::Value v; v.type = type; v.i = i; return v; }
static dbus::Value variant_of(dbus::Value inner) { dbus::Value v; v.type = 'v'; v.items.push_back(std::move(inner)); return v; }
static dbus::Value entry_of(const char* key, dbus::Value value) {
	dbus::Value e; e.type = '{'; e.items.push_back(text_value('s', key)); e.items.push_back(variant_of(std::move(value))); return e;
}

static void test_dbus_extents() {
	using dbus::type_extent;
	CHECK_EQ(type_extent("s"), size_t(1));
	CHECK_EQ(type_extent("a{sv}"), size_t(5));
	CHECK_EQ(type_extent("a{sv}s"), size_t(5));
	CHECK_EQ(type_extent("(ss)u"), size_t(4));
	CHECK_EQ(type_extent("a(yv)"), size_t(5));
	CHECK_EQ(type_extent("aas"), size_t(3));
	CHECK_EQ(type_extent("()"), size_t(0));
	CHECK_EQ(type_extent("(s"), size_t(0));
	CHECK_EQ(type_extent("{sv}"), size_t(4));
	CHECK_EQ(type_extent("{vs}"), size_t(0));                      // the key of a dictionary entry is a basic type
	CHECK_EQ(type_extent("a"), size_t(0));
	CHECK_EQ(type_extent("z"), size_t(0));
	CHECK_EQ(type_extent(""), size_t(0));
	CHECK_EQ(type_extent(string(100, 'a') + "s"), size_t(0));  // nested too deeply
}

static void test_dbus_fixtures() {
	using namespace dbus;
	Message m;
	string why;
	auto parse = [&](const vector<uint8_t>& bytes) { return parse_message(bytes.data(), bytes.size(), m, &why); };

	CHECK(parse(fixtures::getall_player()));
	CHECK(m.type == kMethodReturn); CHECK_EQ(m.signature, string("a{sv}")); CHECK(m.has_reply_serial);
	CHECK_EQ(m.body.items.size(), size_t(1));
	{
		const Track t = track_from_properties(m.body.items[0]);
		CHECK(t.state == State::Playing);
		CHECK_EQ(t.title, string("Fixture Song \xC3\xA9\xE4\xB8\xAD"));
		CHECK_EQ(t.artist, string("Fixture Artist, Second Artist"));
		CHECK_EQ(t.album, string("Fixture Album"));
		CHECK_EQ(t.genre, string("Rock"));
		CHECK_EQ(t.year, string("2019-03-01"));
		CHECK_EQ(t.track_no, 3);
		CHECK_EQ(t.length_s, int64_t(215));
		CHECK_EQ(t.position_s, int64_t(12));
		CHECK_EQ(t.bitrate, 320);
		CHECK(m.body.items[0].entry("Volume") && m.body.items[0].entry("Volume")->type == 'd' && m.body.items[0].entry("Volume")->d == 0.5);
		CHECK(m.body.items[0].entry("CanPlay") && m.body.items[0].entry("CanPlay")->i == 1);
		CHECK(m.body.items[0].entry("Nope") == nullptr);
		const Value* meta = m.body.items[0].entry("Metadata");
		CHECK(meta && meta->entry("mpris:trackid") && meta->entry("mpris:trackid")->type == 'o');
	}
	CHECK(parse(fixtures::get_identity()));
	CHECK_EQ(m.signature, string("v"));
	CHECK(m.body.items[0].type == 'v' && m.body.items[0].items[0].s == "Fake Player");

	CHECK(parse(fixtures::listnames()));
	CHECK_EQ(m.signature, string("as"));
	bool daemon = false, player = false;
	for(const Value& n: m.body.items[0].items) { daemon = daemon || n.s == "org.freedesktop.DBus"; player = player || n.s == "org.mpris.MediaPlayer2.fakeplayer"; }
	CHECK(daemon && player);

	CHECK(parse(fixtures::daemon_getall()));
	{
		const Value* features = m.body.items[0].entry("Features");
		CHECK(features && features->items.size() == 2 && features->items[1].s == "HeaderFiltering");
		const Value* interfaces = m.body.items[0].entry("Interfaces");
		CHECK(interfaces && interfaces->items.size() == 2 && interfaces->items[0].s == "org.freedesktop.DBus.Monitoring");
	}
	CHECK(parse(fixtures::unknown_method()));
	CHECK(m.type == kError); CHECK_EQ(m.error, string("org.freedesktop.DBus.Error.UnknownMethod"));
	CHECK(m.body.items.size() == 1 && m.body.items[0].s == "not here");

	// The length of each message is found from its first 16 bytes.
	for(const auto& bytes: { fixtures::getall_player(), fixtures::listnames(), fixtures::unknown_method() }) {
		size_t total = 0;
		CHECK(frame_length(bytes.data(), total)); CHECK_EQ(total, bytes.size());
	}

	// A message that is cut anywhere, or has anything added, is refused.
	for(const auto& whole: { fixtures::getall_player(), fixtures::daemon_getall(), fixtures::unknown_method() }) {
		for(size_t n = 0; n < whole.size(); ++n) CHECK(!parse_message(whole.data(), n, m, nullptr));
		auto longer = whole; longer.push_back(0);
		CHECK(!parse_message(longer.data(), longer.size(), m, nullptr));
	}
}

static void test_dbus_build_and_endianness() {
	using namespace dbus;
	const auto call = build_method_call(7, "org.mpris.MediaPlayer2.vlc", "/org/mpris/MediaPlayer2", "org.freedesktop.DBus.Properties", "Get", { "a.b.C", "Identity" });
	Message m;
	string why;
	CHECK(parse_message(call.data(), call.size(), m, &why));
	CHECK(m.type == kMethodCall); CHECK_EQ(m.serial, 7u); CHECK_EQ(m.flags, uint8_t(0x02));
	CHECK_EQ(m.dest, string("org.mpris.MediaPlayer2.vlc")); CHECK_EQ(m.path, string("/org/mpris/MediaPlayer2"));
	CHECK_EQ(m.iface, string("org.freedesktop.DBus.Properties")); CHECK_EQ(m.member, string("Get"));
	CHECK_EQ(m.signature, string("ss"));
	CHECK(m.body.items.size() == 2 && m.body.items[0].s == "a.b.C" && m.body.items[1].s == "Identity");
	const auto bare = build_method_call(1, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "ListNames", {});
	CHECK(parse_message(bare.data(), bare.size(), m, &why)); CHECK(m.signature.empty()); CHECK(m.body.items.empty());
	for(size_t len = 0; len < 20; ++len) {          // names of every alignment
		const auto c = build_method_call(1, string(len, 'd'), "/p", "i.f", string(len, 'm'), { string(len, 'a') });
		CHECK(parse_message(c.data(), c.size(), m, &why) && m.dest.size() == len && m.body.items[0].s.size() == len);
	}

	// A big-endian reply, which a reader must understand even though the daemon here never sends one:
	// METHOD_RETURN, reply serial 1, signature "u", body 7.
	const uint8_t big[] = { 'B', 2, 0, 1, 0, 0, 0, 4, 0, 0, 0, 9, 0, 0, 0, 15,
		5, 1, 'u', 0, 0, 0, 0, 1,                        // REPLY_SERIAL = 1
		8, 1, 'g', 0, 1, 'u', 0, 0,                      // SIGNATURE = "u" (and the padding of the header)
		0, 0, 0, 7 };
	CHECK(parse_message(big, sizeof(big), m, &why));
	CHECK(m.reply_serial == 1 && m.body.items.size() == 1 && m.body.items[0].i == 7);

	// What is not a message.
	uint8_t bad[sizeof(big)];
	memcpy(bad, big, sizeof(big)); bad[0] = 'x'; CHECK(!parse_message(bad, sizeof(bad), m, nullptr));
	memcpy(bad, big, sizeof(big)); bad[3] = 2; CHECK(!parse_message(bad, sizeof(bad), m, nullptr));          // another version
	memcpy(bad, big, sizeof(big)); bad[1] = 9; CHECK(!parse_message(bad, sizeof(bad), m, nullptr));          // another type
	memcpy(bad, big, sizeof(big)); bad[11] = 0; CHECK(!parse_message(bad, sizeof(bad), m, nullptr));         // serial 0
}

static void test_dbus_fuzz() {
	using namespace dbus;
	mt19937 rng(20260101);
	vector<vector<uint8_t>> seeds = { fixtures::getall_player(), fixtures::daemon_getall(), fixtures::listnames(), fixtures::get_identity(), fixtures::unknown_method(),
		build_method_call(3, "a.b", "/x", "i.f", "m", { "one", "two" }) };
	Message m;
	size_t accepted = 0;
	for(int round = 0; round < 60000; ++round) {
		auto bytes = seeds[rng() % seeds.size()];
		const int edits = 1 + static_cast<int>(rng() % 4);
		for(int e = 0; e < edits; ++e) {
			const size_t at = (round % 2 == 0 && bytes.size() > 16) ? 16 + rng() % (bytes.size() - 16) : rng() % bytes.size();
			switch(rng() % 4) {
			case 0: bytes[at] = static_cast<uint8_t>(rng()); break;
			case 1: bytes[at] = 0xFF; break;
			case 2: bytes[at] ^= static_cast<uint8_t>(1u << (rng() % 8)); break;
			default: bytes[at] = 0; break;
			}
		}
		if(parse_message(bytes.data(), bytes.size(), m, nullptr)) ++accepted;      // some changes are harmless (a letter of a name): the point is that nothing breaks
		track_from_properties(m.body.items.empty() ? Value() : m.body.items[0]);
	}
	CHECK(accepted < 60000);
	// Anything at all.
	for(int round = 0; round < 20000; ++round) {
		vector<uint8_t> bytes(rng() % 200);
		for(auto& b: bytes) b = static_cast<uint8_t>(rng());
		if(bytes.size() > 16 && (round & 1)) { bytes[0] = 'l'; bytes[3] = 1; bytes[1] = static_cast<uint8_t>(1 + rng() % 4); bytes[4] = bytes[5] = bytes[6] = 0; }
		parse_message(bytes.data(), bytes.size(), m, nullptr);
	}
	// Values nested as deeply as the length of the message allows, and wide ones: refused by the limits, not by a crash.
	{
		Value v;
		const vector<uint8_t> zeros(256, 0);
		const string shallow = string(10, '(') + "y" + string(10, ')');
		const string deep = string(25, '(') + "y" + string(25, ')');
		Decoder ok(zeros.data(), zeros.size(), true);
		CHECK(ok.read(shallow, v));                                   // enough bytes, nesting allowed
		Decoder d(zeros.data(), zeros.size(), true);
		CHECK(!d.read(deep, v));                                      // the same bytes, nested past the limit
		vector<uint8_t> wide(4 + 4 + 5000, 0);
		wide[0] = 0x88; wide[1] = 0x13;                               // an array of 5000 bytes: more than the node limit
		Decoder d2(wide.data(), wide.size(), true);
		CHECK(!d2.read("ay", v));
	}
}

static void test_bus_address() {
	using dbus::parse_bus_address;
	auto one = parse_bus_address("unix:path=/run/user/1000/bus", "");
	CHECK(one.size() == 1 && one[0].path == "/run/user/1000/bus" && !one[0].abstract);
	one = parse_bus_address("unix:abstract=/tmp/dbus-AbC123,guid=0123456789abcdef", "");
	CHECK(one.size() == 1 && one[0].abstract && one[0].path == "/tmp/dbus-AbC123");
	one = parse_bus_address("unix:runtime=yes", "/run/user/1000");
	CHECK(one.size() == 1 && one[0].path == "/run/user/1000/bus");
	CHECK(parse_bus_address("unix:runtime=yes", "").empty());
	one = parse_bus_address("unix:path=%2Frun%2Fuser%2F1000%2Fbus", "");
	CHECK(one.size() == 1 && one[0].path == "/run/user/1000/bus");
	CHECK(parse_bus_address("unix:path=%zz", "").empty());
	CHECK(parse_bus_address("unix:path=%2", "").empty());
	CHECK(parse_bus_address("unix:path=%00x", "").empty());
	CHECK(parse_bus_address("tcp:host=127.0.0.1,port=1234", "").empty());
	CHECK(parse_bus_address("", "").empty());
	CHECK(parse_bus_address("unix:path=", "").empty());
	CHECK(parse_bus_address("unix:guid=abc", "").empty());
	CHECK_EQ(parse_bus_address("unix:path=/a;tcp:host=x;unix:path=/b", "").size(), size_t(2));
	CHECK(parse_bus_address("unix:path=/" + string(200, 'a'), "").empty());                // longer than a socket path can be
	string many;
	for(int i = 0; i < 10; ++i) many += "unix:path=/s" + to_string(i) + ";";
	CHECK_EQ(parse_bus_address(many, "").size(), size_t(4));
	CHECK_EQ(dbus::app_of_bus_name("org.mpris.MediaPlayer2.vlc"), string("vlc"));
	CHECK_EQ(dbus::app_of_bus_name("org.mpris.MediaPlayer2.firefox.instance_1_234"), string("firefox"));
	CHECK_EQ(dbus::app_of_bus_name("org.freedesktop.DBus"), string());
	CHECK_EQ(dbus::app_of_bus_name(":1.5"), string());
}

static void test_mpris_properties() {
	using namespace dbus;
	Value props; props.type = 'a';
	Value meta; meta.type = 'a';
	meta.items.push_back(entry_of("xesam:title", text_value('s', "Song")));
	meta.items.push_back(entry_of("xesam:artist", text_value('s', "Solo Artist")));                // some players send one string
	meta.items.push_back(entry_of("mpris:length", int_value('u', 180000000)));                     // and some a different integer type
	props.items.push_back(entry_of("Metadata", std::move(meta)));
	props.items.push_back(entry_of("PlaybackStatus", text_value('s', "Paused")));
	props.items.push_back(entry_of("Position", int_value('i', 30000000)));
	Track t = track_from_properties(props);
	CHECK(t.state == State::Paused); CHECK_EQ(t.artist, string("Solo Artist")); CHECK_EQ(t.length_s, int64_t(180)); CHECK_EQ(t.position_s, int64_t(30));
	// A track without a title is not one to show; a status that is not known is stopped.
	Value bare; bare.type = 'a';
	bare.items.push_back(entry_of("PlaybackStatus", text_value('s', "Surprise")));
	t = track_from_properties(bare);
	CHECK(t.state == State::Stopped); CHECK(!t.active());
	// Wrong types where right ones are expected change nothing but the field.
	Value odd; odd.type = 'a';
	Value meta2; meta2.type = 'a';
	meta2.items.push_back(entry_of("xesam:title", int_value('i', 5)));
	meta2.items.push_back(entry_of("xesam:artist", int_value('i', 5)));
	meta2.items.push_back(entry_of("mpris:length", text_value('s', "long")));
	meta2.items.push_back(entry_of("xesam:trackNumber", int_value('i', -4)));
	odd.items.push_back(entry_of("Metadata", std::move(meta2)));
	odd.items.push_back(entry_of("Position", int_value('x', -1)));
	t = track_from_properties(odd);
	CHECK(t.title.empty() && t.artist.empty() && t.length_s == -1 && t.position_s == -1 && t.track_no == 0);
	Value artists; artists.type = 'a';
	for(int i = 0; i < 6; ++i) artists.items.push_back(text_value('s', "a" + to_string(i)));
	CHECK_EQ(dbus::join_texts(&artists), string("a0, a1, a2"));                              // no more than three
	CHECK_EQ(dbus::join_texts(nullptr), string());
}

// ---- the parsers of what players and services send ---------------------------------------------------------

static void test_text_helpers() {
	using namespace net;
	CHECK_EQ(base64(""), string()); CHECK_EQ(base64("f"), string("Zg==")); CHECK_EQ(base64("fo"), string("Zm8="));
	CHECK_EQ(base64("foo"), string("Zm9v")); CHECK_EQ(base64("foobar"), string("Zm9vYmFy")); CHECK_EQ(base64(":secret"), string("OnNlY3JldA=="));
	CHECK_EQ(url_encode("a b/c?&=\xC3\xA9-._~"), string("a%20b%2Fc%3F%26%3D%C3%A9-._~"));
	CHECK(plain_line("abc")); CHECK(!plain_line("a\nb")); CHECK(!plain_line(string("a\0b", 3))); CHECK(!plain_line("a\x7F"));
	string out;
	CHECK(dechunk("5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n", out)); CHECK_EQ(out, string("hello world"));
	CHECK(dechunk("0\r\n\r\n", out)); CHECK(out.empty());
	CHECK(!dechunk("5\r\nhel", out));
	CHECK(!dechunk("zz\r\nabc\r\n", out));
	CHECK(!dechunk("5\r\nhelloXX0\r\n\r\n", out));
	CHECK(!dechunk("", out));
	CHECK(!dechunk("ffffffffff\r\n", out));
	CHECK(!dechunk("\r\n", out));
	HttpResult r;
	CHECK(parse_http_answer("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi", r)); CHECK(r.status == 200 && r.body == "hi");
	CHECK(parse_http_answer("HTTP/1.0 401 Unauthorized\r\n\r\n", r)); CHECK(r.status == 401 && r.body.empty());
	CHECK(parse_http_answer("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n", r)); CHECK_EQ(r.body, string("hi"));
	CHECK(!parse_http_answer("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz", r));
	CHECK(!parse_http_answer("garbage", r)); CHECK(!parse_http_answer("", r));
	CHECK(!parse_http_answer("HTTP/1.1 2x0 OK\r\n\r\n", r)); CHECK(!parse_http_answer("HTTP/1.1 200 OK\r\nX: y", r));
}

static void test_parse_vlc() {
	Track t;
	const char* playing = "{\"apiversion\":3,\"version\":\"3.0.20 Vetinari\",\"volume\":256,\"time\":42,\"position\":0.19,\"length\":215,\"state\":\"playing\","
		"\"random\":false,\"equalizer\":{\"bands\":{\"0\":1.5}},\"information\":{\"category\":{\"meta\":{\"artist\":\"Band\",\"title\":\"Song\",\"album\":\"Disc\","
		"\"genre\":\"Rock\",\"date\":\"2019\",\"track_number\":\"3\",\"filename\":\"song.mp3\"}}}}";
	CHECK(net::parse_vlc_status(playing, t));
	CHECK(t.state == State::Playing); CHECK_EQ(t.artist, string("Band")); CHECK_EQ(t.title, string("Song")); CHECK_EQ(t.album, string("Disc"));
	CHECK_EQ(t.length_s, int64_t(215)); CHECK_EQ(t.position_s, int64_t(42)); CHECK_EQ(t.track_no, 3); CHECK_EQ(t.year, string("2019")); CHECK_EQ(t.app, string("vlc"));
	t = Track();
	CHECK(net::parse_vlc_status("{\"state\":\"stopped\",\"time\":0,\"length\":0}", t));
	CHECK(t.state == State::Stopped); CHECK(!t.active()); CHECK_EQ(t.length_s, int64_t(-1));
	t = Track();
	CHECK(net::parse_vlc_status("{\"state\":\"paused\",\"information\":{\"category\":{\"meta\":{\"filename\":\"My Song.final.mp3\"}}}}", t));
	CHECK(t.state == State::Paused); CHECK_EQ(t.title, string("My Song.final"));              // no title tag: the file name
	t = Track();
	CHECK(net::parse_vlc_status("{\"state\":\"playing\",\"information\":{\"category\":{\"meta\":{\"now_playing\":\"Radio Artist - Radio Song\",\"filename\":\"stream\"}}}}", t));
	CHECK_EQ(t.artist, string("Radio Artist")); CHECK_EQ(t.title, string("Radio Song"));
	t = Track();
	CHECK(net::parse_vlc_status("{\"state\":\"playing\",\"time\":-5,\"length\":1e12,\"information\":{\"category\":{\"meta\":{\"title\":\"x\",\"track_number\":\"abc\"}}}}", t));
	CHECK_EQ(t.length_s, int64_t(-1)); CHECK_EQ(t.position_s, int64_t(-1)); CHECK_EQ(t.track_no, 0);
	CHECK(!net::parse_vlc_status("", t)); CHECK(!net::parse_vlc_status("[]", t)); CHECK(!net::parse_vlc_status("{\"state\":", t));
	CHECK(!net::parse_vlc_status(string(100, '[') + string(100, ']'), t));                    // too deep
	CHECK(net::parse_vlc_status("{\"state\":5,\"information\":7}", t) && t.state == State::Stopped);
}

static void test_parse_mpd() {
	Track t;
	const char* playing = "volume: 100\nrepeat: 0\nstate: play\nsong: 3\nelapsed: 12.345\nduration: 215.327\nbitrate: 320\naudio: 44100:24:2\n"
		"file: music/Band/Disc/03 Song.flac\nLast-Modified: 2020-01-01T00:00:00Z\nArtist: Band\nTitle: Song\nAlbum: Disc\nTrack: 3/12\nDate: 2019\nGenre: Rock\nOK\n";
	CHECK(net::parse_mpd(playing, t));
	CHECK(t.state == State::Playing); CHECK_EQ(t.artist, string("Band")); CHECK_EQ(t.title, string("Song")); CHECK_EQ(t.album, string("Disc"));
	CHECK_EQ(t.position_s, int64_t(12)); CHECK_EQ(t.length_s, int64_t(215)); CHECK_EQ(t.bitrate, 320); CHECK_EQ(t.track_no, 3); CHECK_EQ(t.year, string("2019"));
	t = Track();
	CHECK(net::parse_mpd("state: pause\nfile: a/b/03 Song.flac\nOK\n", t));
	CHECK(t.state == State::Paused); CHECK_EQ(t.title, string("03 Song"));
	t = Track();
	CHECK(net::parse_mpd("state: play\nfile: http://radio.example/stream?key=secret\nOK\n", t));
	CHECK(t.title.empty());                                                                         // the address of a stream is not a title
	t = Track();
	CHECK(net::parse_mpd("state: stop\nOK\n", t)); CHECK(t.state == State::Stopped);
	CHECK(!net::parse_mpd("OK\n", t)); CHECK(!net::parse_mpd("", t));
	t = Track();
	CHECK(net::parse_mpd("state: play\nelapsed: x\nbitrate: 99999999999\nTrack: -1\nTitle: T\n", t));
	CHECK_EQ(t.position_s, int64_t(-1)); CHECK_EQ(t.bitrate, 9999); CHECK_EQ(t.track_no, 0);
}

static void test_parse_scrobblers() {
	Track t;
	CHECK(net::parse_listenbrainz("{\"payload\":{\"count\":1,\"listens\":[{\"playing_now\":true,\"track_metadata\":{\"artist_name\":\"Band\",\"track_name\":\"Song\","
		"\"release_name\":\"Disc\",\"additional_info\":{\"media_player\":\"x\"}}}],\"playing_now\":true,\"user_id\":\"me\"}}", t));
	CHECK_EQ(t.artist, string("Band")); CHECK_EQ(t.title, string("Song")); CHECK_EQ(t.album, string("Disc")); CHECK(t.state == State::Playing);
	t = Track();
	CHECK(!net::parse_listenbrainz("{\"payload\":{\"count\":0,\"listens\":[],\"playing_now\":true}}", t));
	CHECK(!net::parse_listenbrainz("{\"payload\":{\"count\":1,\"listens\":[{\"track_metadata\":{\"track_name\":\"x\"}}],\"playing_now\":false}}", t));
	CHECK(!net::parse_listenbrainz("{\"payload\":{\"listens\":[{\"track_metadata\":{\"artist_name\":\"x\"}}],\"playing_now\":true}}", t));
	CHECK(!net::parse_listenbrainz("{\"payload\":[]}", t)); CHECK(!net::parse_listenbrainz("nonsense", t));

	const char* now = "{\"recenttracks\":{\"track\":[{\"artist\":{\"mbid\":\"\",\"#text\":\"Band\"},\"name\":\"Song\",\"album\":{\"mbid\":\"\",\"#text\":\"Disc\"},"
		"\"@attr\":{\"nowplaying\":\"true\"}},{\"artist\":{\"#text\":\"Old\"},\"name\":\"Older\",\"date\":{\"uts\":\"1\"}}],\"@attr\":{\"user\":\"u\"}}}";
	t = Track();
	CHECK(net::parse_lastfm(now, t)); CHECK_EQ(t.artist, string("Band")); CHECK_EQ(t.title, string("Song")); CHECK_EQ(t.album, string("Disc"));
	t = Track();
	CHECK(net::parse_lastfm("{\"recenttracks\":{\"track\":{\"artist\":\"Solo\",\"name\":\"Only\",\"@attr\":{\"nowplaying\":\"true\"}}}}", t));        // one track: an object, not a list
	CHECK_EQ(t.artist, string("Solo")); CHECK_EQ(t.title, string("Only"));
	t = Track();
	CHECK(!net::parse_lastfm("{\"recenttracks\":{\"track\":[{\"artist\":{\"#text\":\"Old\"},\"name\":\"Older\"}]}}", t));                             // not playing now
	CHECK(!net::parse_lastfm("{\"recenttracks\":{\"track\":[]}}", t)); CHECK(!net::parse_lastfm("{\"error\":6,\"message\":\"User not found\"}", t));
	CHECK(!net::parse_lastfm("{\"recenttracks\":{\"track\":[{\"name\":\"\",\"@attr\":{\"nowplaying\":\"true\"}}]}}", t));
}

static void test_vlc_source() {
	string seen;
	FakeServer ok([&](SockT c) {
		seen = FakeServer::read_until(c, "\r\n\r\n");
		FakeServer::send_text(c, http_reply(200, kVlcJson));
	});
	SourceConfig cfg;
	cfg.vlc_port = ok.port(); cfg.vlc_password = "secret";
	vector<Track> out; string note;
	CHECK(poll_vlc(cfg, out, note));
	CHECK_EQ(out.size(), size_t(1));
	if(!out.empty()) { CHECK_EQ(out[0].title, string("Song")); CHECK(out[0].state == State::Playing); }
	CHECK(seen.compare(0, 36, "GET /requests/status.json HTTP/1.0\r\n") == 0);
	CHECK(seen.find("Authorization: Basic OnNlY3JldA==\r\n") != string::npos);        // an empty user name and the password
	CHECK(seen.find("Host: 127.0.0.1:" + to_string(ok.port()) + "\r\n") != string::npos);

	FakeServer refuse([](SockT c) { FakeServer::read_until(c, "\r\n\r\n"); FakeServer::send_text(c, http_reply(401, "")); });
	cfg.vlc_port = refuse.port(); out.clear();
	CHECK(!poll_vlc(cfg, out, note)); CHECK_EQ(note, string("VLC refused the password"));

	FakeServer chunked([](SockT c) {
		FakeServer::read_until(c, "\r\n\r\n");
		const string body = kVlcJson;
		FakeServer::send_text(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + to_string(10) + "\r\n" + body.substr(0, 16) + "\r\n");   // (the size line is wrong on purpose)
	});
	cfg.vlc_port = chunked.port(); out.clear();
	CHECK(!poll_vlc(cfg, out, note));

	FakeServer chunked_ok([](SockT c) {
		FakeServer::read_until(c, "\r\n\r\n");
		const string body = kVlcJson;
		char size[16];
		snprintf(size, sizeof(size), "%zx", body.size());
		FakeServer::send_text(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + string(size) + "\r\n" + body + "\r\n0\r\n\r\n");
	});
	cfg.vlc_port = chunked_ok.port(); out.clear();
	CHECK(poll_vlc(cfg, out, note) && out.size() == 1);

	FakeServer silent([](SockT c) { FakeServer::read_until(c, "\r\n\r\n"); this_thread::sleep_for(Ms(1500)); });
	cfg.vlc_port = silent.port(); out.clear();
	const auto begin = chrono::steady_clock::now();
	CHECK(!poll_vlc(cfg, out, note)); CHECK_EQ(note, string("no answer in time"));
	const auto took = chrono::duration_cast<Ms>(chrono::steady_clock::now() - begin).count();
	CHECK(took >= 600 && took < 1500);                                                            // it gave up at its own deadline

	FakeServer flood([](SockT c) {
		FakeServer::read_until(c, "\r\n\r\n");
		const string chunk(8192, 'x');
		FakeServer::send_text(c, "HTTP/1.0 200 OK\r\n\r\n");
		for(int i = 0; i < 100 && FakeServer::send_text(c, chunk); ++i) { }                     // 800 KiB
	});
	cfg.vlc_port = flood.port(); out.clear();
	CHECK(!poll_vlc(cfg, out, note));                                                             // too large, or not JSON: never accepted

	FakeServer junk([](SockT c) { FakeServer::read_until(c, "\r\n\r\n"); FakeServer::send_text(c, "this is not http"); });
	cfg.vlc_port = junk.port(); out.clear();
	CHECK(!poll_vlc(cfg, out, note));

	FakeServer lies([](SockT c) { FakeServer::read_until(c, "\r\n\r\n"); FakeServer::send_text(c, http_reply(200, "<html>not json</html>")); });
	cfg.vlc_port = lies.port(); out.clear();
	CHECK(!poll_vlc(cfg, out, note));

	// Without a password VLC is not even asked.
	FakeServer untouched([](SockT) { });
	cfg.vlc_port = untouched.port(); cfg.vlc_password.clear(); out.clear();
	CHECK(poll_vlc(cfg, out, note) && out.empty());
	this_thread::sleep_for(Ms(200));
	CHECK_EQ(untouched.served(), 0);
	// A password with a line break could add headers: never sent.
	cfg.vlc_password = "a\r\nX-Evil: 1";
	CHECK(!poll_vlc(cfg, out, note));
	CHECK_EQ(untouched.served(), 0);
	// Nothing listens.
	uint16_t closed_port = 0;
	{ FakeServer gone([](SockT) { }); closed_port = gone.port(); }
	cfg.vlc_port = closed_port; cfg.vlc_password = "x";
	CHECK(!poll_vlc(cfg, out, note));
}

static void test_mpd_source() {
	string seen;
	const string answer = "volume: 100\nstate: play\nelapsed: 12.5\nduration: 200.0\nbitrate: 256\nfile: a/b.flac\nArtist: Band\nTitle: Song\nAlbum: Disc\nOK\n";
	FakeServer ok([&](SockT c) {
		FakeServer::send_text(c, "OK MPD 0.23.5\n");
		seen = FakeServer::read_until(c, "command_list_end\n");
		FakeServer::send_text(c, answer);
		FakeServer::read_until(c, "close\n");
	});
	SourceConfig cfg;
	cfg.mpd_port = ok.port();
	vector<Track> out; string note;
	CHECK(poll_mpd(cfg, out, note));
	CHECK_EQ(out.size(), size_t(1));
	if(!out.empty()) { CHECK_EQ(out[0].title, string("Song")); CHECK_EQ(out[0].length_s, int64_t(200)); CHECK_EQ(out[0].bitrate, 256); CHECK_EQ(out[0].app, string("mpd")); }
	CHECK_EQ(seen, string("command_list_begin\nstatus\ncurrentsong\ncommand_list_end\n"));

	FakeServer with_password([&](SockT c) {
		FakeServer::send_text(c, "OK MPD 0.23.5\n");
		seen = FakeServer::read_until(c, "command_list_end\n");
		FakeServer::send_text(c, answer);
	});
	cfg.mpd_port = with_password.port(); cfg.mpd_password = "pw";
	out.clear();
	CHECK(poll_mpd(cfg, out, note));
	CHECK_EQ(seen, string("command_list_begin\npassword \"pw\"\nstatus\ncurrentsong\ncommand_list_end\n"));

	FakeServer ack([](SockT c) {
		FakeServer::send_text(c, "OK MPD 0.23.5\n");
		FakeServer::read_until(c, "command_list_end\n");
		FakeServer::send_text(c, "ACK [4@0] {password} incorrect password\n");
	});
	cfg.mpd_port = ack.port(); out.clear();
	CHECK(!poll_mpd(cfg, out, note)); CHECK(note.find("refused") != string::npos);

	FakeServer notmpd([](SockT c) { FakeServer::send_text(c, "SSH-2.0-OpenSSH\r\n"); });
	cfg.mpd_port = notmpd.port(); out.clear();
	CHECK(!poll_mpd(cfg, out, note)); CHECK_EQ(note, string("that is not MPD"));

	FakeServer mute([](SockT) { this_thread::sleep_for(Ms(1500)); });
	cfg.mpd_port = mute.port(); out.clear();
	const auto begin = chrono::steady_clock::now();
	CHECK(!poll_mpd(cfg, out, note));
	CHECK(chrono::duration_cast<Ms>(chrono::steady_clock::now() - begin).count() < 1500);

	FakeServer flood([](SockT c) {
		FakeServer::send_text(c, "OK MPD 0.23.5\n");
		FakeServer::read_until(c, "command_list_end\n");
		const string chunk(4096, 'a');
		for(int i = 0; i < 100 && FakeServer::send_text(c, chunk + "\n"); ++i) { }
	});
	cfg.mpd_port = flood.port(); out.clear();
	CHECK(!poll_mpd(cfg, out, note));

	// A password that could end the command or the quotation is never sent.
	FakeServer untouched([](SockT) { });
	cfg.mpd_port = untouched.port();
	for(const char* bad: { "a\"b", "a\\b", "a\nb", "ok\"\nclear\n\"" }) {
		cfg.mpd_password = bad;
		CHECK(!poll_mpd(cfg, out, note));
	}
	this_thread::sleep_for(Ms(150));
	CHECK_EQ(untouched.served(), 0);
	cfg.mpd_port = 0; cfg.mpd_password.clear();
	CHECK(poll_mpd(cfg, out, note));                                                              // off: no connection, no failure
}

// ---- the file and the poller ------------------------------------------------------------------------------------

static fs::path scratch_dir(const char* tag) {
	auto dir = fs::temp_directory_path() / (string("dcapi2-np-") + tag);
	error_code ignored;
	fs::remove_all(dir, ignored);          // (a program of a run that was killed can still hold a file: then it is used as it is)
	fs::create_directories(dir, ignored);
	return dir;
}
static void write_file(const fs::path& path, const string& text) {
	ofstream f(path, ios::binary | ios::trunc);
	f << text;
}

static void test_file_source() {
	const auto dir = scratch_dir("file");
	const auto path = dir / "np.txt";
	SourceConfig cfg;
	Pattern::compile("{track}", cfg.file_pattern);
	cfg.file_path = path.generic_string();
	vector<Track> out; string note;
	CHECK(!poll_file(cfg, out, note));                                                           // no such file
	write_file(path, "Band - Song\n");
	CHECK(poll_file(cfg, out, note) && out.size() == 1 && out[0].artist == "Band" && out[0].title == "Song" && out[0].state == State::Unknown);
	out.clear();
	write_file(path, "\xEF\xBB\xBF\r\n\r\n  Another - One  \r\nsecond line ignored\n");
	CHECK(poll_file(cfg, out, note) && out.size() == 1 && out[0].artist == "Another" && out[0].title == "One");
	out.clear();
	write_file(path, "");
	CHECK(poll_file(cfg, out, note) && out.empty()); CHECK_EQ(note, string("the file is empty"));
	out.clear();
	write_file(path, string(10000, 'x'));                                                        // longer than what is read: no harm
	CHECK(poll_file(cfg, out, note) && out.empty());                                             // a line too long for the pattern is not matched
	CHECK_EQ(note, string("the line does not fit the pattern"));
	write_file(path, string(190, 'x'));
	CHECK(poll_file(cfg, out, note) && out.size() == 1 && out[0].title.size() == 190);           // (the Poller cuts it to the length of a title, see test_poller)
	out.clear();
	Pattern::compile("Now playing: {title} by {artist}", cfg.file_pattern);
	write_file(path, "Now playing: Song by Band\n");
	CHECK(poll_file(cfg, out, note) && out.size() == 1 && out[0].artist == "Band");
	out.clear();
	write_file(path, "something else\n");
	CHECK(poll_file(cfg, out, note) && out.empty()); CHECK_EQ(note, string("the line does not fit the pattern"));
	// Not a file: a folder, and (where they exist) a device and a FIFO, which could make the open wait for ever.
	cfg.file_path = dir.generic_string();
	CHECK(!poll_file(cfg, out, note));
	cfg.file_path = string(5000, 'a'); CHECK(!poll_file(cfg, out, note));
	cfg.file_path = string("a\0b", 3); CHECK(!poll_file(cfg, out, note));
	cfg.file_path = "";  CHECK(poll_file(cfg, out, note) && out.empty());
#ifdef _WIN32
	cfg.file_path = "NUL"; CHECK(!poll_file(cfg, out, note));
	cfg.file_path = "\\\\nonexistent-host\\share\\np.txt"; CHECK(!poll_file(cfg, out, note));
	CHECK(note.find("another computer") != string::npos);
#else
	cfg.file_path = "/dev/zero"; CHECK(!poll_file(cfg, out, note));
	const auto fifo = dir / "pipe";
	CHECK(::mkfifo(fifo.c_str(), 0600) == 0);
	cfg.file_path = fifo.generic_string();
	const auto begin = chrono::steady_clock::now();
	CHECK(!poll_file(cfg, out, note));
	CHECK(chrono::duration_cast<Ms>(chrono::steady_clock::now() - begin).count() < 500);   // it did not wait for a writer
#endif
	error_code ignored;
	fs::remove_all(dir, ignored);
}

static bool wait_for(const function<bool()>& condition, int ms = 4000) {
	const auto end = chrono::steady_clock::now() + Ms(ms);
	while(chrono::steady_clock::now() < end) {
		if(condition()) return true;
		this_thread::sleep_for(Ms(10));
	}
	return condition();
}

static void test_poller() {
	const auto dir = scratch_dir("poller");
	const auto path = dir / "np.txt";
	write_file(path, "Band - One\n");
	mutex m;
	auto config = make_shared<SourceConfig>();
	config->order = { "file", "vlc", "listenbrainz" };
	Pattern::compile("{track}", config->file_pattern);
	config->file_path = path.generic_string();
	config->vlc_password = "x"; config->vlc_port = 1;                                            // nothing listens on port 1
	Poller poller([&] { lock_guard<mutex> lock(m); return shared_ptr<const SourceConfig>(config); });
	poller.set_interval(Ms(200));
	CHECK(poller.latest() == nullptr);
	poller.start(); poller.start();                                                              // twice is harmless
	CHECK(wait_for([&] { const auto r = poller.latest(); return r && r->tracks.size() == 1 && r->tracks[0].title == "One"; }));
	const auto first = poller.latest();
	CHECK(first && first->generation >= 1);
	bool vlc_reported = false;
	for(const auto& r: first->reports) if(r.source == "vlc") vlc_reported = true;
	CHECK(vlc_reported);
	for(const auto& r: first->reports) CHECK(r.source != "listenbrainz");                        // that one comes by the host, not from here
	// A change shows after the next pass, or at once after a poke.
	write_file(path, "Band - Two\n");
	poller.set_interval(Ms(60000));
	poller.poke();
	CHECK(wait_for([&] { const auto r = poller.latest(); return r && !r->tracks.empty() && r->tracks[0].title == "Two"; }));
	// A source that failed is looked at again later, not at once; a poke forgives it.
	const auto after = poller.latest();
	poller.poke();
	CHECK(wait_for([&] { const auto reading = poller.latest(); return reading->generation > after->generation; }));
	bool waiting = false;
	{
		const auto reading = poller.latest();          // (kept in a variable: a loop over a member of a temporary would read what the poller may free)
		for(const auto& r: reading->reports) if(r.source == "vlc" && r.note.find("looking again later") != string::npos) waiting = true;
	}
	CHECK(!waiting);                                                                             // the poke tried it again
	poller.set_interval(Ms(200));
	CHECK(wait_for([&] {
		const auto reading = poller.latest();
		for(const auto& r: reading->reports) if(r.source == "vlc" && r.note.find("looking again later") != string::npos) return true;
		return false;
	}));
	// Pinning to one source asks only that one.
	{
		lock_guard<mutex> lock(m);
		auto pinned = make_shared<SourceConfig>(*config);
		pinned->pin = "vlc";
		config = pinned;
	}
	poller.poke();
	CHECK(wait_for([&] { const auto r = poller.latest(); return r && r->tracks.empty() && r->reports.size() == 1 && r->reports[0].source == "vlc"; }));
	// Back to every source.
	{
		lock_guard<mutex> lock(m);
		auto plain = make_shared<SourceConfig>(*config);
		plain->pin.clear();
		config = plain;
	}
	// A long title is cut to the length of one.
	write_file(path, string(190, 'x'));
	poller.poke();
	CHECK(wait_for([&] { const auto r = poller.latest(); return r && r->tracks.size() == 1 && r->tracks[0].title.size() > 100 && r->tracks[0].title.size() <= kMaxTitle; }));
	// Control characters in what a source reports are cleaned before anyone sees them.
	write_file(path, "Band - \xE2\x80\xAET\x1b" "itle\n");
	poller.poke();
	CHECK(wait_for([&] { const auto r = poller.latest(); return r && !r->tracks.empty() && r->tracks[0].title == "T itle"; }));
	const auto begin = chrono::steady_clock::now();
	poller.stop();
	CHECK(chrono::duration_cast<Ms>(chrono::steady_clock::now() - begin).count() < 1500);
	poller.stop();                                                                                // twice is harmless
	poller.start();                                                                               // and it can start again
	CHECK(wait_for([&] { const auto reading = poller.latest(); return reading && reading->generation > first->generation; }));
	poller.stop();
	// Destroying a running poller stops it.
	{
		Poller shortlived([&] { return shared_ptr<const SourceConfig>(config); });
		shortlived.start();
	}
	// A configuration that is not there is no reason to fail.
	{
		Poller nothing([] { return shared_ptr<const SourceConfig>(); });
		nothing.set_interval(Ms(200));
		nothing.start();
		CHECK(wait_for([&] { return nothing.latest() != nullptr; }));
	}
	fs::remove_all(dir);
}

#ifdef _WIN32
// ---- Windows: pretend players (fake_winplayer.exe, copied to the name of the program it stands for) ----------------------

struct Pretend {
	PROCESS_INFORMATION process {};
	bool started = false;
	Pretend(const fs::path& exe, const string& arguments) {
		const wstring command = L"\"" + exe.wstring() + L"\" " + np::win::to_wide(arguments);
		vector<wchar_t> line(command.begin(), command.end());
		line.push_back(L'\0');
		STARTUPINFOW startup {};
		startup.cb = sizeof(startup);
		started = ::CreateProcessW(nullptr, line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process) != 0;
	}
	~Pretend() {
		if(!started) return;
		::TerminateProcess(process.hProcess, 0);
		::WaitForSingleObject(process.hProcess, 3000);
		::CloseHandle(process.hThread);
		::CloseHandle(process.hProcess);
	}
	Pretend(const Pretend&) = delete;
	Pretend& operator=(const Pretend&) = delete;
};

static void test_windows_players(const string& helper) {
	const auto dir = scratch_dir("winplayers");
	auto make = [&](const char* exe) {
		error_code ec;                                  // (a copy left by a killed run may still be there: then it is used as it is)
		fs::copy_file(helper, dir / exe, fs::copy_options::skip_existing, ec);
		CHECK(fs::exists(dir / exe));
		return dir / exe;
	};
	auto found = [&](const TitleRules& rules, const char* app) {
		vector<Track> out; string note;
		np::win::poll_windows(rules, out, note);
		for(const Track& t: out) if(t.app == app) return t;
		return Track();
	};
	TitleRules rules;
	{
		Pretend vlc(make("vlc.exe"), "--class QWidget --title \"Some Artist - Some Song - VLC media player\"");
		CHECK(vlc.started);
		CHECK(wait_for([&] { return !found(rules, "vlc").title.empty(); }));
		const Track t = found(rules, "vlc");
		CHECK_EQ(t.artist, string("Some Artist")); CHECK_EQ(t.title, string("Some Song")); CHECK_EQ(t.player, string("VLC media player"));
		CHECK(t.state == State::Unknown); CHECK_EQ(t.source, string("windows"));
	}
	{
		// The same words in a window of a program that is not a known player are nobody's business.
		Pretend other(make("notaplayer.exe"), "--class QWidget --title \"Some Artist - Some Song - VLC media player\"");
		Pretend marker(make("vlc.exe"), "--class QWidget --title \"Marker - Is Here - VLC media player\"");
		CHECK(wait_for([&] { return found(rules, "vlc").title == "Is Here"; }));
		vector<Track> out; string note;
		np::win::poll_windows(rules, out, note);
		for(const Track& t: out) CHECK(t.title != "Some Song");
	}
	{
		// Spotify: its window is Artist - Title while a track plays, and its own name when none does; its other windows have other classes.
		Pretend playing(make("spotify.exe"), "--class Chrome_WidgetWin_1 --title \"Band - Song\"");
		CHECK(wait_for([&] { return !found(rules, "spotify").title.empty(); }));
		CHECK(found(rules, "spotify").state == State::Playing);
		CHECK_EQ(found(rules, "spotify").artist, string("Band"));
	}
	{
		Pretend idle(make("spotify.exe"), "--class Chrome_WidgetWin_1 --title \"Spotify Free\"");
		CHECK(wait_for([&] { return found(rules, "spotify").state == State::Paused; }));
		CHECK(!found(rules, "spotify").active());
	}
	{
		Pretend helper_window(make("spotify.exe"), "--class Chrome_WidgetWin_0 --title \"Band - Song\"");
		Pretend marker(make("vlc.exe"), "--class QWidget --title \"Marker - Two - VLC media player\"");
		CHECK(wait_for([&] { return found(rules, "vlc").title == "Two"; }));
		CHECK(found(rules, "spotify").title.empty());                                   // the wrong class: not the main window
	}
	{
		// A rule of the user's own.
		TitleRules mine;
		vector<string> problems;
		mine.set_custom("musicbee.exe = {title} - {artist} - MusicBee", &problems);
		CHECK(problems.empty());
		Pretend bee(make("musicbee.exe"), "--class WindowsForms10 --title \"Tune - Group - MusicBee\"");
		CHECK(wait_for([&] { return !found(mine, "musicbee").title.empty(); }));
		CHECK_EQ(found(mine, "musicbee").title, string("Tune")); CHECK_EQ(found(mine, "musicbee").artist, string("Group"));
		CHECK(found(rules, "musicbee").title.empty());                                  // not without the rule
	}
	{
		// Everything through the Poller, as the plugin runs it.
		Pretend vlc(make("vlc.exe"), "--class QWidget --title \"Poller Band - Poller Song - VLC media player\"");
		auto config = make_shared<SourceConfig>();
		config->order = { "windows", "winamp" };
		config->rules = make_shared<TitleRules>();
		Poller poller([config] { return shared_ptr<const SourceConfig>(config); });
		poller.set_interval(Ms(200));
		poller.start();
		CHECK(wait_for([&] { const auto r = poller.latest(); if(!r) return false; for(const Track& t: r->tracks) if(t.title == "Poller Song") return true; return false; }));
		poller.stop();
	}

	// Winamp: its window answers messages.
	if(::FindWindowW(L"Winamp v1.x", nullptr)) { cerr << "  (a real Winamp is running: its test is skipped)\n"; fs::remove_all(dir); return; }
	vector<Track> out; string note;
	CHECK(np::win::poll_winamp(out, note) && out.empty()); CHECK_EQ(note, string("Winamp is not running"));
	{
		Pretend winamp(make("winamp.exe"), "--class \"Winamp v1.x\" --title \"7. Band - Song - Winamp\" --winamp 1,61500,245,320");
		CHECK(wait_for([&] { out.clear(); return np::win::poll_winamp(out, note) && !out.empty(); }));
		if(!out.empty()) {
			const Track& t = out[0];
			CHECK_EQ(t.artist, string("Band")); CHECK_EQ(t.title, string("Song")); CHECK(t.state == State::Playing);
			CHECK_EQ(t.position_s, int64_t(61)); CHECK_EQ(t.length_s, int64_t(245)); CHECK_EQ(t.bitrate, 320); CHECK_EQ(t.app, string("winamp"));
		}
	}
	{
		Pretend winamp(make("winamp.exe"), "--class \"Winamp v1.x\" --title \"Band - Song [Paused] - Winamp\" --winamp 3,-1,-1,0");
		CHECK(wait_for([&] { out.clear(); return np::win::poll_winamp(out, note) && !out.empty(); }));
		if(!out.empty()) { CHECK(out[0].state == State::Paused); CHECK_EQ(out[0].position_s, int64_t(-1)); CHECK_EQ(out[0].length_s, int64_t(-1)); }
	}
	{
		// Idle: it is there, and plays nothing.
		Pretend winamp(make("winamp.exe"), "--class \"Winamp v1.x\" --title \"Winamp 5.9\" --winamp 0,-1,-1,0");
		CHECK(wait_for([&] { out.clear(); return np::win::poll_winamp(out, note) && !out.empty(); }));
		if(!out.empty()) CHECK(!out[0].active());
	}
	{
		// A Winamp that has hung: the answer is "no", in well under a second, and not a thread that never comes back.
		Pretend winamp(make("winamp.exe"), "--class \"Winamp v1.x\" --title \"Band - Song - Winamp\" --winamp 1,0,100,128 --hang 3000");
		CHECK(wait_for([&] { return ::FindWindowW(L"Winamp v1.x", nullptr) != nullptr; }));
		out.clear();
		const auto begin = chrono::steady_clock::now();
		CHECK(!np::win::poll_winamp(out, note)); CHECK_EQ(note, string("Winamp did not answer"));
		CHECK(chrono::duration_cast<Ms>(chrono::steady_clock::now() - begin).count() < 1000);
		CHECK(out.empty());
	}
	fs::remove_all(dir);
}
#endif

#ifndef _WIN32
// Against a pretend player on a real session bus (tests/run_mpris_test.sh starts both).
static void write_state(const char* path, const string& json) { write_file(path, json); }

static void test_mpris_live(const char* state) {
	dbus::Mpris mpris;
	atomic<bool> stop { false };
	vector<Track> tracks; string note;
	write_state(state, "{\"status\":\"Playing\",\"title\":\"Live Song\",\"artist\":[\"Live Band\"],\"album\":\"Live Disc\",\"length_us\":200000000,\"position_us\":5000000,\"identity\":\"Fake Player\"}");
	CHECK(mpris.poll(tracks, note, stop));
	const Track* found = nullptr;
	for(const Track& t: tracks) if(t.app == "fakeplayer") found = &t;
	CHECK(found != nullptr);
	if(found) {
		CHECK(found->state == State::Playing); CHECK_EQ(found->title, string("Live Song")); CHECK_EQ(found->artist, string("Live Band"));
		CHECK_EQ(found->player, string("Fake Player")); CHECK_EQ(found->length_s, int64_t(200)); CHECK_EQ(found->position_s, int64_t(5));
	}
	// It follows the player: a new track, a pause, a length of another integer type, a player that does not say what it plays.
	write_state(state, "{\"status\":\"Paused\",\"title\":\"Other\",\"artist\":\"Solo\",\"length_us\":1000000,\"length_type\":\"t\",\"identity\":\"Fake Player\"}");
	tracks.clear();
	CHECK(mpris.poll(tracks, note, stop));
	found = nullptr; for(const Track& t: tracks) if(t.app == "fakeplayer") found = &t;
	CHECK(found && found->state == State::Paused && found->title == "Other" && found->artist == "Solo" && found->length_s == 1);
	write_state(state, "{\"status\":\"Playing\",\"title\":null}");
	tracks.clear();
	CHECK(mpris.poll(tracks, note, stop));
	found = nullptr; for(const Track& t: tracks) if(t.app == "fakeplayer") found = &t;
	CHECK(found && !found->active());
	// A player that hangs costs this pass a fraction of a second, gives no track, and breaks neither the bus nor the next pass.
	write_state(state, "{\"hang\":true}");
	tracks.clear();
	auto begin = chrono::steady_clock::now();
	CHECK(mpris.poll(tracks, note, stop));
	const auto took = chrono::duration_cast<Ms>(chrono::steady_clock::now() - begin).count();
	CHECK(took >= 300 && took < 1500);
	CHECK(note.find("did not answer") != string::npos);
	found = nullptr; for(const Track& t: tracks) if(t.app == "fakeplayer") found = &t;
	CHECK(found == nullptr);
	write_state(state, "{\"status\":\"Playing\",\"title\":\"Back\"}");
	tracks.clear();
	CHECK(mpris.poll(tracks, note, stop));
	found = nullptr; for(const Track& t: tracks) if(t.app == "fakeplayer") found = &t;
	CHECK(found && found->title == "Back");
	// And a stop flag ends the pass early.
	stop = true;
	tracks.clear();
	CHECK(mpris.poll(tracks, note, stop) && tracks.empty());
	stop = false;
	// There is no bus: it says so, quickly, and tries again on the next pass.
	const char* old = getenv("DBUS_SESSION_BUS_ADDRESS");
	const string saved = old ? old : "";
	::setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus", 1);
	::setenv("XDG_RUNTIME_DIR", "/nonexistent", 1);
	dbus::Mpris lonely;
	begin = chrono::steady_clock::now();
	tracks.clear();
	CHECK(!lonely.poll(tracks, note, stop)); CHECK(!note.empty());
	CHECK(chrono::duration_cast<Ms>(chrono::steady_clock::now() - begin).count() < 2000);
	::setenv("DBUS_SESSION_BUS_ADDRESS", saved.c_str(), 1);
}
#endif

int main(int argc, char** argv) {
	test_template();
	test_finish_message();
	test_sanitize();
	test_hidden();
	test_pattern();
	test_titles();
	test_dbus_extents();
	test_dbus_fixtures();
	test_dbus_build_and_endianness();
	test_dbus_fuzz();
	test_bus_address();
	test_mpris_properties();
	test_text_helpers();
	test_parse_vlc();
	test_parse_mpd();
	test_parse_scrobblers();
	test_vlc_source();
	test_mpd_source();
	test_file_source();
	test_poller();
#ifdef _WIN32
	if(argc > 1) test_windows_players(argv[1]);
	else cerr << "(the test with pretend players is skipped: give the path of fake_winplayer.exe)\n";
#else
	(void)argc; (void)argv;
	if(const char* state = getenv("NP_TEST_MPRIS_STATE")) test_mpris_live(state);
	else cerr << "(the test against a session bus is skipped: tests/run_mpris_test.sh runs it)\n";
#endif
	cout << (failures ? "FAILED" : "ok") << ": " << checks << " checks, " << failures << " failures\n";
	return failures ? 1 : 0;
}

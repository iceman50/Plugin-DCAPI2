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

// The Now Playing plugin, loaded as the program would load it, against the mock host. The input is a text file (the plugin's "file"
// source) and servers on 127.0.0.1 that play VLC and MPD: the plugin's own sockets, threads and polling are what is under test, and
// only the player is made up. (The parsers and the D-Bus code have their own tests in nowplaying_units.cpp.)

#include "testing.hpp"

#include "np_fake_servers.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>

using std::string, std::to_string;
using std::make_unique, std::unique_ptr;
using std::atomic, std::lock_guard, std::mutex, std::thread;
using std::function;
using std::cerr, std::ios, std::ofstream;
namespace chrono = std::chrono;
namespace this_thread = std::this_thread;

using namespace mock;
namespace fs = std::filesystem;
using Ms = chrono::milliseconds;

namespace {

fs::path P(const string& s) { return fs::u8path(s); }

void writeFile(const fs::path& path, const string& text) {
	ofstream out(path, ios::binary | ios::trunc);
	out << text;
}

bool eventually(const function<bool()>& condition, int ms = 5000) {
	const auto end = chrono::steady_clock::now() + Ms(ms);
	while(chrono::steady_clock::now() < end) {
		if(condition()) return true;
		this_thread::sleep_for(Ms(10));
	}
	return condition();
}

const uint64_t kT0 = 1797984000ull;      // 2026-12-23T00:00:00Z

// A world: the plugin, one hub, and a text file that is its only source (the tests change what plays by writing the file).
struct W {
	fs::path dir, file;       // (first: the constructor of the mock below is given the folder through `dir`)
	Mock m;
	Hub* hub = nullptr;
	bool flip = false;

	explicit W(Options o, const string& firstLine = "Band - One\n") : m((dir = P(o.dataDir), std::move(o))) {
		string error;
		if(!m.load(error)) { cerr << "load failed: " << error << "\n"; exit(3); }
		file = dir / "np.txt";
		writeFile(file, firstLine);
		m.setConfigRaw("sources", "file", 's');
		m.setConfigRaw("file_path", file.generic_string(), 's');
		m.setConfigRaw("interval", "1", 'i');
		m.setConfigRaw("auto_after", "3", 'i');
		hub = &m.addHub("adc://hub.example.org:411", "Example Hub", "Me");
	}
	W(const W&) = delete;

	void startOk() { const auto st = m.start(); CHECK_EQ(st, DCAPI2_OK); }
	void set(const string& key, const string& value) { CHECK_EQ(m.userSetting(key, value), DCAPI2_OK); m.sync(); }
	bool said(const string& part) { for(const auto& l: m.systemLog) if(l.find(part) != string::npos) return true; return false; }
	size_t count(const string& kind) { size_t n = 0; for(const auto& s: m.sent) if(s.kind == kind) ++n; return n; }
	string lastOf(const string& kind) { for(auto it = m.sent.rbegin(); it != m.sent.rend(); ++it) if(it->kind == kind) return it->text; return ""; }

	/** Type a command and give back everything the plugin said to you alone in answer, one line each. */
	string ask(const string& line, dcapi2_id user = 0, dcapi2_id inHub = ~0ull) {
		const size_t before = m.sent.size();
		m.runCommand(line, inHub == ~0ull ? hub->id : inHub, user);
		string out;
		for(size_t i = before; i < m.sent.size(); ++i) if(m.sent[i].kind == "local") out += m.sent[i].text + "\n";
		return out;
	}

	/** The poller looks every second and when a setting changes: change one, so that it looks now. */
	void repoll() { flip = !flip; set("interval", flip ? "2" : "1"); }

	/** Make `text` play (a line of the file) and wait until the plugin has seen it. */
	void play(const string& text, const string& expect) {
		writeFile(file, text + "\n");
		repoll();
		const bool seen = eventually([&] { return ask("/np me").find(expect) != string::npos; });
		CHECK(seen);
		if(!seen) cerr << "  (waiting for [" << expect << "], the last answer was [" << ask("/np me") << "])\n";
	}

	/** Seconds of the plugin's clock. */
	void tick(uint64_t from, int seconds) {
		for(int i = 0; i < seconds; ++i) { m.emitTimerSecond(from + i); m.sync(); }
	}
};

struct Rig {
	unique_ptr<W> w;
	explicit Rig(const string& tag = "data", bool ui = true, const string& firstLine = "Band - One\n") {
		auto o = options("now-playing", "now_playing", tag);
		o.ui = ui;
		w = make_unique<W>(std::move(o), firstLine);
	}
	Mock& m() { return w->m; }
};

} // namespace

TEST(describe_and_start) {
	Rig r;
	CHECK_EQ(r.m().describedName, string("Now Playing"));
	CHECK_EQ(r.m().describedVersion, r.m().manifestVersion);
	r.w->startOk();
	CHECK(r.m().subscriptions() >= 2);
	CHECK_EQ(r.m().commandNames().size(), size_t(2));
	CHECK_EQ(r.m().menuLabels(DCAPI2_MENU_PLUGINS).size(), size_t(1));
	CHECK_EQ(r.m().menuLabels(DCAPI2_MENU_HUB).size(), size_t(3));
	CHECK_EQ(r.m().menuLabels(DCAPI2_MENU_USER).size(), size_t(1));
	CHECK_NO_MISTAKES(r.m());
	r.m().stop();
	CHECK_STOPPED_CLEANLY(r.m());
}

TEST(np_sends_what_plays_to_the_chat_where_it_was_typed) {
	Rig r("send", true, "Some Band - Some Song\n");
	auto& w = *r.w;
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np me").find("Some Song") != string::npos; }));
	const size_t before = w.m.sent.size();
	CHECK(w.m.runCommand("/np", w.hub->id));
	CHECK_EQ(w.m.sent.size(), before + 1);
	CHECK_EQ(w.m.sent.back().kind, string("chat"));
	CHECK_EQ(w.m.sent.back().target, w.hub->id);
	CHECK_EQ(w.m.sent.back().text, string("NP: Some Band - Some Song"));                // no times, so the part with the bar is left out
	CHECK_EQ(w.m.sent.back().flags, 0u);
	CHECK(w.m.runCommand("/nowplaying", w.hub->id));                                    // the long name does the same
	CHECK_EQ(w.count("chat"), size_t(2));
	// In a private chat it goes to that person.
	auto& bob = w.m.addUser(w.hub->id, "Bob", cid(1));
	CHECK(w.m.runCommand("/np", w.hub->id, bob.id));
	CHECK_EQ(w.count("pm"), size_t(1));
	CHECK_EQ(w.m.sent.back().target, bob.id);
	// /np me is for you alone.
	const string preview = w.ask("/np me");
	CHECK_CONTAINS(preview, "It would say: NP: Some Band - Some Song");
	CHECK_EQ(w.count("chat"), size_t(2));
	// Where there is no chat to send to, nothing is sent.
	w.m.runCommand("/np", 0, 0);
	CHECK_EQ(w.count("chat") + w.count("pm"), size_t(3));
	CHECK(w.said("Type /np in a chat window"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_template_is_yours) {
	Rig r("template", true, "Some Band - Some Song\n");
	auto& w = *r.w;
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np me").find("Some Song") != string::npos; }));
	w.set("template", "{title:4} by {artist} [{genre}] [{state}]");
	CHECK_CONTAINS(w.ask("/np me"), "It would say: Some\xE2\x80\xA6 by Some Band playing");        // a part whose value is empty is left out
	w.set("template", "");
	CHECK_CONTAINS(w.ask("/np me"), "NP: Some Band - Some Song");                                  // empty: the standard one
	// Mistakes in a template are told once, not on every change of a setting.
	w.m.systemLog.clear();
	w.set("template", "{nope} {title");
	size_t told = 0;
	for(const auto& l: w.m.systemLog) if(l.find("template:") != string::npos) ++told;
	CHECK(told >= 1);
	const size_t first = told;
	w.set("interval", "3");
	told = 0;
	for(const auto& l: w.m.systemLog) if(l.find("template:") != string::npos) ++told;
	CHECK_EQ(told, first);
	w.set("template", "NP: {title}");
	w.set("announce_template", "{artist}");
	CHECK_CONTAINS(w.ask("/np me"), "NP: Some Song");
	CHECK_EQ(w.m.userSetting("bar_style", "stripes"), DCAPI2_E_ARG);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_title_cannot_become_a_command_or_a_flood) {
	Rig r("inject", true, "A - Song\n");
	auto& w = *r.w;
	w.startOk();
	w.set("template", "{title}");
	// Whatever a song is called, what is said does not begin like a command of the program or of a hub's bot.
	for(const char c: string("/!+#.~-")) {
		const string title = string(1, c) + "kick everyone";
		w.play("A - " + title, title);
		const size_t before = w.m.sent.size();
		w.m.runCommand("/np", w.hub->id);
		CHECK_EQ(w.m.sent.size(), before + 1);
		CHECK_EQ(w.m.sent.back().text, "NP: " + title);
	}
	w.play("A - Plain Song", "Plain Song");
	w.m.runCommand("/np", w.hub->id);
	CHECK_EQ(w.m.sent.back().text, string("Plain Song"));                                  // nothing is added when nothing is needed
	// A line that is several lines: only the first is read; controls are spaces.
	writeFile(w.file, "A - Two\x01Words\r\nB - /ban everyone\n");
	w.repoll();
	CHECK(eventually([&] { return w.ask("/np me").find("Two Words") != string::npos; }));
	CHECK(w.ask("/np me").find("/ban") == string::npos);
	// However long, a message is short.
	w.set("template", "{title}{title}{title}{title}");
	w.play("A - " + string(500, 'x'), "xxx");
	w.m.runCommand("/np", w.hub->id);
	CHECK(w.m.sent.back().text.size() <= 400);
	CHECK(w.m.sent.back().text.size() > 100);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(what_you_hide_is_never_sent_and_private_mode_shares_nothing) {
	Rig r("privacy", true, "Band - Plain Song\n");
	auto& w = *r.w;
	w.startOk();
	w.set("hide", "secret, =bad");
	w.play("Band - My Secret Song", "My Secret Song");
	CHECK_CONTAINS(w.ask("/np me"), "not shared");
	const size_t before = w.m.sent.size();
	CHECK_CONTAINS(w.ask("/np"), "hide list");
	CHECK_EQ(w.count("chat"), size_t(0));
	CHECK_EQ(w.m.sent.size(), before + 1);
	w.play("Band - Badminton Anthem", "Badminton");                                           // =bad is a whole word: this is not it
	w.m.runCommand("/np", w.hub->id);
	CHECK_EQ(w.count("chat"), size_t(1));
	w.play("Band - Bad Romance", "Bad Romance");
	w.m.runCommand("/np", w.hub->id);
	CHECK_EQ(w.count("chat"), size_t(1));
	// What is hidden is not announced or kept either.
	w.m.runCommand("/np auto on", w.hub->id);
	w.tick(kT0, 30);
	CHECK_EQ(w.count("chat"), size_t(1));
	CHECK_CONTAINS(w.ask("/np history"), "Nothing has been played");
	w.set("hide", "");
	// Private mode.
	w.play("Band - Plain Song", "Plain Song");
	CHECK_CONTAINS(w.ask("/np private on"), "Private mode is on");
	CHECK_EQ(w.m.configText("private"), string("1"));
	CHECK_CONTAINS(w.ask("/np"), "Private mode is on");
	CHECK_EQ(w.count("chat"), size_t(1));
	CHECK_CONTAINS(w.ask("/np me"), "private mode: not shared");
	CHECK_CONTAINS(w.ask("/np private off"), "Private mode is off");
	CHECK_EQ(w.m.configText("private"), string("0"));
	w.m.runCommand("/np", w.hub->id);
	CHECK_EQ(w.count("chat"), size_t(2));
	CHECK_CONTAINS(w.ask("/np private maybe"), "Usage");
	w.set("private", "1");                                                                      // the setting is the same switch
	CHECK_CONTAINS(w.ask("/np private"), "Private mode is on");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_paused_player_is_not_announced_unless_you_say_so_and_the_one_that_plays_wins) {
	Rig r("vlc", true, "File Band - File Song\n");
	auto& w = *r.w;
	atomic<int> mode { 0 };           // 0: playing, 1: paused
	string request;
	mutex requestMutex;
	FakeServer vlc([&](SockT c) {
		const string got = FakeServer::read_until(c, "\r\n\r\n");
		{ lock_guard<mutex> lock(requestMutex); request = got; }
		const string state = mode == 0 ? "playing" : "paused";
		FakeServer::send_text(c, http_reply(200, "{\"state\":\"" + state + "\",\"time\":42,\"length\":215,\"information\":{\"category\":{\"meta\":{\"artist\":\"VLC Band\",\"title\":\"VLC Song\",\"album\":\"VLC Disc\"}}}}"));
	}, 100000);
	w.m.setConfigRaw("sources", "vlc, file", 's');
	w.m.setConfigRaw("vlc_port", to_string(vlc.port()), 'i');
	w.m.setConfigRaw("vlc_password", "hunter2-not-for-logs", 's');
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np me").find("VLC Song") != string::npos; }));
	const string preview = w.ask("/np me");
	CHECK_CONTAINS(preview, "NP: VLC Band - VLC Song (VLC Disc) [");           // the bar
	CHECK_CONTAINS(preview, "/3:35");                                          // the length, and the time that has passed
	{
		lock_guard<mutex> lock(requestMutex);
		CHECK_CONTAINS(request, "GET /requests/status.json HTTP/1.0");
		CHECK_CONTAINS(request, "Authorization: Basic Omh1bnRlcjItbm90LWZvci1sb2dz");       // an empty user name and the password
	}
	// VLC pauses: the file, which plays, is what is said.
	mode = 1;
	w.repoll();
	CHECK(eventually([&] { return w.ask("/np me").find("File Song") != string::npos; }));
	// The file stops saying anything: only the paused VLC is left.
	writeFile(w.file, "\n");
	w.repoll();
	CHECK(eventually([&] { return w.ask("/np me").find("paused") != string::npos; }));
	const size_t chats = w.count("chat");
	CHECK_CONTAINS(w.ask("/np"), "is paused");
	CHECK_EQ(w.count("chat"), chats);
	w.m.runCommand("/np anyway", w.hub->id);
	CHECK_EQ(w.count("chat"), chats + 1);
	CHECK_CONTAINS(w.lastOf("chat"), "VLC Song");
	// It does not stick to the one that played before when the other starts to play and it does not (see the next test too).
	mode = 0;
	w.repoll();
	CHECK(eventually([&] { return w.ask("/np me").find("It would say: NP: VLC Band") != string::npos; }));
	// The password is nowhere in what the plugin says.
	for(const auto& l: w.m.systemLog) CHECK(l.find("hunter2") == string::npos);
	for(const auto& s: w.m.sent) CHECK(s.text.find("hunter2") == string::npos);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_player_that_was_chosen_stays_chosen_while_both_play) {
	Rig r("sticky", true, "\n");
	auto& w = *r.w;
	FakeServer vlc([&](SockT c) {
		FakeServer::read_until(c, "\r\n\r\n");
		FakeServer::send_text(c, http_reply(200, "{\"state\":\"playing\",\"time\":1,\"length\":100,\"information\":{\"category\":{\"meta\":{\"artist\":\"VLC Band\",\"title\":\"VLC Song\"}}}}"));
	}, 100000);
	FakeServer mpd([](SockT c) {
		FakeServer::send_text(c, "OK MPD 0.23.5\n");
		FakeServer::read_until(c, "command_list_end\n");
		FakeServer::send_text(c, "state: play\nelapsed: 10\nduration: 100\nfile: a.flac\nArtist: MPD Band\nTitle: MPD Song\nOK\n");
		FakeServer::read_until(c, "close\n");
	}, 100000);
	w.m.setConfigRaw("sources", "vlc, mpd", 's');
	w.m.setConfigRaw("vlc_port", to_string(vlc.port()), 'i');
	w.m.setConfigRaw("vlc_password", "x", 's');
	w.m.setConfigRaw("mpd_port", to_string(mpd.port()), 'i');
	w.startOk();
	CHECK(eventually([&] { const string p = w.ask("/np players"); return p.find("VLC Song") != string::npos && p.find("MPD Song") != string::npos; }));
	CHECK_CONTAINS(w.ask("/np me"), "VLC Song");                          // both play: the first in the list
	w.tick(kT0, 2);                                                       // the clock notes who it is
	w.set("sources", "mpd, vlc");
	CHECK_CONTAINS(w.ask("/np status"), "Sources: mpd, vlc");
	CHECK_CONTAINS(w.ask("/np me"), "VLC Song");                          // the list now prefers MPD; the habit stays
	w.set("source", "mpd");                                               // asked for MPD only
	CHECK(eventually([&] { return w.ask("/np me").find("MPD Song") != string::npos; }));
	CHECK(w.ask("/np players").find("VLC Song") == string::npos);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(only_the_players_you_allow_are_shown) {
	Rig r("ignore", true, "Band - Song\n");
	auto& w = *r.w;
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np players").find("Now-playing file (file): playing") != string::npos; }));
	w.set("ignore_players", "Winamp, FILE.exe");
	CHECK(eventually([&] { return w.ask("/np me").find("Nothing is playing") != string::npos; }));
	CHECK_CONTAINS(w.ask("/np players"), "Left out: file");
	w.m.runCommand("/np", w.hub->id);
	CHECK_EQ(w.count("chat"), size_t(0));
	w.set("ignore_players", "");
	CHECK(eventually([&] { return w.ask("/np me").find("NP: Band - Song") != string::npos; }));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_source_can_be_pinned) {
	Rig r("pin", true, "Band - Song\n");
	auto& w = *r.w;
	w.startOk();
	CHECK_CONTAINS(w.ask("/np source"), "Every source");
	CHECK_CONTAINS(w.ask("/np source file"), "Only file is used");
	CHECK_EQ(w.m.configText("source"), string("file"));
	CHECK_CONTAINS(w.ask("/np source"), "Only file is used");
	CHECK_CONTAINS(w.ask("/np source bogus"), "not a source");
#ifdef _WIN32
	CHECK_CONTAINS(w.ask("/np source mpris"), "not a source here");
#else
	CHECK_CONTAINS(w.ask("/np source winamp"), "not a source here");
#endif
	CHECK_EQ(w.m.configText("source"), string("file"));
	CHECK_CONTAINS(w.ask("/np source auto"), "Every source");
	CHECK_EQ(w.m.configText("source"), string(""));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(status_says_what_each_source_found) {
	Rig r("status", true, "Band - Song\n");
	auto& w = *r.w;
	w.m.setConfigRaw("sources", "file, vlc, mpd, listenbrainz", 's');
	w.m.setConfigRaw("mpd_port", "0", 'i');
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np status").find("file: 1 found") != string::npos; }));
	const string status = w.ask("/np status");
	CHECK_CONTAINS(status, "Playing: Band - Song");
	CHECK_CONTAINS(status, "Sources: file, vlc, mpd, listenbrainz");
	CHECK_CONTAINS(status, "vlc: nothing - set the password of VLC's web interface");
	CHECK_CONTAINS(status, "mpd: nothing - off (port 0)");
	CHECK_CONTAINS(status, "Private mode: off");
	CHECK_CONTAINS(status, "off everywhere");
	w.m.stop();
}

TEST(every_new_track_can_be_announced_in_the_hubs_you_choose) {
	Rig r("auto");
	auto& w = *r.w;
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np me").find("Band - One") != string::npos; }));
	CHECK_CONTAINS(w.ask("/np auto"), "off");
	CHECK_CONTAINS(w.ask("/np auto on"), "From now on every new track is announced");
	CHECK_CONTAINS(w.m.configText("state.auto"), "adc://hub.example.org:411");
	CHECK_CONTAINS(w.ask("/np auto"), "on");
	auto& other = w.m.addHub("adc://other.example.org:411", "Other", "Me");
	// The track has to play for a while (3 s here), and is then said once.
	w.tick(kT0, 3);
	CHECK_EQ(w.count("chat"), size_t(0));
	w.tick(kT0 + 3, 1);
	CHECK_EQ(w.count("chat"), size_t(1));
	CHECK_EQ(w.lastOf("chat"), string("NP: Band - One"));
	CHECK_EQ(w.m.sent.back().target, w.hub->id);
	CHECK_EQ(w.m.sent.back().flags, 0u);
	w.tick(kT0 + 4, 40);
	CHECK_EQ(w.count("chat"), size_t(1));                                  // not again
	// A track that follows too soon is not said: one announcement a minute at most.
	w.play("Band - Two", "Band - Two");
	w.tick(kT0 + 50, 10);
	CHECK_EQ(w.count("chat"), size_t(1));
	w.play("Band - Three", "Band - Three");
	w.tick(kT0 + 70, 10);                                                  // (a minute and more after the first)
	CHECK_EQ(w.count("chat"), size_t(2));
	CHECK_EQ(w.lastOf("chat"), string("NP: Band - Three"));
	// As an action, when you want.
	w.set("auto_me", "1");
	w.play("Band - Four", "Band - Four");
	w.tick(kT0 + 200, 10);
	CHECK_EQ(w.count("chat"), size_t(3));
	CHECK((w.m.sent.back().flags & DCAPI2_CHAT_FLAG_THIRD_PERSON) != 0);
	// A track you skip through is not announced.
	w.set("auto_me", "0");
	w.play("Band - Skipped", "Band - Skipped");
	w.tick(kT0 + 300, 2);
	w.play("Band - Five", "Band - Five");
	w.tick(kT0 + 302, 8);
	CHECK_EQ(w.count("chat"), size_t(4));
	CHECK_EQ(w.lastOf("chat"), string("NP: Band - Five"));
	// Private mode: nothing, and nothing later for what was played meanwhile.
	w.set("private", "1");
	w.play("Band - Six", "Band - Six");
	w.tick(kT0 + 400, 10);
	w.set("private", "0");
	w.tick(kT0 + 410, 10);
	CHECK_EQ(w.count("chat"), size_t(4));
	// Off in this hub.
	CHECK_CONTAINS(w.ask("/np auto off"), "off in this hub");
	CHECK(w.m.configText("state.auto").find("hub.example.org") == string::npos);
	w.play("Band - Seven", "Band - Seven");
	w.tick(kT0 + 500, 10);
	CHECK_EQ(w.count("chat"), size_t(4));
	// Nothing went to the hub that was not asked for, and nothing was said twice at once.
	for(const auto& s: w.m.sent) if(s.kind == "chat") CHECK(s.target != other.id);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(announcements_are_limited_to_thirty_an_hour) {
	Rig r("hourly");
	auto& w = *r.w;
	w.startOk();
	w.set("auto_gap", "10");
	CHECK(eventually([&] { return w.ask("/np me").find("Band - One") != string::npos; }));
	w.ask("/np auto on");
	uint64_t t = kT0;
	for(int i = 0; i < 40; ++i) {
		const string title = "Track " + to_string(i);
		w.play("Band - " + title, title);
		w.tick(t, 12);
		t += 12;
	}
	CHECK_EQ(w.count("chat"), size_t(30));
	CHECK_NO_MISTAKES(w.m);                                                // (the host's own limit of the rate of chat was not reached either)
	// An hour later there is room again.
	w.play("Band - Later", "Later");
	w.tick(kT0 + 3700, 6);
	CHECK_EQ(w.count("chat"), size_t(31));
	w.m.stop();
}

TEST(the_hubs_of_the_announcements_are_remembered) {
	Rig r("remember");
	auto& w = *r.w;
	w.startOk();
	w.ask("/np auto on");
	w.m.stop();
	CHECK_CONTAINS(w.m.configText("state.auto"), "adc://hub.example.org:411");
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np status").find("on in 1 hub") != string::npos && w.ask("/np me").find("Band - One") != string::npos; }));
	w.tick(kT0, 5);
	CHECK_EQ(w.count("chat"), size_t(1));
	// A hub list that was tampered with is not believed beyond what it can be.
	w.m.stop();
	string many;
	for(int i = 0; i < 40; ++i) many += "adc://h" + to_string(i) + ".example.org:411\n";
	many += string(5000, 'x') + "\n";
	w.m.setConfigRaw("state.auto", many, 's');
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np status").find("on in 16 hubs") != string::npos; }));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_session_has_a_history_and_a_tab) {
	Rig r("history");
	auto& w = *r.w;
	w.startOk();
	w.m.emitUiReady();
	CHECK(eventually([&] { return w.ask("/np me").find("Band - One") != string::npos; }));
	CHECK_CONTAINS(w.ask("/np history"), "Nothing has been played");
	CHECK_CONTAINS(w.ask("/np stats"), "0 tracks");
	w.tick(kT0, 6);                                                        // 6 s: it counts
	w.play("Band - Two", "Band - Two");
	w.tick(kT0 + 6, 2);                                                    // 2 s: it was skipped
	w.play("Other - Three", "Other - Three");
	w.tick(kT0 + 8, 8);
	const string history = w.ask("/np history");
	CHECK_CONTAINS(history, "1. Other - Three");
	CHECK_CONTAINS(history, "2. Band - One");
	CHECK(history.find("Band - Two") == string::npos);
	CHECK(w.ask("/np history 1").find("Band - One") == string::npos);
	CHECK_CONTAINS(w.ask("/np history 99"), "Band - One");                 // (too many is cut to the 20 there are room for)
	CHECK_CONTAINS(w.ask("/np history x"), "Usage");
	const string stats = w.ask("/np stats");
	CHECK_CONTAINS(stats, "2 tracks");
	CHECK_CONTAINS(stats, "Most played: Band (1), Other (1)");
	CHECK_CONTAINS(stats, "0:15 of listening");
	const auto lines = w.m.logLinesOf("Now Playing");
	CHECK(lines.size() >= 2);
	if(lines.size() >= 2) { CHECK_CONTAINS(lines[0], "Band - One"); CHECK_CONTAINS(lines[1], "Other - Three"); }
	w.set("history", "0");
	w.play("Band - Four", "Band - Four");
	w.tick(kT0 + 16, 8);
	CHECK_EQ(w.m.logLinesOf("Now Playing").size(), lines.size());          // the tab is for those who want it
	CHECK_CONTAINS(w.ask("/np stats"), "3 tracks");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_notification_for_a_new_track_stays_within_what_the_host_allows) {
	Rig r("notify");
	auto& w = *r.w;
	w.startOk();
	w.set("notify", "1");
	uint64_t t = kT0;
	for(int i = 0; i < 8; ++i) {
		const string title = "Song " + to_string(i);
		w.play("Band - " + title, title);
		w.tick(t, 6);
		t += 6;
	}
	CHECK_EQ(w.m.notices.size(), size_t(5));                               // the five the host allows in ten seconds
	if(!w.m.notices.empty()) { CHECK_EQ(w.m.notices[0].title, string("Now playing")); CHECK_EQ(w.m.notices[0].text, string("Band - Song 0")); }
	CHECK_EQ(w.m.countStatus(DCAPI2_E_LIMIT), size_t(0));                  // it counted, and did not run into the limit
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(listenbrainz_and_lastfm_are_asked_politely_and_through_the_host) {
	Rig r("scrobble");
	auto& w = *r.w;
	w.m.setConfigRaw("sources", "listenbrainz, lastfm", 's');
	w.m.setConfigRaw("listenbrainz_user", "a b/c&d", 's');
	w.startOk();
	w.tick(kT0, 1);
	CHECK_EQ(w.m.httpCalls.size(), size_t(1));
	if(w.m.httpCalls.empty()) { w.m.stop(); return; }
	CHECK_EQ(w.m.httpCalls[0].url, string("https://api.listenbrainz.org/1/user/a%20b%2Fc%26d/playing-now"));    // the name cannot add to the address
	w.tick(kT0 + 1, 5);
	CHECK_EQ(w.m.httpCalls.size(), size_t(1));                                                                  // one request at a time
	const string playing = "{\"payload\":{\"count\":1,\"listens\":[{\"track_metadata\":{\"artist_name\":\"Remote Band\",\"track_name\":\"Remote Song\",\"release_name\":\"Remote Disc\"}}],\"playing_now\":true}}";
	w.m.completeHttp(w.m.httpCalls[0].id, 200, DCAPI2_OK, "", playing);
	w.m.sync();
	CHECK_CONTAINS(w.ask("/np me"), "It would say: NP: Remote Band - Remote Song (Remote Disc)");
	CHECK_CONTAINS(w.ask("/np status"), "listenbrainz: something is playing");
	w.tick(kT0 + 6, 20);
	CHECK_EQ(w.m.httpCalls.size(), size_t(1));                                                                  // not before the interval (30 s)
	w.tick(kT0 + 26, 12);                                                                                       // (30 s after the answer, which came at +5)
	CHECK_EQ(w.m.httpCalls.size(), size_t(2));
	// Not found: the answer is said, and the next look is later than usual.
	w.m.completeHttp(w.m.httpCalls[1].id, 404, DCAPI2_OK, "", "{\"code\":404}");
	w.m.sync();
	CHECK_CONTAINS(w.ask("/np status"), "that user was not found");
	w.tick(kT0 + 40, 50);
	CHECK_EQ(w.m.httpCalls.size(), size_t(2));
	w.tick(kT0 + 90, 10);                                                    // a minute after the 404 (which came at +37)
	CHECK_EQ(w.m.httpCalls.size(), size_t(3));
	w.m.completeHttp(w.m.httpCalls[2].id, 200, DCAPI2_OK, "", "{\"payload\":{\"count\":0,\"listens\":[],\"playing_now\":true}}");
	w.m.sync();
	CHECK_CONTAINS(w.ask("/np status"), "nothing is playing");
	CHECK_CONTAINS(w.ask("/np me"), "Nothing is playing");

	// Last.fm needs a name and a key; a key that is not one is not used.
	w.set("lastfm_user", "alice");
	w.tick(kT0 + 200, 3);
	const size_t before = w.m.httpCalls.size();
	w.set("lastfm_key", "not a key");
	w.tick(kT0 + 210, 3);
	CHECK_EQ(w.m.httpCalls.size(), before);
	const string key = "0123456789abcdef0123456789ABCDEF";
	w.set("lastfm_key", key);
	w.tick(kT0 + 220, 3);
	CHECK(w.m.httpCalls.size() > before);
	if(w.m.httpCalls.size() > before) {
		const auto& call = w.m.httpCalls.back();
		CHECK_CONTAINS(call.url, "https://ws.audioscrobbler.com/2.0/?method=user.getrecenttracks&user=alice&api_key=" + key + "&limit=1&format=json");
		const string now = "{\"recenttracks\":{\"track\":[{\"artist\":{\"#text\":\"Fm Band\"},\"name\":\"Fm Song\",\"@attr\":{\"nowplaying\":\"true\"}}]}}";
		w.m.completeHttp(call.id, 200, DCAPI2_OK, "", now);
		w.m.sync();
		CHECK_CONTAINS(w.ask("/np me"), "Fm Band - Fm Song");
	}
	for(const auto& l: w.m.systemLog) CHECK(l.find(key) == string::npos);        // the key is not written anywhere
	for(const auto& l: w.m.logLinesOf("Now Playing")) CHECK(l.find(key) == string::npos);
	for(const auto& s: w.m.sent) CHECK(s.text.find(key) == string::npos);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(a_web_request_on_its_way_when_the_plugin_stops_is_cancelled) {
	Rig r("cancel");
	auto& w = *r.w;
	w.m.setConfigRaw("sources", "listenbrainz", 's');
	w.m.setConfigRaw("listenbrainz_user", "bob", 's');
	w.startOk();
	w.tick(kT0, 1);
	CHECK_EQ(w.m.httpCalls.size(), size_t(1));
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
	// A request that is not answered for a minute and a half is given up, and asked again later.
	w.startOk();
	w.m.httpCalls.clear();
	w.tick(kT0 + 1000, 1);
	CHECK_EQ(w.m.httpCalls.size(), size_t(1));
	w.tick(kT0 + 1001, 85);
	CHECK_EQ(w.m.httpCalls.size(), size_t(1));
	w.tick(kT0 + 1100, 3);
	CHECK_EQ(w.m.httpCalls.size(), size_t(1));                             // given up, and not asked again at once
	w.tick(kT0 + 1103, 70);
	CHECK_EQ(w.m.httpCalls.size(), size_t(2));
	w.m.stop();
}

TEST(without_the_network_it_says_so_once) {
	auto o = options("now-playing", "now_playing", "nonet");
	o.deny.insert("http");
	W w(std::move(o));
	w.m.setConfigRaw("sources", "listenbrainz", 's');
	w.m.setConfigRaw("listenbrainz_user", "bob", 's');
	w.startOk();
	w.tick(kT0, 100);
	size_t warnings = 0;
	for(const auto& l: w.m.systemLog) if(l.find("network was not allowed") != string::npos) ++warnings;
	CHECK_EQ(warnings, size_t(1));
	CHECK_EQ(w.m.countStatus(DCAPI2_E_DENIED), size_t(1));               // asked once, not every second
	CHECK_CONTAINS(w.ask("/np me"), "Nothing is playing");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_menus_do_the_same_as_the_commands) {
	Rig r("menus", true, "Band - Song\n");
	auto& w = *r.w;
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np me").find("Band - Song") != string::npos; }));
	auto& bob = w.m.addUser(w.hub->id, "Bob", cid(2));
	CHECK(w.m.clickMenu(DCAPI2_MENU_HUB, "Now Playing: share here", w.hub->id));
	CHECK_EQ(w.lastOf("chat"), string("NP: Band - Song"));
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Now Playing: send to this user", w.hub->id, bob.id));
	CHECK_EQ(w.count("pm"), size_t(1));
	CHECK_EQ(w.m.sent.back().target, bob.id);
	const size_t before = w.m.sent.size();
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Now Playing: what plays now?", 0));
	CHECK_EQ(w.m.sent.size(), before);                                    // no hub to answer in: the answer is in the log
	CHECK(w.said("It would say: NP: Band - Song"));
	CHECK(w.m.clickMenu(DCAPI2_MENU_HUB, "Now Playing: announce every track here", w.hub->id));
	CHECK_CONTAINS(w.m.configText("state.auto"), "hub.example.org");
	CHECK(w.m.clickMenu(DCAPI2_MENU_HUB, "Now Playing: stop announcing here", w.hub->id));
	CHECK(w.m.configText("state.auto").find("hub.example.org") == string::npos);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(bad_arguments_and_things_that_are_gone) {
	Rig r("bad", true, "Band - Song\n");
	auto& w = *r.w;
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np me").find("Band - Song") != string::npos; }));
	CHECK_CONTAINS(w.ask("/np bogus"), "Usage: /np");
	CHECK_CONTAINS(w.ask("/np " + string(5000, 'x')), "Usage");
	CHECK_CONTAINS(w.ask(string("/np \xFF\xFE")), "Usage");
	CHECK_CONTAINS(w.ask("/np auto maybe"), "Usage");
	CHECK_CONTAINS(w.ask("/np help"), "/np sends what you play");
	CHECK_CONTAINS(w.ask("/np HISTORY"), "Nothing has been played");              // not case sensitive
	CHECK_EQ(w.count("chat"), size_t(0));
	// A hub that is gone: the answer goes to the log, and nothing is sent.
	w.m.runCommand("/np", 99999);
	CHECK_EQ(w.count("chat"), size_t(0));
	w.m.runCommand("/np auto on", 99999);
	CHECK(w.said("That hub is not known"));
	w.m.runCommand("/np auto on", 0);
	CHECK(w.said("in a hub window"));
	w.m.stop();
}

TEST(without_permissions_it_says_so_and_carries_on) {
	{
		auto o = options("now-playing", "now_playing", "nochat");
		o.deny.insert("chat.write");
		W w(std::move(o));
		w.startOk();
		CHECK(eventually([&] { return w.ask("/np me").find("Band - One") != string::npos || w.said("It would say"); }));
		w.m.runCommand("/np", w.hub->id);
		CHECK_EQ(w.count("chat"), size_t(0));
		CHECK(w.said("Nothing was sent to this chat: denied"));
		w.m.stop();
	}
	{
		auto o = options("now-playing", "now_playing", "nohubs");
		o.deny.insert("hub.read");
		W w(std::move(o));
		w.startOk();
		CHECK(eventually([&] { return w.ask("/np me").find("Band - One") != string::npos; }));
		CHECK_CONTAINS(w.ask("/np auto on"), "not known");
		w.tick(kT0, 10);
		CHECK_EQ(w.count("chat"), size_t(0));
		w.m.runCommand("/np", w.hub->id);                                       // sending to a chat needs no knowledge of hubs
		CHECK_EQ(w.count("chat"), size_t(1));
		w.m.stop();
	}
	{
		auto o = options("now-playing", "now_playing", "nomenu");
		o.deny.insert("ui.menu");
		o.deny.insert("ui.view");
		o.deny.insert("ui.notify");
		W w(std::move(o));
		w.startOk();
		w.set("notify", "1");
		w.m.emitUiReady();
		CHECK(eventually([&] { return w.ask("/np me").find("Band - One") != string::npos; }));
		w.tick(kT0, 10);
		CHECK_EQ(w.m.registeredMenus(), size_t(0));
		CHECK_EQ(w.m.openLogs(), size_t(0));
		CHECK(w.m.notices.empty());
		CHECK_CONTAINS(w.ask("/np history"), "Band - One");
		w.m.stop();
	}
}

TEST(in_the_daemon_there_are_no_menus_and_it_still_works) {
	Rig r("daemon", false, "Band - Song\n");
	auto& w = *r.w;
	w.startOk();
	CHECK_EQ(w.m.registeredMenus(), size_t(0));
	CHECK(eventually([&] { return w.ask("/np me").find("Band - Song") != string::npos; }));
	w.m.runCommand("/np", w.hub->id);
	CHECK_EQ(w.lastOf("chat"), string("NP: Band - Song"));
	w.m.runCommand("/np auto on", w.hub->id);
	w.tick(kT0, 6);
	CHECK_EQ(w.count("chat"), size_t(2));
	w.set("notify", "1");
	w.tick(kT0 + 6, 1);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(settings_that_cannot_be_right_are_refused) {
	Rig r("limits");
	auto& w = *r.w;
	w.startOk();
	struct { const char* key; const char* bad; } refused[] = {
		{ "interval", "0" }, { "interval", "31" }, { "auto_after", "2" }, { "auto_after", "121" }, { "auto_gap", "9" }, { "auto_gap", "3601" },
		{ "vlc_port", "0" }, { "vlc_port", "65536" }, { "mpd_port", "65536" }, { "mpd_port", "-1" }, { "scrobble_interval", "19" },
		{ "scrobble_interval", "601" }, { "browsers", "maybe" }, { "private", "2" },
	};
	for(const auto& s: refused) CHECK_EQ(w.m.userSetting(s.key, s.bad), DCAPI2_E_ARG);
	// What is allowed but meaningless is told, once, and the plugin goes on with what makes sense.
	w.m.systemLog.clear();
	w.set("sources", "winamp, nothing, mpris, vlc, vlc");
	CHECK(w.said("nothing is not a source"));
	w.set("file_pattern", "{nothing}");
	CHECK(w.said("file_pattern"));
	w.set("title_rules", "no equals sign; app.exe = no capture");
	CHECK(w.said("title rule"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_file_with_a_pattern_of_your_own) {
	Rig r("pattern", true, "Now playing: Song by Band\n");
	auto& w = *r.w;
	w.startOk();
	w.set("file_pattern", "Now playing: {title} by {artist}");
	CHECK(eventually([&] { return w.ask("/np me").find("NP: Band - Song") != string::npos; }));
	writeFile(w.file, "something else\n");
	w.repoll();
	CHECK(eventually([&] { return w.ask("/np status").find("the line does not fit the pattern") != string::npos; }));
	CHECK_CONTAINS(w.ask("/np me"), "Nothing is playing");
	// A file that is not a file is not read (a folder here; a pipe or a device on Linux could stall a reader that tried).
	w.set("file_path", w.dir.generic_string());
	CHECK(eventually([&] { return w.ask("/np status").find("not a file") != string::npos || w.ask("/np status").find("file: nothing") != string::npos; }));
	w.m.stop();
}

TEST(a_player_that_never_answers_does_not_hold_the_plugin) {
	Rig r("hang", true, "Band - Song\n");
	auto& w = *r.w;
	FakeServer mute([](SockT c) { FakeServer::read_until(c, "\r\n\r\n"); this_thread::sleep_for(Ms(1500)); }, 100000);
	w.m.setConfigRaw("sources", "vlc, file", 's');
	w.m.setConfigRaw("vlc_port", to_string(mute.port()), 'i');
	w.m.setConfigRaw("vlc_password", "x", 's');
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np me").find("Band - Song") != string::npos; }));      // the file is read all the same
	// While it waits for VLC the commands answer at once.
	const auto begin = chrono::steady_clock::now();
	for(int i = 0; i < 20; ++i) w.ask("/np me");
	CHECK(chrono::duration_cast<Ms>(chrono::steady_clock::now() - begin).count() < 1500);
	const auto stopping = chrono::steady_clock::now();
	w.m.stop();
	CHECK(chrono::duration_cast<Ms>(chrono::steady_clock::now() - stopping).count() < 3000);   // the host allows five seconds
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(mpd_is_asked_for_what_it_plays) {
	Rig r("mpd", true, "\n");
	auto& w = *r.w;
	FakeServer mpd([](SockT c) {
		FakeServer::send_text(c, "OK MPD 0.23.5\n");
		FakeServer::read_until(c, "command_list_end\n");
		FakeServer::send_text(c, "state: play\nelapsed: 61.5\nduration: 245.0\nbitrate: 320\nfile: a/b.flac\nArtist: MPD Band\nTitle: MPD Song\nAlbum: MPD Disc\nOK\n");
		FakeServer::read_until(c, "close\n");
	}, 100000);
	w.m.setConfigRaw("sources", "mpd", 's');
	w.m.setConfigRaw("mpd_port", to_string(mpd.port()), 'i');
	w.startOk();
	w.set("template", "{artist} - {title} ({album}) {elapsed}/{length} {bitrate} {percent} {player}");
	CHECK(eventually([&] { return w.ask("/np me").find("MPD Song") != string::npos; }));
	const string said = w.ask("/np me");
	CHECK_CONTAINS(said, "MPD Band - MPD Song (MPD Disc) 1:");
	CHECK_CONTAINS(said, "/4:05 320kbps 2");
	CHECK_CONTAINS(said, "MPD");
	w.m.stop();
}

TEST(several_threads_at_once) {
	Rig r("threads", true, "Band - Song\n");
	auto& w = *r.w;
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np me").find("Band - Song") != string::npos; }));
	atomic<bool> stop { false };
	thread ui([&] {
		for(int i = 0; !stop; ++i) {
			w.m.runCommand(i % 4 == 0 ? "/np" : i % 4 == 1 ? "/np me" : i % 4 == 2 ? "/np status" : "/np players", w.hub->id);
			w.m.userSetting("interval", i % 2 ? "1" : "2");
			w.m.userSetting("template", i % 3 ? "NP: {title}" : "{artist}: {title:5}");
			if(i % 7 == 0) w.m.runCommand("/np auto on", w.hub->id);
			if(i % 11 == 0) w.m.runCommand("/np auto off", w.hub->id);
			this_thread::sleep_for(Ms(2));
		}
	});
	for(int i = 0; i < 300; ++i) {
		if(i % 20 == 0) writeFile(w.file, "Band " + to_string(i) + " - Song " + to_string(i) + "\n");
		w.m.emitTimerSecond(kT0 + static_cast<uint64_t>(i) * 3);
		if(i % 50 == 0) this_thread::sleep_for(Ms(30));
	}
	w.m.sync();
	stop = true;
	ui.join();
	w.m.sync();
	for(const auto& s: w.m.sent) if(s.kind == "chat") CHECK(s.text.size() <= 400 && !s.text.empty());
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(it_can_be_stopped_and_started_again) {
	Rig r("again");
	auto& w = *r.w;
	for(int round = 0; round < 3; ++round) {
		w.startOk();
		w.m.emitUiReady();
		CHECK(eventually([&] { return w.ask("/np me").find("Band - One") != string::npos; }));
		w.tick(kT0 + round * 100, 7);
		const auto begin = chrono::steady_clock::now();
		w.m.stop();
		CHECK(chrono::duration_cast<Ms>(chrono::steady_clock::now() - begin).count() < 2000);
		CHECK_EQ(w.m.subscriptions(), size_t(0));
		CHECK_EQ(w.m.registeredCommands(), size_t(0));
		CHECK_EQ(w.m.registeredMenus(), size_t(0));
		CHECK_EQ(w.m.openLogs(), size_t(0));
	}
	CHECK_NO_MISTAKES(w.m);
	CHECK_STOPPED_CLEANLY(w.m);
}

#ifndef _WIN32
// Against pretend players on a real session bus (run_mpris_test.sh makes the bus and the players, and says where their files are).
TEST(players_on_the_session_bus_are_shown_on_linux) {
	const char* state = getenv("NP_TEST_MPRIS_STATE");
	const char* browser = getenv("NP_TEST_MPRIS_BROWSER_STATE");
	if(!state || !browser) { cerr << "  (skipped: tests/run_mpris_test.sh runs it, against pretend players on a private session bus)\n"; return; }
	Rig r("mpris", true, "\n");
	auto& w = *r.w;
	w.m.setConfigRaw("sources", "mpris", 's');
	writeFile(state, "{\"status\":\"Playing\",\"title\":\"Live Song\",\"artist\":[\"Live Band\"],\"album\":\"Live Disc\",\"length_us\":200000000,\"position_us\":5000000,\"identity\":\"Fake Player\"}");
	writeFile(browser, "{\"status\":\"Playing\",\"title\":\"A Video\",\"artist\":\"A Channel\",\"identity\":\"Mozilla Firefox\"}");
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np me").find("Live Band - Live Song") != string::npos; }));
	CHECK_CONTAINS(w.ask("/np me"), "(Live Disc)");
	CHECK_CONTAINS(w.ask("/np me"), "/3:20");                                                       // the length of 200 seconds
	CHECK(w.ask("/np me").find("A Video") == string::npos);                                         // a browser is not what you chose to share
	CHECK_CONTAINS(w.ask("/np players"), "Fake Player (mpris): playing");
	CHECK_CONTAINS(w.ask("/np players"), "Left out: firefox");
	w.m.runCommand("/np", w.hub->id);
	CHECK_CONTAINS(w.lastOf("chat"), "NP: Live Band - Live Song (Live Disc) [");
	// A browser is shown when the setting says so, and the player that is not playing yields to it.
	w.set("browsers", "1");
	writeFile(state, "{\"status\":\"Paused\",\"title\":\"Live Song\",\"artist\":[\"Live Band\"]}");
	w.repoll();
	CHECK(eventually([&] { return w.ask("/np me").find("A Channel - A Video") != string::npos; }));
	w.set("ignore_players", "firefox");
	CHECK(eventually([&] { return w.ask("/np me").find("(paused)") != string::npos; }));
	w.set("ignore_players", "");
	w.set("browsers", "0");
	// A player that stops answering costs the others nothing for long, and the plugin still stops at once.
	writeFile(state, "{\"hang\":true}");
	writeFile(browser, "{\"status\":\"Playing\",\"title\":\"Still Here\",\"artist\":\"B\"}");
	w.set("browsers", "1");
	CHECK(eventually([&] { return w.ask("/np me").find("B - Still Here") != string::npos; }, 8000));
	const auto begin = chrono::steady_clock::now();
	for(int i = 0; i < 20; ++i) w.ask("/np me");
	CHECK(chrono::duration_cast<Ms>(chrono::steady_clock::now() - begin).count() < 1500);
	const auto stopping = chrono::steady_clock::now();
	w.m.stop();
	CHECK(chrono::duration_cast<Ms>(chrono::steady_clock::now() - stopping).count() < 3000);
	CHECK_STOPPED_CLEANLY(w.m);
	// With the bus gone it says so, and does not stall.
	writeFile(state, "{}");
	::setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus", 1);
	w.m.userSetting("interval", "1");
	w.startOk();
	CHECK(eventually([&] { return w.ask("/np status").find("mpris: nothing") != string::npos; }));
	CHECK_CONTAINS(w.ask("/np me"), "Nothing is playing");
	w.m.stop();
}
#endif

TEST(everything_it_asks_for_is_used) {
	// The capabilities of the manifest, against the calls that the tests above made.
	const uint64_t unused = mock::listedCapabilities() & ~mock::usedCapabilities();
	CHECK_EQ(unused, uint64_t(0));
}

int main(int argc, char** argv) { return runTests(argc, argv); }

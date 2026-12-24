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

#include "testing.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <thread>

using std::string, std::to_string;
using std::vector;
using std::atomic, std::thread;
using std::find;
using std::cerr;
namespace chrono = std::chrono;
namespace this_thread = std::this_thread;

using namespace mock;

namespace {

const uint64_t kT0 = 1800000000;
const char* const kTab = "DCAPI2 Workbench";
const string kTth = "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ";
const size_t kBase = 7;           // the clock, settings, UI_READY (two: the plugin's and its tab's), people (three)

uint32_t sidOf(const char* four) { uint32_t s = 0; memcpy(&s, four, 4); return s; }

struct World {
	Mock m;
	uint64_t now = kT0;
	dcapi2_id adc = 0, nmdc = 0;
	dcapi2_id bob = 0, carol = 0, op = 0, me = 0, oldBob = 0;

	explicit World(Options o = options("workbench", "workbench")) : m(std::move(o)) {
		string error;
		if(!m.load(error)) { cerr << "load failed: " << error << "\n"; exit(3); }
		adc = m.addHub("adcs://hub.example:1511", "Example", "me").id;
		auto& old = m.addHub("dchub://old.example:411", "Old", "me");
		old.protocol = DCAPI2_PROTO_NMDC;
		nmdc = old.id;
		auto& b = m.addUser(adc, "bob", cid(1));
		b.sid = sidOf("AAAB");
		bob = b.id;
		auto& c = m.addUser(adc, "carol", cid(2));
		c.sid = sidOf("AAAC");
		carol = c.id;
		auto& o2 = m.addUser(adc, "oper", cid(3), DCAPI2_USERF_OP);
		o2.sid = sidOf("AAAD");
		op = o2.id;
		auto& self = m.addUser(adc, "me", cid(4), DCAPI2_USERF_SELF);
		self.sid = sidOf("AAAA");
		me = self.id;
		auto& ob = m.addUser(nmdc, "bob", cid(5));
		ob.protocol = DCAPI2_PROTO_NMDC;
		oldBob = ob.id;
	}
	void startOk(uint32_t uiFlags = 0) {
		const auto st = m.start();
		CHECK_EQ(st, DCAPI2_OK);
		m.emitUiReady(uiFlags);
		m.sync();
		tick();
	}
	void online(dcapi2_id user) { m.emitUserOnline(*m.user(user)); m.sync(); }
	void offline(dcapi2_id user) { m.emitUserOffline(*m.user(user)); m.sync(); }
	void set(const string& key, const string& value) { CHECK_EQ(m.userSetting(key, value), DCAPI2_OK); m.sync(); }
	void tick(unsigned n = 1) { for(unsigned i = 0; i < n; ++i) m.emitTimerSecond(++now); m.sync(); }
	/** Type a command in a window and give back what the plugin answered there. */
	string api(const string& args, dcapi2_id hub = 0, dcapi2_id user = 0) {
		const size_t before = m.sentOf("local").size();
		CHECK(m.runCommand("/api " + args, hub ? hub : adc, user));
		m.sync();
		const auto locals = m.sentOf("local");
		return locals.size() > before ? locals.back().text : string();
	}
	vector<string> tab() { m.sync(); return m.logLinesOf(kTab); }
	bool inTab(const string& part) {
		for(const auto& l: tab()) if(l.find(part) != string::npos) return true;
		return false;
	}
	size_t countTab(const string& part) {
		size_t n = 0;
		for(const auto& l: tab()) if(l.find(part) != string::npos) ++n;
		return n;
	}
	size_t subs() { return m.subscriptions(); }
};

Verdict hubIn(World& w, const string& line, dcapi2_id hub, int32_t protocol = DCAPI2_PROTO_ADC) {
	NetMsg n;
	n.event = DCAPI2_EV_NET_HUB_IN; n.channel = DCAPI2_NET_HUB; n.protocol = protocol; n.hub = hub; n.payload = line;
	return w.m.net(n);
}

Verdict peerIn(World& w, dcapi2_id peer, const string& line) {
	NetMsg n;
	n.event = DCAPI2_EV_NET_PEER_IN; n.channel = DCAPI2_NET_PEER; n.protocol = DCAPI2_PROTO_ADC; n.peer = peer; n.port = 412; n.ip = "203.0.113.5"; n.payload = line;
	const auto v = w.m.net(n);
	w.m.sync();
	return v;
}

/** What a stranger could put in a line, and what the host would refuse: nothing of it may reach the tab or the window. */
bool tidy(const string& text, bool lines = false) {
	for(const unsigned char c: text) if((c < 0x20 && !(lines && c == '\n')) || c == 0x7f) return false;
	return text.find("\xe2\x80\xae") == string::npos;
}

// ---- tests ----------------------------------------------------------------------------------------------------

TEST(describe_and_start) {
	World w;
	CHECK_EQ(w.m.describedName, string("DCAPI2 Workbench"));
	CHECK_EQ(w.m.describedUuid, w.m.manifestUuid);
	const uint64_t all = (DCAPI2_CAP_UI_NATIVE << 1) - 1;
	CHECK_EQ(w.m.manifestCaps(), all & ~uint64_t(DCAPI2_CAP_NET_TAP_CREDENTIALS));
	CHECK_EQ(w.m.description().capabilities, w.m.manifestCaps());
	w.startOk();
	CHECK_EQ(w.subs(), kBase);
	CHECK_EQ(w.m.commandNames().size(), size_t(1));
	CHECK(find(w.m.commandNames().begin(), w.m.commandNames().end(), "api") != w.m.commandNames().end());
	CHECK_EQ(w.m.registeredMenus(), size_t(2));
	CHECK_EQ(w.m.openLogs(), size_t(1));
	// It does nothing by itself: no line sent, nothing asked of the web, no call refused.
	CHECK(w.m.sent.empty());
	CHECK(w.m.httpCalls.empty());
	CHECK(w.m.statusLog.empty());
	w.tick(5);
	CHECK(w.m.sent.empty());
	CHECK(w.m.statusLog.empty());
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(help_and_what_is_not_a_verb) {
	World w;
	w.startOk();
	const auto help = w.api("");
	CHECK_CONTAINS(help, "/api watch");
	CHECK_CONTAINS(help, "/api selftest");
	CHECK_CONTAINS(help, "Events: chat.in chat.out");
	CHECK_EQ(w.api("help pause"), string("/api pause <on|off> <target>: queue_pause."));
	CHECK_EQ(w.api("HELP PAUSE"), string("/api pause <on|off> <target>: queue_pause."));
	CHECK_EQ(w.api("frobnicate"), string("No verb \"frobnicate\". /api help lists them."));
	CHECK_EQ(w.api("hub"), string("Usage: /api hub <hub>"));
	CHECK(w.inTab("> /api frobnicate"));
	// echo_local off: the answers are in the tab only.
	w.set("echo_local", "0");
	CHECK_EQ(w.api("hub"), string());
	CHECK(w.inTab("Usage: /api hub <hub>"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(info_and_caps) {
	World w;
	w.startOk(DCAPI2_UIF_WIN32);
	const auto info = w.api("info");
	CHECK_CONTAINS(info, "Host: NoxDC++ (mock) 0.0 on pe-x64, locale en, DCAPI2 2.0 (this plugin was built with 2.0).");
	CHECK_CONTAINS(info, "An interface, ready; native: win32.");
	CHECK_CONTAINS(info, "Extensions: dcapi2.ui offered, dcapi2.ui.win32 not offered.");
	CHECK_CONTAINS(info, "0 watches, 0 interceptors");
	const auto caps = w.api("caps");
	for(const char* c: { "chat.read: granted", "chat.write: granted", "chat.intercept: granted", "net.tap: granted", "net.intercept: granted",
		"net.udp.send: granted", "hub.read: granted", "hub.control: granted", "queue.read: granted", "queue.write: granted", "http: granted",
		"core.stats: granted", "ui.menu: granted", "ui.view: granted", "ui.notify: granted" }) CHECK_CONTAINS(caps, c);
	CHECK_CONTAINS(caps, "net.tap.credentials: not asked for");
	CHECK_CONTAINS(caps, "ui.native: no dcapi2.ui.win32 table");
	CHECK_EQ(w.subs(), kBase);                                       // the probes gave back what they took
	w.m.stop();

	Options o = options("workbench", "workbench", "denied");
	o.deny = { "chat.read", "http", "ui.notify" };
	o.win32 = true;
	World d(o);
	d.startOk(DCAPI2_UIF_WIN32);
	const auto some = d.api("caps");
	CHECK_CONTAINS(some, "chat.read: not granted");
	CHECK_CONTAINS(some, "http: not granted");
	CHECK_CONTAINS(some, "ui.notify: not granted");
	CHECK_CONTAINS(some, "chat.write: granted");
	CHECK_CONTAINS(some, "ui.native: granted");
	CHECK_CONTAINS(d.api("info"), "dcapi2.ui.win32 offered");
	d.m.stop();
}

TEST(running_ext_and_log) {
	Options o = options("workbench", "workbench");
	o.runningPlugins = { "{82b33619-6d66-49b1-a63c-0b0b6f8b3384}" };
	World w(o);
	w.startOk();
	CHECK_EQ(w.api("running {82B33619-6D66-49B1-A63C-0B0B6F8B3384}"), string("{82B33619-6D66-49B1-A63C-0B0B6F8B3384} is running."));
	CHECK_EQ(w.api("running {00000000-0000-4000-8000-000000000000}"), string("{00000000-0000-4000-8000-000000000000} is not running."));
	CHECK_EQ(w.api("running nonsense"), string("plugin_running: E_ARG (invalid argument)"));
	CHECK_CONTAINS(w.api("ext dcapi2.ui"), "extension(\"dcapi2.ui\", 1): offered,");
	CHECK_CONTAINS(w.api("ext dcapi2.ui 2"), "not offered (NULL)");
	CHECK_CONTAINS(w.api("ext dcapi2.ui.win32"), "not offered");
	CHECK_CONTAINS(w.api("ext whatever"), "not offered");
	CHECK_EQ(w.api("ext dcapi2.ui x"), string("The version is a number."));
	CHECK_CONTAINS(w.api("log warning something odd"), "Given to log");
	CHECK(!w.m.systemLog.empty() && w.m.systemLog.back() == "something odd");
	CHECK_EQ(w.api("log loud x"), string("Usage: /api log <debug|info|warning|error> <text>"));
	w.m.stop();
}

TEST(watching_events) {
	World w;
	w.startOk();
	CHECK_CONTAINS(w.api("watch"), "Nothing is watched.");
	CHECK_EQ(w.api("watch chat.in"), string("Watching chat.in for 10 minutes; what comes is written to the DCAPI2 Workbench tab."));
	CHECK_EQ(w.subs(), kBase + 1);
	w.m.chat(DCAPI2_EV_CHAT_IN, w.adc, w.bob, "bob", "hello there");
	w.m.sync();
	CHECK(w.inTab("chat.in hub " + to_string(w.adc) + " user " + to_string(w.bob) + " <bob> hello there"));
	CHECK_CONTAINS(w.api("watch"), "chat.in (1 events, 10m 0s left)");
	CHECK_CONTAINS(w.api("watch chat"), "Watching chat.out");
	CHECK_CONTAINS(w.api("watch chat"), "Watched already: chat.in, chat.out.");
	CHECK_EQ(w.api("watch nonsense").substr(0, 45), string("\"nonsense\" names no event that can be watched"));
	CHECK_EQ(w.api("watch chat.decorate").substr(0, 50), string("\"chat.decorate\" names no event that can be watched"));
	CHECK_EQ(w.subs(), kBase + 2);
	CHECK_EQ(w.api("watch off chat.out"), string("Stopped watching: chat.out (OK)."));
	CHECK_EQ(w.api("watch off chat.out"), string("Nothing of that is watched."));
	CHECK_EQ(w.api("watch off"), string("Stopped watching: chat.in (OK)."));
	CHECK_EQ(w.subs(), kBase);
	// Protocol lines, as many bytes of them as the payload setting says.
	w.set("payload", "16");
	w.api("watch net.hub.in");
	hubIn(w, "BINF AAAB NIbob DEsomething\\sa\\slittle\\slong", w.adc);
	w.m.sync();
	CHECK(w.inTab("net.hub.in hub " + to_string(w.adc) + " adc 10.0.0.1:411, 16 bytes of 44: BINF AAAB NIbob"));
	// A line with credentials is redacted by the host: this plugin does not ask to see them.
	hubIn(w, "HPAS secret", w.adc);
	w.m.sync();
	CHECK(!w.inTab("secret"));
	// The state events come at once.
	w.api("watch ui.ready");
	CHECK(w.inTab("ui.ready (no native extension)"));
	// A watch ends by itself.
	w.api("watch off");
	w.set("watch_minutes", "1");
	w.api("watch timer.minute");
	w.tick(59);
	CHECK_EQ(w.subs(), kBase + 1);
	w.tick(2);
	CHECK_EQ(w.subs(), kBase);
	CHECK(w.inTab("The watch of timer.minute ended (0 events)."));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(lines_past_the_rate_are_counted) {
	World w;
	w.startOk();
	w.set("lines_per_second", "3");
	w.api("watch user");
	for(int i = 0; i < 10; ++i) { w.m.emitUserOnline(*w.m.user(w.bob)); }
	w.m.sync();
	CHECK_EQ(w.countTab("user.online user"), size_t(3));
	w.tick();
	CHECK(w.inTab("7 lines were not written"));
	w.m.stop();
}

TEST(intercepting_events) {
	World w;
	w.startOk();
	CHECK_CONTAINS(w.api("intercept"), "Nothing is intercepted.");
	CHECK_EQ(w.api("intercept chat.in consume"),
		string("Intercepting chat.in: consume, for 2 minutes. /api intercept off, or the Plugins menu, ends it."));
	CHECK_EQ(w.subs(), kBase + 1);
	CHECK_EQ(w.m.chat(DCAPI2_EV_CHAT_IN, w.adc, w.bob, "bob", "spam").answer, DCAPI2_CONSUME);
	w.tick();
	CHECK(w.inTab("intercepted chat.in hub " + to_string(w.adc) + " user " + to_string(w.bob) + " <bob> spam -> consume"));
	CHECK_CONTAINS(w.api("intercept"), "chat.in consume (1 events,");
	// Replacing what you send.
	w.api("intercept chat.out replace [censored]");
	const auto out = w.m.chat(DCAPI2_EV_CHAT_OUT, w.adc, 0, "me", "my password is hunter2");
	CHECK_EQ(out.answer, DCAPI2_REPLACE);
	CHECK_EQ(out.text, string("[censored]"));
	// Marking what is shown.
	w.api("intercept chat.decorate mark");
	const auto d = w.m.decorate(w.adc, w.bob, "bob", "look here");
	CHECK_EQ(Mock::render("look here", d.ops), string("<b><c:c0392b>look here</b></c>"));     // bold, then the colour
	// A protocol line.
	w.api("intercept net.hub.in replace BINF AAAB NIsomebody");
	const auto line = hubIn(w, "BINF AAAB NIbob", w.adc);
	CHECK_EQ(line.answer, DCAPI2_REPLACE);
	CHECK_EQ(line.bytes, string("BINF AAAB NIsomebody"));
	// Pass: seen and let through.
	w.api("intercept pm.in pass");
	CHECK_EQ(w.m.chat(DCAPI2_EV_PM_IN, w.adc, w.bob, "bob", "psst").answer, DCAPI2_PASS);
	w.tick();
	CHECK(w.inTab("<bob> psst -> pass"));
	// What would not work is refused before anything is asked of the host.
	CHECK_CONTAINS(w.api("intercept chat.in mark"), "mark is for chat.decorate");
	CHECK_CONTAINS(w.api("intercept chat.decorate consume"), "chat.decorate only styles");
	CHECK_CONTAINS(w.api("intercept net.hub.out replace a|b"), "A protocol line is one line");
	CHECK_CONTAINS(w.api("intercept chat.in replace"), "replace needs the text");
	CHECK_CONTAINS(w.api("intercept chat.in replace " + string(5000, 'x')), "too long");
	CHECK_CONTAINS(w.api("intercept chat.in replace a\x01" "b"), "not something the host takes");
	CHECK_CONTAINS(w.api("intercept timer.second pass"), "names no event that can be intercepted");
	CHECK_CONTAINS(w.api("intercept chat.in frob"), "Usage:");
	// Another rule for the same event takes the place of the first.
	CHECK_EQ(w.subs(), kBase + 5);
	w.api("intercept chat.in pass");
	CHECK_EQ(w.subs(), kBase + 5);
	CHECK_EQ(w.m.chat(DCAPI2_EV_CHAT_IN, w.adc, w.bob, "bob", "fine now").answer, DCAPI2_PASS);
	CHECK_EQ(w.api("intercept off chat.out"), string("Stopped intercepting: chat.out (OK)."));
	CHECK_EQ(w.m.chat(DCAPI2_EV_CHAT_OUT, w.adc, 0, "me", "free").answer, DCAPI2_PASS);
	// They end by themselves, sooner than watches.
	w.set("intercept_minutes", "1");
	w.api("intercept net.udp pass");
	w.tick(130);
	CHECK_EQ(w.subs(), kBase);
	CHECK(w.inTab("Intercepting net.udp.in ended"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_menu_ends_every_watch_and_interceptor) {
	World w;
	w.startOk();
	w.api("watch all");
	w.api("intercept chat.out consume");
	CHECK_EQ(w.subs(), kBase + 22 + 1);
	CHECK_EQ(w.m.chat(DCAPI2_EV_CHAT_OUT, w.adc, 0, "me", "/api intercept off").answer, DCAPI2_CONSUME);
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Workbench: stop watching and intercepting"));
	w.m.sync();
	CHECK_EQ(w.subs(), kBase);
	CHECK(w.inTab("Every watch and interceptor ended (23)."));
	CHECK_EQ(w.m.chat(DCAPI2_EV_CHAT_OUT, w.adc, 0, "me", "free").answer, DCAPI2_PASS);
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Workbench: stop watching and intercepting"));
	CHECK(w.inTab("Nothing was watched or intercepted."));
	w.m.stop();
}

TEST(test_commands) {
	World w;
	w.startOk();
	CHECK_CONTAINS(w.api("cmd"), "No test commands.");
	CHECK_EQ(w.api("cmd add Probe"), string("register_command: ok. Type /probe with anything after it."));
	CHECK(w.m.runCommand("/probe hello  there", w.adc));
	w.m.sync();
	CHECK(w.inTab("/probe was typed: hub " + to_string(w.adc) + ", user 0, name \"probe\", arguments \"hello  there\"."));
	CHECK_EQ(w.api("cmd"), string("Test commands: /probe."));
	CHECK_EQ(w.api("cmd add probe"), string("/probe is registered already."));
	CHECK_EQ(w.api("cmd add api"), string("register_command(\"api\"): E_EXISTS (exists)"));
	CHECK_EQ(w.api("cmd add Bad!"), string("register_command(\"Bad!\"): E_ARG (invalid argument)"));
	CHECK_EQ(w.api("cmd add " + string(40, 'a')), string("A command's name is at most 32 characters."));
	for(const char* n: { "p2", "p3", "p4" }) CHECK_CONTAINS(w.api(string("cmd add ") + n), "ok");
	CHECK_EQ(w.api("cmd add p5"), string("At most 4 test commands."));
	CHECK_EQ(w.api("cmd remove PROBE"), string("unregister_command: ok"));
	CHECK(!w.m.runCommand("/probe again", w.adc));
	CHECK_EQ(w.api("cmd remove probe"), string("No test command /probe."));
	CHECK_EQ(w.m.commandNames().size(), size_t(4));
	w.m.stop();
	CHECK_EQ(w.m.registeredCommands(), size_t(0));
}

TEST(settings) {
	World w;
	w.startOk();
	CHECK_EQ(w.api("cfg set test string hello  world"), string("cfg_set_str: ok"));
	CHECK_EQ(w.api("cfg get test"), string("test = \"hello  world\" (string, 12 bytes)"));
	CHECK_EQ(w.api("cfg set n int -42"), string("cfg_set_i64: ok"));
	CHECK_EQ(w.api("cfg get n"), string("n = -42 (int)"));
	CHECK_EQ(w.api("cfg set b bool on"), string("cfg_set_bool: ok"));
	CHECK_EQ(w.api("cfg get b"), string("b = true (bool)"));
	CHECK_EQ(w.api("cfg set e string"), string("cfg_set_str: ok"));
	CHECK_EQ(w.api("cfg get e"), string("e = \"\" (string, 0 bytes)"));
	CHECK_EQ(w.api("cfg remove test"), string("cfg_remove: ok"));
	CHECK_EQ(w.api("cfg get test"), string("cfg_get_str: E_NOTFOUND (not found)"));
	CHECK_EQ(w.api("cfg remove test"), string("cfg_remove: E_NOTFOUND (not found)"));
	CHECK_EQ(w.api("cfg set payload string x"), string("cfg_set_str: E_TYPE (wrong type)"));
	CHECK_EQ(w.api("cfg set payload int 1"), string("cfg_set_i64: E_ARG (invalid argument)"));
	CHECK_EQ(w.api("cfg get Bad!Key"), string("cfg_get_str: E_ARG (invalid argument)"));
	CHECK_EQ(w.api("cfg set n int many"), string("Not a whole number."));
	CHECK_EQ(w.api("cfg set b bool maybe"), string("A bool is on or off (1, 0, true, false)."));
	CHECK_EQ(w.api("cfg set b float 1"), string("Usage: /api cfg get <key> | set <key> <string|int|bool> <value> | remove <key>"));
	// A setting changed this way is a setting changed: the plugin follows it.
	CHECK_EQ(w.api("cfg set echo_local bool off"), string("cfg_set_bool: ok"));
	w.m.emitConfigChanged("echo_local");
	w.m.sync();
	CHECK_EQ(w.api("info"), string());
	w.m.stop();
}

TEST(hubs_and_users) {
	World w;
	w.startOk();
	const auto hubs = w.api("hubs");
	CHECK_CONTAINS(hubs, "hub_list: 2 hubs");
	CHECK_CONTAINS(hubs, "hub " + to_string(w.adc) + " \"Example\" adcs://hub.example:1511, you are \"me\"");
	CHECK_CONTAINS(hubs, "\"Old\" dchub://old.example:411");
	CHECK_CONTAINS(w.api("hub ."), "\"Example\"");
	CHECK_CONTAINS(w.api("hub ADCS://hub.example:1511"), "\"Example\"");
	CHECK_CONTAINS(w.api("hub " + to_string(w.nmdc)), "\"Old\"");
	CHECK_EQ(w.api("hub adc://nowhere.example"), string("hub_find: E_NOTFOUND (not found)"));
	CHECK_EQ(w.api("hub 999999"), string("hub 999999: hub_info: E_STALE (stale id)"));
	CHECK_CONTAINS(w.api("hub bob"), "is not a hub");
	// @nick needs the plugin to have seen the user come online.
	CHECK_CONTAINS(w.api("user @bob"), "Nobody called bob was seen");
	w.online(w.bob);
	w.online(w.oldBob);
	CHECK_CONTAINS(w.api("user @BOB"), "user " + to_string(w.bob) + " <bob> on hub " + to_string(w.adc) + ", cid " + cid(1) + ", sid AAAB");
	CHECK_CONTAINS(w.api("user @bob", w.nmdc), "user " + to_string(w.oldBob) + " <bob>");      // this hub's first
	CHECK_CONTAINS(w.api("user " + cid(1)), "<bob>");
	CHECK_CONTAINS(w.api("user " + to_string(w.carol)), "<carol>");
	CHECK_CONTAINS(w.api("user ."), "There is no user here");
	CHECK_CONTAINS(w.api("user .", w.adc, w.bob), "<bob>");
	const auto users = w.api("users");
	CHECK_CONTAINS(users, "2 users seen coming online:");
	CHECK_CONTAINS(w.api("users ."), "1 user seen coming online:");
	w.offline(w.bob);
	CHECK_CONTAINS(w.api("users ."), "Nobody was seen coming online on that hub.");
	// A hub that goes forgets its people.
	w.m.emitHubOffline(*w.m.hub(w.nmdc));
	w.m.sync();
	CHECK_CONTAINS(w.api("users"), "Nobody was seen");
	w.m.stop();
}

TEST(sending) {
	World w;
	w.startOk();
	w.online(w.bob);
	CHECK_EQ(w.api("say . hello  everyone"), string("chat_send: ok"));
	CHECK_EQ(w.m.sentOf("chat").back().text, string("hello  everyone"));
	CHECK_EQ(w.api("me . waves"), string("chat_send: ok"));
	CHECK_EQ(w.m.sentOf("chat").back().flags, DCAPI2_CHAT_FLAG_THIRD_PERSON);
	CHECK_EQ(w.api("raw . BMSG AAAA hi"), string("hub_send_raw: ok"));
	CHECK_EQ(w.m.sentOf("raw").back().text, string("BMSG AAAA hi"));
	CHECK_EQ(w.api("emulate " + to_string(w.nmdc) + " <Hub> welcome"), string("hub_emulate: ok"));
	CHECK_EQ(w.api("local status a status line"), string("chat_local: ok"));
	const auto locals = w.m.sentOf("local");
	CHECK(locals.size() >= 2 && locals[locals.size() - 2].localKind == DCAPI2_LOCAL_STATUS && locals[locals.size() - 2].text == "a status line");
	CHECK_EQ(w.api("pm @bob psst"), string("pm_send: ok"));
	CHECK_EQ(w.m.sentOf("pm").back().target, w.bob);
	CHECK_EQ(w.api("connect adcs://other.example:1511"), string("hub_connect: ok. The hub window opens, and the hub comes with hub.online (watch hub to see it)."));
	CHECK_EQ(w.api("connect ftp://other.example"), string("hub_connect: E_ARG (invalid argument)"));
	CHECK_EQ(w.api("close " + to_string(w.nmdc)), string("hub_close: ok"));
	CHECK_EQ(w.api("udp 203.0.113.7 514 hello"), string("udp_send: ok"));
	CHECK_EQ(w.m.sentOf("udp").back().text, string("203.0.113.7 514 hello"));
	CHECK_EQ(w.api("udp 192.168.1.5 514 hello"), string("udp_send: E_ARG (invalid argument)"));
	CHECK_EQ(w.api("udp 203.0.113.7 0 hello"), string("Usage: /api udp <ip> <port> <text>"));
	CHECK_EQ(w.api("raw . a\nb"), string("hub_send_raw: E_ARG (invalid argument)"));     // one line only
	CHECK_EQ(w.api("say 999 hi"), string("chat_send: E_STALE (stale id)"));
	CHECK_CONTAINS(w.api("say"), "Usage:");
	w.m.stop();
}

TEST(connections) {
	World w;
	w.startOk();
	CHECK_CONTAINS(w.api("peers"), "No connections seen.");
	const auto& p = w.m.addPeer(w.bob);
	const dcapi2_id peer = p.id;
	w.api("watch net.peer");
	peerIn(w, peer, "CINF IDxyz");
	CHECK(w.inTab("net.peer.in peer " + to_string(peer) + " adc 203.0.113.5:412"));
	const auto peers = w.api("peers");
	CHECK_CONTAINS(peers, "peer " + to_string(peer) + ", user " + to_string(w.bob));
	CHECK_CONTAINS(w.api("peer " + to_string(peer)), "203.0.113.5:412");
	CHECK_EQ(w.api("peersend " + to_string(peer) + " CSTA 000 hello"), string("peer_send: ok"));
	CHECK_EQ(w.api("peersend " + to_string(peer) + " not a command"), string("peer_send: E_ARG (invalid argument)"));
	CHECK_EQ(w.api("peerclose " + to_string(peer) + " graceless"), string("peer_close: ok"));
	CHECK_EQ(w.m.sentOf("peerclose").back().text, string("graceless"));
	CHECK_EQ(w.api("peer 123456"), string("peer 123456: peer_info: E_STALE (stale id)"));
	CHECK_EQ(w.api("peer x"), string("Usage: /api peer <id>"));
	w.m.stop();
}

TEST(the_queue) {
	World w;
	w.startOk();
	QueueItem q;
	q.target = "C:/Downloads/film one.mkv";
	q.tth = kTth;
	q.size = 2048;
	q.downloaded = 1024;
	w.m.addQueueItem(q);
	CHECK_EQ(w.api("queue C:/Downloads/film one.mkv"),
		string("queue_info: \"C:/Downloads/film one.mkv\", 2.00 KiB, 1.00 KiB done, priority 3, 1 source, tth " + kTth));
	CHECK_EQ(w.api("queue film one.mkv").substr(0, 11), string("queue_info:"));         // relative to the download folder
	CHECK_EQ(w.api("queue nothing.bin"), string("queue_info: E_NOTFOUND (not found)"));
	CHECK_EQ(w.api("priority 5 C:/Downloads/film one.mkv"), string("queue_set_priority: ok"));
	CHECK_EQ(w.api("priority 9 C:/Downloads/film one.mkv"), string("Usage: /api priority <0-5> <target>"));
	CHECK_EQ(w.api("pause on C:/Downloads/film one.mkv"), string("queue_pause: ok; the item is paused."));
	CHECK_EQ(w.api("pause off C:/Downloads/film one.mkv"), string("queue_pause: ok; the item is not paused."));
	CHECK_EQ(w.api("remove C:/Downloads/film one.mkv"), string("queue_remove: ok"));
	CHECK_EQ(w.api("add " + kTth + " 100 Workbench/a file.bin"), string("queue_add_file: ok"));
	CHECK_EQ(w.api("add " + kTth + " 100 ../escape.bin"), string("queue_add_file: E_ARG (invalid argument)"));
	CHECK_EQ(w.api("add NOTATTH 100 x.bin"), string("queue_add_file: E_ARG (invalid argument)"));
	CHECK_EQ(w.api("add " + kTth + " lots x.bin"), string("Usage: /api add <tth> <size> <target>"));
	w.online(w.bob);
	CHECK_EQ(w.api("addlist @bob"), string("queue_add_list: ok"));
	CHECK(find(w.m.queueOps.begin(), w.m.queueOps.end(), "list " + to_string(w.bob)) != w.m.queueOps.end());
	w.m.stop();
}

TEST(statistics) {
	World w;
	w.startOk();
	w.m.stats.s.uptime_s = 3725;
	w.m.stats.s.share_bytes = 1024ull * 1024 * 1024;
	w.m.stats.s.share_files = 12345;
	w.m.stats.s.hubs = 2;
	w.m.stats.s.upload_slots_total = 5;
	w.m.stats.s.upload_slots_used = 1;
	const auto s = w.api("stats");
	CHECK_CONTAINS(s, "core_stats: up 1h 2m; sharing 1.00 GiB in 12,345 files");
	CHECK_CONTAINS(s, "2 hubs (0 as operator)");
	CHECK_CONTAINS(s, "slots 1 of 5");
	w.m.stop();
}

TEST(the_web) {
	World w;
	w.startOk();
	CHECK_CONTAINS(w.api("get"), "No requests are running.");
	const auto asked = w.api("get https://example.com/data.txt");
	CHECK_CONTAINS(asked, "http_get: ok, request ");
	CHECK_EQ(w.m.httpCalls.size(), size_t(1));
	const auto first = w.m.httpCalls.back();
	CHECK_EQ(first.maxBytes, uint64_t(4u << 20));
	CHECK_CONTAINS(w.api("get"), "Running: " + to_string(first.id) + " https://example.com/data.txt.");
	w.m.completeHttp(first.id, 200, DCAPI2_OK, "", "hello\x01world");
	w.m.sync();
	CHECK(w.inTab("Request " + to_string(first.id) + " (https://example.com/data.txt): HTTP 200, 11 B: hello world"));
	CHECK_CONTAINS(w.m.sentOf("local").back().text, "HTTP 200");                    // in the window it was asked from
	// Binary, saved, canceled, refused.
	w.api("get https://www.example.com/blob");
	w.m.completeHttp(w.m.httpCalls.back().id, 200, DCAPI2_OK, "", string("\x00\x01\x02", 3));
	w.m.sync();
	CHECK(w.inTab("HTTP 200, 3 B: 00 01 02"));
	CHECK_CONTAINS(w.api("get https://example.com/x file saved.txt"), "ok");
	CHECK_EQ(w.m.httpCalls.back().savePath, string("saved.txt"));
	w.m.completeHttp(w.m.httpCalls.back().id, 200, DCAPI2_OK, "", "body");
	w.m.sync();
	CHECK(w.inTab("saved as saved.txt in the data folder"));
	w.api("get https://example.com/slow");
	const auto slow = w.m.httpCalls.back().id;
	w.api("cancel " + to_string(slow));
	CHECK(w.inTab("http_cancel: ok (its answer comes with an error)"));
	CHECK(w.inTab("Request " + to_string(slow) + " (https://example.com/slow): E_STATE"));
	CHECK_EQ(w.api("cancel 424242"), string("http_cancel: E_STALE (stale id)"));
	CHECK_EQ(w.api("get https://elsewhere.example/"), string("http_get: E_DENIED (denied (capability missing))"));
	CHECK_EQ(w.api("get http://example.com/"), string("http_get: E_ARG (invalid argument)"));
	CHECK_CONTAINS(w.api("get https://example.com/ file ../x"), "A file name in the data folder");
	CHECK_EQ(w.api("get https://example.com/ save x"), string("Usage: /api get [<url> [file <name>]]"));
	for(int i = 0; i < 4; ++i) w.api("get https://example.com/" + to_string(i));
	CHECK_CONTAINS(w.api("get https://example.com/5"), "At most 4 requests at once");
	// Stopped with requests running: they end without a call, and nothing of the plugin is left to call.
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(the_interface) {
	World w;
	w.startOk();
	CHECK_EQ(w.api("notify something happened"), string("notify: ok"));
	CHECK_EQ(w.m.lastNotification(), string("something happened"));
	CHECK_EQ(w.api("sound"), string("play_sound: ok"));
	CHECK_EQ(w.m.sounds.back(), string("chime.wav"));
	CHECK_EQ(w.api("sound ../x.wav"), string("play_sound: E_ARG (invalid argument)"));
	CHECK_EQ(w.api("sound none.wav"), string("play_sound: E_NOTFOUND (not found)"));
	// Menu items that say when they are clicked.
	CHECK_CONTAINS(w.api("menu add user Probe this user"), "menu_add: ok, item ");
	CHECK(find(w.m.menuLabels(DCAPI2_MENU_USER).begin(), w.m.menuLabels(DCAPI2_MENU_USER).end(), "Probe this user") != w.m.menuLabels(DCAPI2_MENU_USER).end());
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Probe this user", w.adc, w.bob));
	w.m.sync();
	CHECK(w.inTab("The menu item \"Probe this user\" was clicked: item "));
	CHECK(w.inTab("user " + to_string(w.bob) + " <bob> on hub " + to_string(w.adc)));
	CHECK_EQ(w.api("menu add user Probe this user"), string("There is an item with that label already."));
	CHECK_EQ(w.api("menu add sidebar x"), string("Usage: /api menu [add <plugins|hub|user> <label>|remove <label>]"));
	CHECK_EQ(w.api("menu"), string("Test menu items: \"Probe this user\"."));
	CHECK_EQ(w.api("menu remove Probe this user"), string("menu_remove: ok"));
	CHECK(!w.m.clickMenu(DCAPI2_MENU_USER, "Probe this user", w.adc, w.bob));
	CHECK_EQ(w.api("menu remove Probe this user"), string("No test menu item \"Probe this user\"."));
	CHECK_EQ(w.m.registeredMenus(), size_t(2));
	// Tabs of its own.
	CHECK_EQ(w.api("tab open Scratch"), string("log_open: ok; it is tab 1."));
	CHECK_EQ(w.m.openLogs(), size_t(2));
	CHECK_EQ(w.api("tab write 1 warning careful  now"), string("log_append: ok"));
	CHECK_EQ(w.m.logLinesOf("Scratch").back(), string("Warning: careful  now"));
	CHECK_EQ(w.api("tab write 1 plain words"), string("log_append: ok"));
	CHECK_EQ(w.api("tab write 2 x"), string("No tab 2."));
	CHECK_EQ(w.api("tab write 1"), string("Usage: /api tab [open <title>|write <n> [info|warning|error] <text>|close <n>]"));
	CHECK_EQ(w.api("tab close 1"), string("log_close: ok"));
	CHECK_EQ(w.m.openLogs(), size_t(1));
	CHECK_EQ(w.api("tab close 1"), string("No tab 1."));
	w.m.stop();
}

TEST(the_windows_extension) {
	{
		World w;
		w.startOk();
		CHECK_CONTAINS(w.api("native"), "dcapi2.ui.win32: not offered");
		w.m.stop();
	}
	Options o = options("workbench", "workbench", "win32");
	o.win32 = true;
	World w(o);
	w.startOk(DCAPI2_UIF_WIN32);
	const auto n = w.api("native");
	CHECK_CONTAINS(n, "UI_READY: win32 (flags 1).");
	CHECK_CONTAINS(n, "main_window: a handle");
#ifdef _WIN32
	CHECK_CONTAINS(n, "(IsWindow: not a window)");          // the mock's handle is a made-up number: checked, not used
#endif
	CHECK_CONTAINS(n, "post: ok");
	w.m.drainUi();
	CHECK(w.inTab("A call given to post() ran on the interface thread."));
	CHECK_EQ(w.m.postedRuns.load(), size_t(1));
	w.m.stop();
}

TEST(the_self_test_passes) {
	World w;
	w.startOk();
	w.tick();
	const auto out = w.api("selftest");
	CHECK_CONTAINS(out, " 0 failed");
	if(out.find(" 0 failed") == string::npos) for(const auto& l: w.tab()) if(l.find("FAIL") != string::npos) cerr << "  " << l << "\n";
	CHECK(w.countTab("self-test: pass") >= 80);
	CHECK(!w.m.hasConfig("wb.selftest"));                     // nothing left behind
	CHECK_EQ(w.subs(), kBase);
	CHECK_EQ(w.m.commandNames().size(), size_t(1));
	CHECK_EQ(w.m.registeredMenus(), size_t(2));
	CHECK_EQ(w.m.openLogs(), size_t(1));
	CHECK(w.m.sent.size() == w.m.sentOf("local").size());     // nothing was sent: only the answer was written
	CHECK(w.m.httpCalls.empty());
	CHECK(w.m.notices.empty());
	// From the menu too (the answer goes to the tab: there is no window).
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Workbench: run the self-test"));
	w.m.sync();
	CHECK_EQ(w.countTab("Self-test: "), size_t(2));
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(the_self_test_on_windows_in_the_daemon_and_without_grants) {
	{
		Options o = options("workbench", "workbench", "win");
		o.win32 = true;
		World w(o);
		w.startOk(DCAPI2_UIF_WIN32);
		const auto out = w.api("selftest");
		CHECK_CONTAINS(out, " 0 failed");
		w.m.drainUi();
		CHECK(w.inTab("A call given to post() ran on the interface thread."));
		w.m.stop();
	}
	{
		Options o = options("workbench", "workbench", "daemon");
		o.ui = false;
		World w(o);
		w.startOk();
		CHECK_EQ(w.m.registeredMenus(), size_t(0));
		const auto out = w.api("selftest");
		CHECK_CONTAINS(out, " 0 failed");
		CHECK_CONTAINS(w.api("caps"), "ui.menu, ui.view, ui.notify: no dcapi2.ui table");
		CHECK_CONTAINS(w.api("tab open x"), "log_open: E_UNSUPPORTED");
		CHECK_CONTAINS(w.api("info"), "No interface (the daemon).");
		w.m.stop();
	}
	{
		Options o = options("workbench", "workbench", "bare");
		o.deny = { "chat.read", "chat.write", "chat.intercept", "net.tap", "net.intercept", "net.udp.send", "hub.read", "hub.control",
			"queue.read", "queue.write", "http", "core.stats", "ui.menu", "ui.view", "ui.notify", "ui.native" };
		World w(o);
		w.startOk();
		CHECK_EQ(w.m.commandNames().size(), size_t(1));          // a command needs no capability
		CHECK_EQ(w.m.openLogs(), size_t(0));
		// No tab and no window: the answers go to the system log.
		auto logged = [&w](const string& part) {
			for(const auto& l: w.m.systemLog) if(l.find(part) != string::npos) return true;
			return false;
		};
		w.api("selftest");
		CHECK(logged(" 0 failed"));
		CHECK(logged("Self-test: "));
		w.api("caps");
		CHECK(logged("hub.read: not granted"));
		CHECK(logged("ui.menu, ui.view, ui.notify: no dcapi2.ui table"));
		w.api("watch chat.in");
		CHECK(logged("observe refused: chat.in (E_DENIED)."));
		w.m.stop();
	}
}

TEST(hostile_text_is_made_safe) {
	World w;
	w.startOk();
	w.api("watch chat pm net.hub user");
	auto& evil = w.m.addUser(w.adc, "\xe2\x80\xae" "evil\x1b[2J", cid(9));
	w.online(evil.id);
	w.m.chat(DCAPI2_EV_CHAT_IN, w.adc, evil.id, evil.nick, "a\x01" "b\xff\xfe" "c\xe2\x80\xae" "d" + string(100000, 'z'));
	hubIn(w, string("BMSG AAAB \x07\x08\x1b\xc0\x80", 15), w.adc);
	w.m.sync();
	for(const auto& l: w.tab()) CHECK(tidy(l));
	// What is typed is never trusted either.
	for(const string& line: { string("user @\xe2\x80\xae" "x\x01"), string("hub \xff\xfe"), string("cfg get ") + string(300, 'k'), string("watch ") + string(5000, 'w'),
		string("ext ") + string(100, 'e'), string("get https://example.com/") + string(3000, 'u'), string("tab open ") + string(200, 't'),
		string("menu add plugins ") + string(100, 'm'), string("running ") + string(100, 'r'), string("queue ") + string(2000, 'q'),
		string("udp 1.2.3.4 99999 x"), string("priority 99999999999999999999 x"), string("peer 0x"), string("cancel -1") }) {
		w.api(line);
	}
	for(const auto& s: w.m.sentOf("local")) CHECK(tidy(s.text, true));
	for(const auto& l: w.tab()) CHECK(tidy(l));
	w.m.stop();
}

TEST(it_holds_up_under_threads) {
	World w;
	w.startOk();
	w.online(w.bob);
	w.set("lines_per_second", "400");
	atomic<bool> done { false };
	vector<thread> threads;
	// Events from "socket threads", interceptors running on them, while the interface thread changes what is watched and intercepted.
	// (Nothing here waits for the dispatcher to be idle: with events coming all the time it never is.)
	for(int t = 0; t < 3; ++t) {
		threads.emplace_back([&, t] {
			int i = 0;
			while(!done) {
				w.m.chat(DCAPI2_EV_CHAT_IN, w.adc, w.bob, "bob", "line " + to_string(t) + " " + to_string(i++));
				hubIn(w, "BINF AAAB NIbob", w.adc);
				w.m.decorate(w.adc, w.bob, "bob", "decorated");
				if(i % 64 == 0) this_thread::sleep_for(chrono::milliseconds(1));
			}
		});
	}
	threads.emplace_back([&] {
		uint64_t now = kT0 + 10;
		while(!done) { w.m.emitTimerSecond(++now); this_thread::sleep_for(chrono::milliseconds(2)); }
	});
	auto type = [&w](const string& args) { w.m.runCommand("/api " + args, w.adc); };
	for(int round = 0; round < 150; ++round) {
		type("watch chat net.hub");
		type("intercept chat.in pass");
		type("intercept net.hub.in replace BINF AAAB NIx");
		type("intercept chat.decorate mark");
		if(round % 3 == 0) type("watch off");
		if(round % 4 == 0) type("intercept off");
		if(round % 25 == 0) type("selftest");
		if(round % 10 == 0) w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Workbench: stop watching and intercepting");
	}
	done = true;
	for(auto& t: threads) t.join();
	w.m.sync();
	w.api("watch off");
	w.api("intercept off");
	CHECK_EQ(w.subs(), kBase);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(it_can_be_stopped_with_everything_open_and_started_again) {
	Options o = options("workbench", "workbench", "restart");
	o.win32 = true;
	World w(o);
	w.m.enforceNotifyLimit = false;
	for(int round = 0; round < 3; ++round) {
		w.startOk(DCAPI2_UIF_WIN32);
		w.api("watch all");
		w.api("intercept chat.in consume");
		w.api("cmd add probe");
		w.api("menu add hub Probe");
		w.api("tab open Scratch");
		w.api("get https://example.com/pending");
		w.api("native");
		// An interceptor running on another thread while the plugin stops.
		atomic<bool> done { false };
		thread events([&] { while(!done) w.m.chat(DCAPI2_EV_CHAT_IN, w.adc, w.bob, "bob", "x"); });
		this_thread::sleep_for(chrono::milliseconds(20));
		w.m.stop();
		done = true;
		events.join();
		CHECK_STOPPED_CLEANLY(w.m);
		CHECK_EQ(w.subs(), size_t(0));
		CHECK_EQ(w.m.registeredCommands(), size_t(0));
		CHECK_EQ(w.m.registeredMenus(), size_t(0));
		CHECK_EQ(w.m.openLogs(), size_t(0));
		w.m.drainUi();
		w.m.clearOutput();
	}
}

} // namespace

int main(int argc, char** argv) { return runTests(argc, argv); }

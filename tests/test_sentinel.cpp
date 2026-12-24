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
using std::vector, std::pair;
using std::atomic, std::thread;
using std::find;
using std::cerr;
namespace chrono = std::chrono;
namespace this_thread = std::this_thread;

using namespace mock;

namespace {

const uint64_t kT0 = 1800000000;
const char* const kTab = "Hub Sentinel";
const string kTth = "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ";

uint32_t sidOf(const char* four) { uint32_t s = 0; memcpy(&s, four, 4); return s; }

struct World {
	Mock m;
	uint64_t now = kT0;
	dcapi2_id adc = 0, nmdc = 0;
	dcapi2_id bob = 0, carol = 0, op = 0, me = 0, oldBob = 0;

	explicit World(Options o = options("hub-sentinel", "hub_sentinel")) : m(std::move(o)) {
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
		tick();                               // the plugin's clock is the host's from here
	}
	void online(dcapi2_id user) { m.emitUserOnline(*m.user(user)); m.sync(); }
	void offline(dcapi2_id user) { m.emitUserOffline(*m.user(user)); m.sync(); }
	void everyoneOnline() { for(const auto id: { bob, carol, op, me, oldBob }) online(id); }
	void set(const string& key, const string& value) { CHECK_EQ(m.userSetting(key, value), DCAPI2_OK); m.sync(); }
	void tick(unsigned n = 1) { for(unsigned i = 0; i < n; ++i) m.emitTimerSecond(++now); m.sync(); }
	void minute(unsigned n = 1) { for(unsigned i = 0; i < n; ++i) { now += 60; m.emitTimerMinute(now); m.emitTimerSecond(now); } m.sync(); }
	void command(const string& line, dcapi2_id hub = 0) { CHECK(m.runCommand(line, hub)); m.sync(); }
	// A line from somebody: what the interceptors answered, once the observers (on the dispatcher) have seen it too.
	Verdict chat(int32_t event, dcapi2_id user, const string& text, dcapi2_id hub = 0) {
		const auto* u = m.user(user);
		return m.chat(event, hub ? hub : u->hub, user, u->nick, text);
	}
	int32_t in(dcapi2_id user, const string& text, dcapi2_id hub = 0) { const auto v = chat(DCAPI2_EV_CHAT_IN, user, text, hub); m.sync(); return v.answer; }
	int32_t pm(dcapi2_id user, const string& text) { const auto v = chat(DCAPI2_EV_PM_IN, user, text); m.sync(); return v.answer; }

	vector<string> tab() { m.sync(); return m.logLinesOf(kTab); }
	vector<string> locals(dcapi2_id hub) { vector<string> out; for(const auto& s: m.sentOf("local")) if(s.target == hub) out.push_back(s.text); return out; }
	string lastLocal(dcapi2_id hub) { const auto l = locals(hub); return l.empty() ? string() : l.back(); }
	size_t count(const string& part) {
		size_t n = 0;
		for(const auto& l: tab()) if(l.find(part) != string::npos) ++n;
		for(const auto& l: m.systemLog) if(l.find(part) != string::npos) ++n;
		for(const auto& s: m.sentOf("local")) if(s.text.find(part) != string::npos) ++n;
		return n;
	}
	bool said(const string& part) { return count(part) > 0; }
	size_t subs() { return m.subscriptions(); }
	string lastOp() { m.sync(); return m.queueOps.empty() ? string() : m.queueOps.back(); }
};

// The tab (UI_READY), your nicks (2), five interceptors, chat seen, people and hubs (4), the queue (3), UDP, the clock (2), settings,
// UI_READY.
const size_t kBase = 21;

void hubLine(World& w, const string& line, dcapi2_id hub, int32_t protocol, int32_t* answer = nullptr) {
	NetMsg n;
	n.event = DCAPI2_EV_NET_HUB_IN; n.channel = DCAPI2_NET_HUB; n.protocol = protocol; n.hub = hub; n.payload = line;
	const auto v = w.m.net(n);
	if(answer) *answer = v.answer;
}

void peerLine(World& w, dcapi2_id peer, const string& line, int32_t protocol = DCAPI2_PROTO_ADC) {
	NetMsg n;
	n.event = DCAPI2_EV_NET_PEER_IN; n.channel = DCAPI2_NET_PEER; n.protocol = protocol; n.peer = peer; n.port = 412; n.ip = "203.0.113.5"; n.payload = line;
	w.m.net(n);
	w.m.sync();
}

/** Give the plugin a block list, as the web would. */
void blocklist(World& w, const string& body) {
	w.set("blocklist_url", "https://raw.githubusercontent.com/example/lists/main/block.txt");
	CHECK(!w.m.httpCalls.empty());
	if(w.m.httpCalls.empty()) return;
	const auto& call = w.m.httpCalls.back();
	CHECK_EQ(call.url, string("https://raw.githubusercontent.com/example/lists/main/block.txt"));
	CHECK_EQ(call.maxBytes, uint64_t(256 * 1024));
	w.m.completeHttp(call.id, 200, DCAPI2_OK, "", body);
	w.m.sync();
}

} // namespace

TEST(describe_and_start) {
	World w;
	CHECK_EQ(w.m.describedName, string("Hub Sentinel"));
	CHECK_EQ(w.m.describedUuid, w.m.manifestUuid);
	CHECK_EQ(w.m.describedVersion, w.m.manifestVersion);
	CHECK_EQ(w.m.granted(), w.m.manifestCaps());
	// Every capability there is, but the one that would show passwords.
	const uint64_t all = (DCAPI2_CAP_UI_NATIVE << 1) - 1;
	CHECK_EQ(w.m.manifestCaps(), all & ~uint64_t(DCAPI2_CAP_NET_TAP_CREDENTIALS));
	CHECK((w.m.granted() & DCAPI2_CAP_NET_TAP_CREDENTIALS) == 0);
	w.startOk();
	CHECK_EQ(w.subs(), kBase);
	CHECK_EQ(w.m.commandNames().size(), size_t(1));
	CHECK_EQ(w.m.registeredMenus(), size_t(8));
	CHECK_EQ(w.m.menuLabels(DCAPI2_MENU_USER).size(), size_t(4));
	CHECK_EQ(w.m.openLogs(), size_t(1));
	CHECK(w.m.httpCalls.empty());                 // no block list is set
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_EQ(w.subs(), size_t(0));
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(a_flood_is_dropped_and_told_once_a_tick) {
	World w;
	w.startOk();
	w.everyoneOnline();
	for(int i = 0; i < 6; ++i) CHECK_EQ(w.in(w.bob, "message " + to_string(i)), DCAPI2_PASS);
	for(int i = 6; i < 20; ++i) CHECK_EQ(w.in(w.bob, "message " + to_string(i)), DCAPI2_CONSUME);
	CHECK_EQ(w.in(w.carol, "hello"), DCAPI2_PASS);              // somebody else is not touched
	CHECK(!w.said("Dropped"));
	w.tick();
	CHECK(w.said("Dropped 14 messages from bob on Example (flood); /sentinel release 14 shows it."));
	CHECK_EQ(w.count("Dropped"), size_t(1));
	w.tick();
	CHECK_EQ(w.count("Dropped"), size_t(1));                      // a quiet second says nothing
	// Repeats.
	for(int i = 0; i < 3; ++i) CHECK_EQ(w.in(w.carol, "buy"), DCAPI2_PASS);       // three times in a row is allowed
	CHECK_EQ(w.in(w.carol, "buy"), DCAPI2_CONSUME);                              // the fourth is not
	w.tick();
	CHECK(w.said("from carol on Example (repeated)"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(operators_bots_the_hub_and_you_are_left_alone) {
	World w;
	w.startOk();
	w.everyoneOnline();
	for(int i = 0; i < 30; ++i) CHECK_EQ(w.in(w.op, "op says " + to_string(i)), DCAPI2_PASS);
	for(int i = 0; i < 30; ++i) CHECK_EQ(w.m.chat(DCAPI2_EV_CHAT_IN, w.adc, 0, "", "hub notice " + to_string(i)).answer, DCAPI2_PASS);
	for(int i = 0; i < 30; ++i) CHECK_EQ(w.m.chat(DCAPI2_EV_CHAT_IN, w.adc, w.me, "me", "echo of mine").answer, DCAPI2_PASS);
	auto& bot = w.m.addUser(w.adc, "HubBot", cid(10), DCAPI2_USERF_BOT);
	const dcapi2_id botId = bot.id;
	w.online(botId);
	for(int i = 0; i < 30; ++i) CHECK_EQ(w.in(botId, "bot " + to_string(i)), DCAPI2_PASS);
	// An operator who was online before Sentinel started: not known at first, asked about on the next tick.
	auto& late = w.m.addUser(w.adc, "lateop", cid(11), DCAPI2_USERF_OP);
	const dcapi2_id lateId = late.id;
	CHECK_EQ(w.in(lateId, "first"), DCAPI2_PASS);
	w.tick();
	for(int i = 0; i < 30; ++i) CHECK_EQ(w.in(lateId, "later " + to_string(i)), DCAPI2_PASS);
	// Unless that is turned off.
	w.set("exempt_ops", "0");
	int dropped = 0;
	for(int i = 0; i < 10; ++i) if(w.in(w.op, "again " + to_string(i)) == DCAPI2_CONSUME) ++dropped;
	CHECK_EQ(dropped, 4);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(blocked_words_unless_chat_filter_runs) {
	{
		World w;
		w.startOk();
		w.everyoneOnline();
		w.set("blocked_words", "casino; =free");
		CHECK_EQ(w.in(w.bob, "visit my CASINO now"), DCAPI2_CONSUME);
		CHECK_EQ(w.in(w.bob, "freedom"), DCAPI2_PASS);                // whole word only
		CHECK_EQ(w.in(w.bob, "it is free!"), DCAPI2_CONSUME);
		CHECK_EQ(w.pm(w.carol, "casino in private"), DCAPI2_CONSUME);
		w.set("flood_pm", "0");
		CHECK_EQ(w.pm(w.carol, "casino in private"), DCAPI2_PASS);
		w.command("/sentinel test cheap casino", w.adc);
		CHECK_EQ(w.lastLocal(w.adc), string("It would be dropped: it contains \"casino\"."));
		w.command("/sentinel test hello", w.adc);
		CHECK_EQ(w.lastLocal(w.adc), string("It would not be dropped for its words."));
		w.tick();
		CHECK(w.said("from bob on Example (a blocked word)"));
		CHECK(w.said("from carol on Example (a blocked word, private)"));
		CHECK_NO_MISTAKES(w.m);
		w.m.stop();
	}
	{
		auto o = options("hub-sentinel", "hub_sentinel", "cf");
		o.runningPlugins = { "{82B33619-6D66-49B1-A63C-0B0B6F8B3384}" };
		World w(std::move(o));
		w.startOk();
		w.everyoneOnline();
		w.set("blocked_words", "casino");
		CHECK_EQ(w.in(w.bob, "visit my casino"), DCAPI2_PASS);        // Chat Filter's job
		w.command("/sentinel test casino", w.adc);
		CHECK_EQ(w.lastLocal(w.adc), string("Chat Filter is running and filters words, so Sentinel does not."));
		w.command("/sentinel status", w.adc);
		CHECK_CONTAINS(w.lastLocal(w.adc), "Chat Filter is running and filters words.");
		CHECK_NO_MISTAKES(w.m);
		w.m.stop();
	}
}

TEST(quarantine_and_release_on_adc) {
	World w;
	w.startOk();
	w.everyoneOnline();
	w.set("blocked_words", "spam");
	CHECK_EQ(w.in(w.bob, "some spam here"), DCAPI2_CONSUME);
	CHECK_EQ(w.in(w.carol, "more spam"), DCAPI2_CONSUME);
	CHECK_EQ(w.m.chat(DCAPI2_EV_CHAT_IN, w.adc, w.bob, "bob", "waves spam", DCAPI2_CHATF_THIRD_PERSON).answer, DCAPI2_CONSUME);
	w.command("/sentinel quarantine", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("In quarantine (3), the latest last:\n  1. <bob> some spam here   [a blocked word]\n  2. <carol> more spam   [a blocked word]\n"
		"  3. <bob> waves spam   [a blocked word]\n/sentinel release <number> shows one in the chat."));
	w.command("/sentinel release 1", w.adc);
	auto emulated = w.m.sentOf("emulate");
	CHECK_EQ(emulated.size(), size_t(1));
	if(!emulated.empty()) {
		CHECK_EQ(emulated[0].target, w.adc);
		CHECK_EQ(emulated[0].text, string("BMSG AAAB some\\sspam\\shere"));
	}
	// The latest, with the menu; a /me message stays one.
	CHECK(w.m.clickMenu(DCAPI2_MENU_HUB, "Hub Sentinel: show the last dropped message", w.adc));
	w.m.sync();
	emulated = w.m.sentOf("emulate");
	CHECK(emulated.size() == 2 && emulated[1].text == "BMSG AAAB waves\\sspam ME1");
	// The sender has left: it cannot be shown as theirs, and stays.
	w.offline(w.carol);
	w.m.removeUser(w.carol);
	w.command("/sentinel release 2", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("carol is not online any more, so the message cannot be shown as theirs."));
	w.command("/sentinel quarantine", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "2. <carol> more spam");
	w.command("/sentinel release 9", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("There is no message 9 in the quarantine of this hub."));
	w.command("/sentinel release x", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Give the number the quarantine shows: /sentinel release 12"));
	w.command("/sentinel release");                  // not in a hub window
	CHECK(w.said("Release a message from a hub window."));
	// When the hub goes, so does its quarantine.
	w.m.emitHubOffline(*w.m.hub(w.adc));
	w.m.sync();
	w.command("/sentinel quarantine", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Nothing of this hub is in quarantine."));
	// Private messages are never kept.
	w.m.emitHubOnline(*w.m.hub(w.adc));
	w.m.sync();
	CHECK_EQ(w.pm(w.bob, "spam in private"), DCAPI2_CONSUME);
	w.command("/sentinel quarantine", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Nothing of this hub is in quarantine."));
	w.set("quarantine", "0");
	CHECK_EQ(w.in(w.bob, "spam again"), DCAPI2_CONSUME);
	w.command("/sentinel quarantine", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Nothing of this hub is in quarantine."));
	// The one call that failed: asking about carol, who had left (the host's answer for that is E_STALE; there is no way to know first).
	// (E_NOTFOUND: settings never stored, read at the start.)
	vector<pair<string, int32_t>> failed;
	for(const auto& c: w.m.statusLog) if(c.status != DCAPI2_E_NOTFOUND) failed.emplace_back(c.fn, c.status);
	CHECK_EQ(failed.size(), size_t(1));
	CHECK(!failed.empty() && failed[0].first == "user_info" && failed[0].second == DCAPI2_E_STALE);
	w.m.stop();
}

TEST(release_on_nmdc_is_plain_ascii_only) {
	World w;
	w.startOk();
	w.everyoneOnline();
	w.set("blocked_words", "spam");
	CHECK_EQ(w.in(w.oldBob, "spam & $5 | deal"), DCAPI2_CONSUME);
	CHECK_EQ(w.in(w.oldBob, "spam caf\xc3\xa9"), DCAPI2_CONSUME);
	w.command("/sentinel release", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("On an NMDC hub only a message in plain ASCII from a plain ASCII nick can be shown again (the hub's character set is not known)."));
	w.command("/sentinel release 1", w.nmdc);
	const auto emulated = w.m.sentOf("emulate");
	CHECK(emulated.size() == 1 && emulated[0].text == "<bob> spam &amp; &#36;5 &#124; deal" && emulated[0].target == w.nmdc);
	w.command("/sentinel quarantine", w.nmdc);
	CHECK_CONTAINS(w.lastLocal(w.nmdc), "2. <bob> spam caf\xc3\xa9");       // kept
	// A hub that is not connected refuses (E_STATE), and the message stays.
	w.m.setHubFlags(w.nmdc, 0);
	w.command("/sentinel release 2", w.nmdc);
	w.m.setHubFlags(w.nmdc, DCAPI2_HUBF_CONNECTED);
	w.command("/sentinel quarantine", w.nmdc);
	CHECK_CONTAINS(w.lastLocal(w.nmdc), "2. <bob>");
	w.m.stop();
}

TEST(the_send_guard_and_aliases) {
	World w;
	w.startOk();
	w.set("guard_words", "hunter2; 555-0100");
	w.set("aliases", "brb=be right back; sig=-- sent by Sentinel");
	auto out = [&](const string& text, int32_t event = DCAPI2_EV_CHAT_OUT) { return w.m.chat(event, w.adc, event == DCAPI2_EV_PM_OUT ? w.bob : 0, event == DCAPI2_EV_PM_OUT ? "bob" : "me", text); };
	CHECK_EQ(out("my password is hunter2").answer, DCAPI2_CONSUME);
	w.tick();
	CHECK_EQ(w.lastLocal(w.adc), string("[Hub Sentinel] Hub Sentinel stopped a message: it contains guarded word number 1. Send it again within 30 seconds to send it anyway."));
	CHECK(!w.said("hunter2"));
	CHECK_EQ(out("my password is hunter2").answer, DCAPI2_PASS);           // the second time it goes
	CHECK_EQ(out("my password is hunter2").answer, DCAPI2_CONSUME);        // and then it is guarded again
	CHECK_EQ(out("call 555-0100").answer, DCAPI2_CONSUME);
	CHECK_EQ(out("hunter2 in private", DCAPI2_EV_PM_OUT).answer, DCAPI2_PASS);   // public chat only
	// Aliases, public and private.
	auto v = out("ok ;;brb");
	CHECK(v.answer == DCAPI2_REPLACE && v.text == "ok be right back");
	v = out(";;BRB ;;sig", DCAPI2_EV_PM_OUT);
	CHECK(v.answer == DCAPI2_REPLACE && v.text == "be right back -- sent by Sentinel");
	CHECK_EQ(out("no ;;alias here").answer, DCAPI2_PASS);
	// An alias that makes a guarded word is guarded.
	w.set("aliases", "pw=my secret is hunter2");
	CHECK_EQ(out(";;pw").answer, DCAPI2_CONSUME);
	CHECK_EQ(out(";;pw").text, string("my secret is hunter2"));
	w.command("/sentinel status", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "4 messages stopped by the send guard and 3 with aliases");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(watched_nicks_are_marked) {
	World w;
	w.startOk();
	w.command("/sentinel watch bob", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Watching bob."));
	auto v = w.m.decorate(w.adc, w.carol, "carol", "hi bob, BOB and bobby");
	CHECK_EQ(Mock::render("hi bob, BOB and bobby", v.ops), string("hi <b><c:e67e22>bob</b></c>, <b><c:e67e22>BOB</b></c> and bobby"));
	w.set("highlight_color", "purple");
	v = w.m.decorate(w.adc, w.carol, "carol", "bob");
	CHECK_EQ(Mock::render("bob", v.ops), string("<b><c:8e44ad>bob</b></c>"));
	// Not more than 16 in a line.
	string many;
	for(int i = 0; i < 40; ++i) many += "bob ";
	v = w.m.decorate(w.adc, 0, "", many);
	CHECK_EQ(v.ops.size(), size_t(32));
	w.set("highlight", "0");
	v = w.m.decorate(w.adc, w.carol, "carol", "bob");
	CHECK(v.ops.empty());
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(watched_people_coming_online_notify_sound_and_flash) {
	auto o = options("hub-sentinel", "hub_sentinel", "win");
	o.win32 = true;
	World w(std::move(o));
	w.startOk(DCAPI2_UIF_WIN32);
	w.command("/sentinel watch bob", w.adc);
	w.command("/sentinel watch Carol", w.adc);
	w.command("/sentinel watch carol", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("carol is watched already."));
	w.online(w.bob);
	w.tick();
	CHECK(w.said("bob came online on Example."));
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK(!w.m.notices.empty() && w.m.notices[0].title == "Hub Sentinel" && w.m.notices[0].text == "bob came online on Example.");
	CHECK(w.m.sounds.size() == 1 && w.m.sounds[0] == "alert.wav");
	w.m.drainUi();
	CHECK_EQ(w.m.postedRuns.load(), size_t(1));            // the taskbar flash, on the interface thread
	// Again within ten seconds: told, but the button is not flashed again.
	w.online(w.carol);
	w.tick();
	w.m.drainUi();
	CHECK_EQ(w.m.postedRuns.load(), size_t(1));
	CHECK_EQ(w.m.notices.size(), size_t(2));
	CHECK_EQ(w.m.sounds.size(), size_t(2));
	w.tick(10);
	w.offline(w.carol);
	w.online(w.carol);
	w.tick();
	w.m.drainUi();
	CHECK_EQ(w.m.postedRuns.load(), size_t(2));
	// The host allows five notifications and sounds in ten seconds (of real time, which this test does not wait for): two alerts
	// of two each have used four, so the third is written to the tab but not shown, and the plugin did not ask for it.
	CHECK_EQ(w.count("carol came online on Example."), size_t(2));
	CHECK_EQ(w.m.notices.size(), size_t(2));
	CHECK_EQ(w.m.countStatus(DCAPI2_E_LIMIT), size_t(0));
	// Leaving is remembered, and so is the last thing said (when, not what); of somebody not watched, neither.
	CHECK_EQ(w.in(w.bob, "hello all"), DCAPI2_PASS);
	CHECK_EQ(w.in(w.op, "hello too"), DCAPI2_PASS);
	w.offline(w.bob);
	w.tick();
	CHECK(w.said("bob left Example."));
	w.command("/sentinel seen BOB", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("bob was last seen 2027-01-15T08:00:14Z (1s ago). Last said something in chat 2027-01-15T08:00:14Z (1s ago)."));
	w.command("/sentinel seen oper", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "No time is known for oper");
	w.command("/sentinel watch oper", w.adc);
	CHECK_EQ(w.in(w.op, "now watched"), DCAPI2_PASS);
	w.command("/sentinel seen oper", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("oper last said something in chat 2027-01-15T08:00:15Z (0s ago)."));
	w.command("/sentinel unwatch oper", w.adc);
	w.command("/sentinel seen nobody", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "No time is known for nobody");
	// Somebody not watched: nothing.
	w.online(w.op);
	w.tick();
	CHECK(!w.said("oper came online"));
	// Quiet.
	w.set("notify_watched", "0");
	w.tick(11);
	w.offline(w.bob);
	w.online(w.bob);
	w.tick();
	w.m.drainUi();
	CHECK_EQ(w.m.notices.size(), size_t(2));
	CHECK_EQ(w.m.sounds.size(), size_t(2));
	CHECK_EQ(w.m.postedRuns.load(), size_t(2));
	CHECK_EQ(w.count("bob came online on Example."), size_t(2));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(no_flash_without_the_windows_interface) {
	World w;                                     // (the interface does not offer dcapi2.ui.win32)
	w.startOk();
	w.command("/sentinel watch bob", w.adc);
	w.online(w.bob);
	w.tick();
	w.m.drainUi();
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.postedRuns.load() + w.m.postedDropped.load(), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_watch_list_is_kept_and_menus_change_it) {
	World w;
	w.startOk();
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Hub Sentinel: watch", w.adc, w.bob));
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Hub Sentinel: watch", w.adc, w.carol));
	w.m.sync();
	CHECK_EQ(w.m.configText("state.watch"), string("bob\ncarol"));
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Hub Sentinel: stop watching", w.adc, w.bob));
	w.m.sync();
	CHECK_EQ(w.m.configText("state.watch"), string("carol"));
	w.offline(w.carol);
	w.minute();
	CHECK_CONTAINS(w.m.configText("state.seen"), "carol\t");
	w.m.stop();
	w.startOk();
	w.command("/sentinel watched", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Watched: carol."));
	w.command("/sentinel seen carol", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "carol was last seen 2027-01-15T08:00:01Z");
	// What is stored is read with care.
	w.m.stop();
	w.m.setConfigRaw("state.watch", "a\nb\x01" "c\n\n" + string(100, 'x') + "\nd", 's');
	w.m.setConfigRaw("state.seen", "a\tnotanumber\nd\t-5\nd\t1700000000\n\t5\n", 's');
	w.startOk();
	w.command("/sentinel watched", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Watched: a, d."));
	w.command("/sentinel seen d", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "d was last seen 2023-11-14T22:13:20Z");
	w.command("/sentinel seen a", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "No time is known for a");
	for(int i = 0; i < 120; ++i) w.m.runCommand("/sentinel watch n" + to_string(i), w.adc);
	w.m.sync();
	CHECK_EQ(w.lastLocal(w.adc), string("The watch list is full (100)."));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_protocol_guard) {
	World w;
	w.startOk();
	w.everyoneOnline();
	int32_t answer = 0;
	for(int i = 0; i < 5; ++i) { hubLine(w, "BSCH AAAB ANfoo TOx", w.adc, DCAPI2_PROTO_ADC, &answer); CHECK_EQ(answer, DCAPI2_PASS); }
	CHECK_EQ(w.subs(), kBase);                                     // off: no interceptor at all
	w.set("search_limit", "2");
	CHECK_EQ(w.subs(), kBase + 1);
	int passed = 0, dropped = 0;
	for(int i = 0; i < 5; ++i) { hubLine(w, "FSCH AAAB +TCP4 ANfoo", w.adc, DCAPI2_PROTO_ADC, &answer); (answer == DCAPI2_PASS ? passed : dropped)++; }
	CHECK(passed >= 2 && passed <= 4 && passed + dropped == 5);    // two a second (and the test may cross into the next second)
	for(int i = 0; i < 5; ++i) { hubLine(w, "$Search Hub:x F?T?0?1?foo", w.nmdc, DCAPI2_PROTO_NMDC, &answer); }
	CHECK_EQ(answer, DCAPI2_CONSUME);
	hubLine(w, "BINF AAAB NIbob", w.adc, DCAPI2_PROTO_ADC, &answer);
	CHECK_EQ(answer, DCAPI2_PASS);
	hubLine(w, "BSCHX not a search", w.adc, DCAPI2_PROTO_ADC, &answer);
	CHECK_EQ(answer, DCAPI2_PASS);
	// Redirects.
	hubLine(w, "$ForceMove evil.example", w.nmdc, DCAPI2_PROTO_NMDC, &answer);
	CHECK_EQ(answer, DCAPI2_PASS);
	w.set("block_redirects", "1");
	CHECK_EQ(w.subs(), kBase + 1);
	hubLine(w, "$ForceMove evil.example", w.nmdc, DCAPI2_PROTO_NMDC, &answer);
	CHECK_EQ(answer, DCAPI2_CONSUME);
	hubLine(w, "IQUI AAAA RDadcs://evil.example MSgo", w.adc, DCAPI2_PROTO_ADC, &answer);   // our own session: refused
	CHECK_EQ(answer, DCAPI2_CONSUME);
	hubLine(w, "IQUI AAAB RDadcs://evil.example", w.adc, DCAPI2_PROTO_ADC, &answer);        // somebody else is sent away: not ours to stop
	CHECK_EQ(answer, DCAPI2_PASS);
	hubLine(w, "IQUI AAAA MSbanned", w.adc, DCAPI2_PROTO_ADC, &answer);                     // told to go, nowhere to go to
	CHECK_EQ(answer, DCAPI2_PASS);
	hubLine(w, "IQUI AAAAB RDx", w.adc, DCAPI2_PROTO_ADC, &answer);
	CHECK_EQ(answer, DCAPI2_PASS);
	w.tick();
	CHECK(w.said("A redirect from Example was not followed (block_redirects is on)."));
	CHECK(w.said("A redirect from Old was not followed"));
	w.set("search_limit", "0");
	CHECK_EQ(w.subs(), kBase + 1);
	w.set("block_redirects", "0");
	CHECK_EQ(w.subs(), kBase);
	hubLine(w, "$ForceMove evil.example", w.nmdc, DCAPI2_PROTO_NMDC, &answer);
	CHECK_EQ(answer, DCAPI2_PASS);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_downloaded_block_list_drops_chat_and_closes_connections) {
	World w;
	w.startOk();
	w.everyoneOnline();
	auto& e = w.m.addUser(w.adc, "evil", cid(20));
	const dcapi2_id evil = e.id;
	auto& alias = w.m.addUser(w.adc, "innocent", cid(21));
	const dcapi2_id hidden = alias.id;
	w.online(evil);
	w.online(hidden);
	CHECK_EQ(w.subs(), kBase);
	blocklist(w, "# a list\nnick:Evil\ncid:" + cid(21) + "\nword:viagra\nnonsense\n");
	CHECK(w.said("The block list has 1 nicks, 1 CIDs and 1 words (1 lines were skipped)."));
	CHECK_EQ(w.subs(), kBase + 1);                                // the peer guard
	CHECK_EQ(w.in(evil, "hi"), DCAPI2_CONSUME);
	CHECK_EQ(w.in(hidden, "hi"), DCAPI2_CONSUME);                 // by CID, whatever the nick
	CHECK_EQ(w.pm(evil, "hi"), DCAPI2_CONSUME);
	CHECK_EQ(w.in(w.bob, "cheap VIAGRA"), DCAPI2_CONSUME);
	CHECK_EQ(w.in(w.bob, "fine"), DCAPI2_PASS);
	// A connection: who it is, is known once the other side has said so.
	auto& p = w.m.addPeer(0);
	const dcapi2_id peer = p.id;
	peerLine(w, peer, "CSUP ADBASE");
	CHECK(w.m.sentOf("peerclose").empty());
	w.m.identifyPeer(peer, evil);
	peerLine(w, peer, "CINF ID" + cid(20));
	auto sent = w.m.sentOf("peer");
	CHECK(sent.size() == 1 && sent[0].text == "CSTA 200 Closed\\sby\\sthe\\suser" && sent[0].target == peer);
	CHECK_EQ(w.m.sentOf("peerclose").size(), size_t(1));
	CHECK(w.m.peer(peer) == nullptr);
	// NMDC, and one that will not take a command now (closed all the same).
	auto& np = w.m.addPeer(hidden, DCAPI2_PROTO_NMDC);
	const dcapi2_id nmdcPeer = np.id;
	peerLine(w, nmdcPeer, "$MyNick innocent", DCAPI2_PROTO_NMDC);
	sent = w.m.sentOf("peer");
	CHECK(sent.size() == 2 && sent[1].text == "$Error Closed by the user");
	auto& rp = w.m.addPeer(evil);
	rp.refuseCommands = true;
	const dcapi2_id stubborn = rp.id;
	peerLine(w, stubborn, "CSUP ADBASE");
	CHECK_EQ(w.m.sentOf("peerclose").size(), size_t(3));
	// Somebody else's connection is left alone, and looked at once.
	auto& fp = w.m.addPeer(w.bob);
	const dcapi2_id friendly = fp.id;
	for(int i = 0; i < 5; ++i) peerLine(w, friendly, "CGET file x 0 1");
	CHECK(w.m.peer(friendly) != nullptr);
	w.tick();
	CHECK(w.said("Closed a connection from evil (on the block list)."));
	w.command("/sentinel status", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "3 connections closed");
	// Turned off: no observer.
	w.set("peer_guard", "0");
	CHECK_EQ(w.subs(), kBase);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_block_list_set_before_the_start_is_fetched_on_the_first_tick) {
	World w;
	w.m.setConfigRaw("blocklist_url", "https://raw.githubusercontent.com/example/block.txt", 's');
	CHECK_EQ(w.m.start(), DCAPI2_OK);                  // (the host refuses a request while the plugin starts: none is made then)
	CHECK(w.m.httpCalls.empty());
	w.m.emitUiReady();
	w.tick();
	CHECK_EQ(w.m.httpCalls.size(), size_t(1));
	w.tick(5);
	CHECK_EQ(w.m.httpCalls.size(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(the_block_list_is_fetched_again_and_failures_are_told) {
	World w;
	w.startOk();
	blocklist(w, "nick:a\n");
	const size_t first = w.m.httpCalls.size();
	w.minute(60 * 23);
	CHECK_EQ(w.m.httpCalls.size(), first);
	w.minute(60);
	CHECK_EQ(w.m.httpCalls.size(), first + 1);                     // a day later
	w.m.completeHttp(w.m.httpCalls.back().id, 404, DCAPI2_OK, "", "");
	w.m.sync();
	CHECK(w.said("The block list could not be fetched: HTTP 404. Sentinel tries again in an hour."));
	w.command("/sentinel blocklist", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "has 1 nicks");             // the last good list stays
	w.minute(60);
	CHECK_EQ(w.m.httpCalls.size(), first + 2);
	// A new address: the request under way is given up, and the old list goes.
	w.set("blocklist_url", "https://gist.githubusercontent.com/x/raw/list");
	CHECK(!w.m.httpPending(w.m.httpCalls[first + 1].id));
	CHECK_EQ(w.m.httpCalls.size(), first + 3);
	w.command("/sentinel blocklist", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "has 0 nicks");
	w.command("/sentinel blocklist reload", w.adc);
	CHECK(w.said("The block list is being fetched already."));
	w.m.completeHttp(w.m.httpCalls.back().id, 0, DCAPI2_E_FAIL, "connection refused", "");
	w.m.sync();
	CHECK(w.said("The block list could not be fetched: failed (connection refused)."));
	// A host the manifest does not name, and an address that is not https.
	w.set("blocklist_url", "https://evil.example/list");
	CHECK(w.said("Cannot fetch the block list: denied (capability missing) (its host is not one the manifest names"));
	w.set("blocklist_url", "http://raw.githubusercontent.com/x");
	CHECK(w.said("The block list address must begin with https://"));
	w.set("blocklist_url", "");
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Hub Sentinel: reload the block list"));
	w.m.sync();
	CHECK(w.said("No block list is set (blocklist_url)."));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(kicking_on_nmdc_needs_a_confirmation_and_starts_dry) {
	World w;
	w.startOk();
	w.everyoneOnline();
	w.command("/sentinel kick bob spamming links", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("You are not an operator on this hub."));
	w.m.setHubFlags(w.nmdc, DCAPI2_HUBF_CONNECTED | DCAPI2_HUBF_OP);
	w.command("/sentinel kick bob spamming links", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("To kick bob on Old Sentinel will send:\n  private message: You are being kicked because: spamming links\n"
		"  chat (/me): is kicking bob because: spamming links\n  protocol: $Kick bob\n/sentinel confirm within 30 seconds (a dry run: nothing is sent; turn off dry_run to send)."));
	w.command("/sentinel confirm", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("Dry run: kick bob on Old was not sent."));
	CHECK(w.m.sentOf("raw").empty() && w.m.sentOf("pm").empty() && w.m.sentOf("chat").empty());
	w.command("/sentinel confirm", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("Nothing to confirm."));
	w.set("dry_run", "0");
	w.command("/sentinel kick bob", w.nmdc);
	w.command("/sentinel confirm", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("Done: kick bob on Old."));
	const auto pms = w.m.sentOf("pm"), chats = w.m.sentOf("chat"), raws = w.m.sentOf("raw");
	CHECK(pms.size() == 1 && pms[0].target == w.oldBob && pms[0].text == "You are being kicked because: Breaking the hub rules");
	CHECK(chats.size() == 1 && chats[0].target == w.nmdc && chats[0].flags == DCAPI2_CHAT_FLAG_THIRD_PERSON && chats[0].text == "is kicking bob because: Breaking the hub rules");
	CHECK(raws.size() == 1 && raws[0].target == w.nmdc && raws[0].text == "$Kick bob");
	// Too late, cancelled, a nick that cannot go into a raw line.
	w.command("/sentinel kick bob", w.nmdc);
	w.tick(31);
	w.command("/sentinel confirm", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("That was more than 30 seconds ago: prepare it again."));
	w.command("/sentinel kick bob", w.nmdc);
	w.command("/sentinel cancel", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("Cancelled."));
	w.command("/sentinel confirm", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("Nothing to confirm."));
	w.command("/sentinel kick bo$b|$Kick x", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("On NMDC Sentinel kicks only nicks of plain ASCII without spaces, $ or |."));
	w.command("/sentinel kick", w.nmdc);
	CHECK_EQ(w.lastLocal(w.nmdc), string("Usage: /sentinel kick <nick> [reason]"));
	// Somebody Sentinel does not know: no private message, the rest the same.
	w.command("/sentinel kick stranger", w.nmdc);
	w.command("/sentinel confirm", w.nmdc);
	CHECK_EQ(w.m.sentOf("pm").size(), size_t(1));
	CHECK_EQ(w.m.sentOf("raw").back().text, string("$Kick stranger"));
	CHECK_EQ(w.m.sentOf("raw").size(), size_t(2));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(kicking_on_adc_uses_the_hubs_command) {
	World w;
	w.startOk();
	w.everyoneOnline();
	w.m.setHubFlags(w.adc, DCAPI2_HUBF_CONNECTED | DCAPI2_HUBF_OP);
	w.set("dry_run", "0");
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Hub Sentinel: kick", w.adc, w.bob));
	w.m.sync();
	CHECK_EQ(w.lastLocal(w.adc), string("To kick bob on Example Sentinel will send:\n  chat: +kick bob Breaking the hub rules\n/sentinel confirm within 30 seconds sends it; /sentinel cancel forgets it."));
	w.command("/sentinel confirm", w.adc);
	const auto chats = w.m.sentOf("chat");
	CHECK(chats.size() == 1 && chats[0].text == "+kick bob Breaking the hub rules" && chats[0].flags == 0);
	CHECK(w.m.sentOf("raw").empty());
	w.set("adc_kick", "!drop %[nick]");
	w.command("/sentinel kick carol flooding", w.adc);
	w.command("/sentinel confirm", w.adc);
	CHECK_EQ(w.m.sentOf("chat").back().text, string("!drop carol"));
	w.set("adc_kick", "");
	w.command("/sentinel kick carol", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "Set the hub's kick command first");
	w.tick();
	CHECK(w.said("Operator action: kick bob on Example"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(hub_groups_open_and_close) {
	World w;
	w.startOk();
	w.command("/sentinel groups", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "No hub groups are set");
	w.set("groups", "ops = adcs://a.example:1511 ADCS://hub.example:1511; friends = dchub://old.example:411 javascript:x");
	w.command("/sentinel groups", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Hub groups:\n  ops: 2 hubs\n  friends: 1 hub"));
	w.command("/sentinel open OPS", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Opening 1 hub of ops (1 open already)."));
	const auto opened = w.m.sentOf("connect");
	CHECK(opened.size() == 1 && opened[0].text == "adcs://a.example:1511");
	w.command("/sentinel close friends", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Closed 1 hub of friends."));
	const auto closed = w.m.sentOf("close");
	CHECK(closed.size() == 1 && closed[0].target == w.nmdc);
	w.command("/sentinel open nope", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "There is no group nope.");
	w.command("/sentinel close", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Give a group: /sentinel close <group>"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(file_lists_first_in_the_queue_and_given_up_on) {
	World w;
	w.startOk();
	w.everyoneOnline();
	CHECK(w.m.clickMenu(DCAPI2_MENU_USER, "Hub Sentinel: get file list", w.adc, w.bob));
	w.m.sync();
	CHECK(find(w.m.queueOps.begin(), w.m.queueOps.end(), "list " + to_string(w.bob)) != w.m.queueOps.end());
	CHECK_EQ(w.lastLocal(w.adc), string("[Hub Sentinel] Fetching the file list of bob."));
	QueueItem list;
	list.target = "C:/Users/me/AppData/FileLists/bob." + cid(1) + ".xml.bz2";
	list.flags = DCAPI2_QUEUEF_FILE_LIST;
	w.m.addQueueItem(list);
	w.m.emitQueue(DCAPI2_EV_QUEUE_ADDED, list);
	w.m.sync();
	CHECK_EQ(w.lastOp(), "priority " + list.target + " 5");
	w.m.emitQueue(DCAPI2_EV_QUEUE_FINISHED, list);
	w.tick();
	CHECK(w.said("The file list of bob is here."));
	CHECK_EQ(w.m.lastNotification(), string("The file list of bob is here."));
	// By nick, and one that never comes.
	w.command("/sentinel list carol", w.adc);
	QueueItem stuck;
	stuck.target = "C:/Users/me/AppData/FileLists/carol." + cid(2) + ".xml.bz2";
	stuck.flags = DCAPI2_QUEUEF_FILE_LIST;
	w.m.addQueueItem(stuck);
	w.m.emitQueue(DCAPI2_EV_QUEUE_ADDED, stuck);
	w.minute(14);
	CHECK(w.lastOp().compare(0, 7, "remove ") != 0);
	w.minute(1);
	CHECK_EQ(w.lastOp(), "remove " + stuck.target);
	CHECK(w.said("The file list of carol did not come in 15 minutes and was taken out of the queue."));
	// A file list the user asked for in some other way is not Sentinel's.
	QueueItem other;
	other.target = "C:/Users/me/AppData/FileLists/x.xml.bz2";
	other.flags = DCAPI2_QUEUEF_FILE_LIST;
	w.m.addQueueItem(other);
	const size_t ops = w.m.queueOps.size();
	w.m.emitQueue(DCAPI2_EV_QUEUE_ADDED, other);
	w.m.sync();
	CHECK_EQ(w.m.queueOps.size(), ops);
	w.command("/sentinel list nobody", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "Sentinel does not know nobody on this hub");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(fetching_a_magnet_and_pausing_it) {
	World w;
	w.startOk();
	w.command("/sentinel fetch magnet:?xt=urn:tree:tiger:" + kTth + "&xl=2048&dn=..%2F..%2Freport%3A1.txt", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Queued Sentinel/_._report_1.txt (2.00 KiB)."));
	CHECK_EQ(w.lastOp(), string("add C:/Downloads/Sentinel/_._report_1.txt"));
	QueueItem q;
	q.target = "C:/Downloads/Sentinel/_._report_1.txt";
	q.size = 2048;
	q.tth = kTth;
	w.m.addQueueItem(q);
	w.m.emitQueue(DCAPI2_EV_QUEUE_ADDED, q);
	w.m.sync();
	CHECK_EQ(w.lastOp(), string("add C:/Downloads/Sentinel/_._report_1.txt"));     // a file is not a file list
	w.command("/sentinel fetches pause", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Paused 1 download."));
	w.command("/sentinel fetches", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Fetched by Sentinel:\n  Sentinel/_._report_1.txt  (paused)"));
	w.command("/sentinel fetches resume", w.adc);
	CHECK_EQ(w.lastOp(), string("pause C:/Downloads/Sentinel/_._report_1.txt 0"));
	q.target = "C:\\Downloads\\Sentinel\\_._report_1.txt";            // the host's own separators
	w.m.emitQueue(DCAPI2_EV_QUEUE_FINISHED, q);
	w.tick();
	CHECK(w.said("Fetched: C:\\Downloads\\Sentinel\\_._report_1.txt"));
	w.command("/sentinel fetches", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Nothing Sentinel fetched is in the queue."));
	w.command("/sentinel fetch magnet:?xt=urn:tree:tiger:" + kTth, w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "Give a magnet link with a root hash and a size");
	w.command("/sentinel fetches bogus", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Usage: /sentinel fetches [pause | resume]"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(syslog_to_a_public_address_only) {
	World w;
	w.startOk();
	w.everyoneOnline();
	w.set("syslog", "203.0.113.7:514");
	w.set("blocked_words", "spam");
	CHECK_EQ(w.in(w.bob, "spam"), DCAPI2_CONSUME);
	w.tick(2);
	auto udp = w.m.sentOf("udp");
	CHECK_EQ(udp.size(), size_t(1));
	if(!udp.empty()) CHECK_EQ(udp[0].text, string("203.0.113.7 514 <12>1 2027-01-15T08:00:02Z - HubSentinel - - - Dropped 1 message from bob on Example (a blocked word); /sentinel release 1 shows it."));
	// What the guard says about your own message stays with you.
	w.set("guard_words", "secret");
	w.m.chat(DCAPI2_EV_CHAT_OUT, w.adc, 0, "me", "the secret");
	w.tick();
	CHECK_EQ(w.m.sentOf("udp").size(), size_t(1));
	// A private address: the host refuses it, which is said once, and nothing more is sent.
	w.set("syslog", "192.168.1.5:514");
	CHECK_EQ(w.in(w.bob, "spam 2"), DCAPI2_CONSUME);
	w.tick();
	CHECK_EQ(w.in(w.bob, "spam 3"), DCAPI2_CONSUME);
	w.tick();
	CHECK(w.said("The host will not send to the syslog address (invalid argument): it sends to public addresses only."));
	CHECK_EQ(w.count("The host will not send to the syslog address"), size_t(1));
	CHECK_EQ(w.m.countStatus(DCAPI2_E_ARG), size_t(1));
	CHECK_EQ(w.m.sentOf("udp").size(), size_t(1));
	w.set("syslog", "[fd00::7]:6514");                                    // a unique local address: private too
	CHECK_EQ(w.in(w.bob, "spam 4"), DCAPI2_CONSUME);
	w.tick();
	CHECK_EQ(w.m.countStatus(DCAPI2_E_ARG), size_t(2));
	w.set("syslog", "[2606:4700::1111]:514");
	CHECK_EQ(w.in(w.bob, "spam 5"), DCAPI2_CONSUME);
	w.tick();
	udp = w.m.sentOf("udp");
	CHECK(udp.size() == 2 && udp[1].text.compare(0, 21, "2606:4700::1111 514 <") == 0);
	w.set("syslog", "not an address");
	w.tick();
	CHECK(w.said("The syslog setting is not an address and a port"));
	w.m.stop();
}

TEST(status_with_the_programs_statistics) {
	World w;
	w.m.stats.s.hubs = 3;
	w.m.stats.s.hubs_op = 1;
	w.m.stats.s.download_speed = 2048;
	w.m.stats.s.upload_slots_total = 4;
	w.m.stats.s.upload_slots_used = 2;
	w.m.stats.s.queue_items = 9;
	w.m.stats.s.uptime_s = 3725;
	w.startOk();
	w.command("/sentinel status", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "\nThe program: 3 hubs (1 as operator), 2.00 KiB/s down, 0 B/s up, 2 of 4 slots in use, 9 items in the queue, up 1h 2m.");
	CHECK_CONTAINS(w.lastLocal(w.adc), "Operator actions are in a dry run");
	w.set("status_minutes", "2");
	auto inTab = [&](const string& part) { size_t n = 0; for(const auto& l: w.tab()) if(l.find(part) != string::npos) ++n; return n; };
	w.minute();
	CHECK_EQ(inTab("Hub Sentinel: dropped"), size_t(0));
	w.minute();
	CHECK_EQ(inTab("Hub Sentinel: dropped 0 for flood"), size_t(1));
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, "Hub Sentinel: status"));
	w.m.sync();
	CHECK_EQ(inTab("Hub Sentinel: dropped 0 for flood"), size_t(2));
	w.command("/sentinel", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "Hub Sentinel commands:");
	w.command("/sentinel frobnicate", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "Unknown command. Hub Sentinel commands:");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(lost_events_are_told_once_a_minute) {
	World w;
	w.startOk();
	w.m.emitDropped(DCAPI2_EV_USER_ONLINE, 5);
	w.m.emitDropped(DCAPI2_EV_USER_OFFLINE, 5);
	w.tick();
	CHECK_EQ(w.count("The host lost some events about people coming and going"), size_t(1));
	w.m.emitDropped(DCAPI2_EV_USER_ONLINE, 5);
	w.tick();
	CHECK_EQ(w.count("The host lost some events"), size_t(1));
	w.minute();
	w.m.emitDropped(DCAPI2_EV_USER_ONLINE, 5);
	w.tick();
	CHECK_EQ(w.count("The host lost some events"), size_t(2));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_daemon_has_no_window_but_works) {
	auto o = options("hub-sentinel", "hub_sentinel", "daemon");
	o.ui = false;
	World w(std::move(o));
	CHECK_EQ(w.m.start(), DCAPI2_OK);
	w.tick();
	w.everyoneOnline();
	CHECK_EQ(w.m.registeredMenus(), size_t(0));
	w.set("blocked_words", "spam");
	CHECK_EQ(w.in(w.bob, "spam"), DCAPI2_CONSUME);
	w.tick();
	CHECK(w.said("Dropped 1 message from bob"));                    // in the program's log
	w.command("/sentinel watch bob", w.adc);
	w.offline(w.bob);
	w.online(w.bob);
	w.tick();
	CHECK(w.m.notices.empty());
	w.set("groups", "g = adc://x.example");
	w.command("/sentinel open g", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Opening 0 hubs of g; stopped: unsupported (there is no window to open a hub in)."));
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(what_is_not_granted_is_done_without) {
	auto o = options("hub-sentinel", "hub_sentinel", "denied");
	o.deny = { "chat.intercept", "net.tap", "net.intercept", "net.udp.send", "hub.control", "queue.write", "http", "core.stats", "ui.native", "ui.notify" };
	o.win32 = true;
	World w(std::move(o));
	w.startOk(DCAPI2_UIF_WIN32);
	w.everyoneOnline();
	CHECK(w.said("the flood guard is off"));
	for(int i = 0; i < 20; ++i) CHECK_EQ(w.in(w.bob, "x"), DCAPI2_PASS);
	w.set("search_limit", "5");
	w.tick();
	CHECK(w.said("The protocol guard is not available: denied"));
	w.set("blocklist_url", "https://raw.githubusercontent.com/x/list");
	CHECK(w.m.httpCalls.empty());
	CHECK(w.said("Cannot fetch the block list: denied"));
	w.command("/sentinel watch bob", w.adc);
	w.offline(w.bob);
	w.online(w.bob);
	w.tick();
	w.m.drainUi();
	CHECK(w.said("bob came online on Example."));
	CHECK_EQ(w.m.postedRuns.load(), size_t(0));
	w.command("/sentinel status", w.adc);
	CHECK(w.lastLocal(w.adc).find("The program:") == string::npos);
	w.m.setHubFlags(w.adc, DCAPI2_HUBF_CONNECTED | DCAPI2_HUBF_OP);
	w.set("dry_run", "0");
	w.command("/sentinel kick bob", w.adc);
	w.command("/sentinel confirm", w.adc);
	CHECK_CONTAINS(w.lastLocal(w.adc), "Done: kick bob");               // chat.write is enough on ADC
	w.command("/sentinel fetch magnet:?xt=urn:tree:tiger:" + kTth + "&xl=1", w.adc);
	CHECK_EQ(w.lastLocal(w.adc), string("Cannot queue it: denied (capability missing)"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(hostile_text_is_made_safe) {
	World w;
	w.startOk();
	auto& x = w.m.addUser(w.adc, "\xe2\x80\xae" "evil\x01\x1b[31m", cid(30));
	const dcapi2_id evil = x.id;
	w.online(evil);
	w.set("blocked_words", "spam");
	const string text = "spam \xff\xfe \x1b]0;title\x07 " + string(100000, 'a');
	CHECK_EQ(w.in(evil, text), DCAPI2_CONSUME);
	CHECK_EQ(w.m.chat(DCAPI2_EV_CHAT_IN, w.adc, 0, string(5000, 'n'), "spam").answer, DCAPI2_CONSUME);
	w.tick();
	w.command("/sentinel quarantine", w.adc);
	for(const auto& l: w.tab()) for(const unsigned char c: l) CHECK(c >= 0x20 && c != 0x7f);
	for(const auto& s: w.m.sentOf("local")) for(const unsigned char c: s.text) CHECK((c >= 0x20 && c != 0x7f) || c == '\n');
	w.command("/sentinel watch \xe2\x80\xae" "x\x01", w.adc);
	w.command("/sentinel seen " + string(300, 'z'), w.adc);
	w.command("/sentinel fetch magnet:?" + string(10000, '&'), w.adc);
	w.command("/sentinel release 99999999999999999999", w.adc);
	w.command(string("/sentinel kick ") + string(1000, 'k'), w.adc);
	for(const auto& s: w.m.sentOf("local")) CHECK(s.text.size() < 9000);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(it_holds_up_under_threads) {
	auto o = options("hub-sentinel", "hub_sentinel", "threads");
	o.win32 = true;
	World w(std::move(o));
	w.startOk(DCAPI2_UIF_WIN32);
	w.everyoneOnline();
	w.set("search_limit", "50");
	w.set("blocked_words", "spam");
	w.set("aliases", "a=alias");
	w.m.enforceNotifyLimit = false;
	atomic<bool> stop { false };
	thread chatter([&] {
		for(int i = 0; i < 3000 && !stop; ++i) {
			w.chat(DCAPI2_EV_CHAT_IN, i % 2 ? w.bob : w.carol, i % 5 ? "hello " + to_string(i % 7) : "spam");   // not waiting
			w.m.chat(DCAPI2_EV_CHAT_OUT, w.adc, 0, "me", ";;a " + to_string(i));
			w.m.decorate(w.adc, w.bob, "bob", "bob and carol");
		}
	});
	thread wire([&] {
		for(int i = 0; i < 3000 && !stop; ++i) {
			hubLine(w, i % 3 ? "BSCH AAAB ANx" : "IQUI AAAA RDx", w.adc, DCAPI2_PROTO_ADC);
			if(i % 50 == 0) { auto& p = w.m.addPeer(w.bob); peerLine(w, p.id, "CSUP ADBASE"); }
		}
	});
	thread ui([&] {
		for(int i = 0; i < 300 && !stop; ++i) {
			const char* cmds[] = { "/sentinel status", "/sentinel watch bob", "/sentinel unwatch bob", "/sentinel quarantine", "/sentinel release", "/sentinel watched" };
			w.m.runCommand(cmds[i % 6], w.adc);
			if(i % 10 == 0) w.m.clickMenu(DCAPI2_MENU_USER, "Hub Sentinel: watch", w.adc, w.carol);
			this_thread::sleep_for(chrono::microseconds(100));
		}
	});
	thread settings([&] {
		for(int i = 0; i < 100 && !stop; ++i) {
			w.m.userSetting("block_redirects", i % 2 ? "1" : "0");
			w.m.userSetting("search_limit", i % 3 ? "50" : "0");
			w.m.userSetting("blocked_words", i % 4 ? "spam" : "spam;ham");
			this_thread::sleep_for(chrono::microseconds(200));
		}
	});
	for(int i = 0; i < 200; ++i) {
		w.m.emitTimerSecond(++w.now);
		if(i % 20 == 0) { w.offline(w.carol); w.online(w.carol); }
		if(i % 60 == 0) w.m.emitTimerMinute(w.now);
		this_thread::sleep_for(chrono::microseconds(300));
	}
	stop = true;
	chatter.join();
	wire.join();
	ui.join();
	settings.join();
	w.m.sync();
	w.m.drainUi();
	{
		// At a speed no person has, the host's rate limits answer E_LIMIT: their job, not the plugin's mistake. Nothing else may fail.
		size_t other = 0;
		for(const auto& c: w.m.statusLog) {
			if(c.status == DCAPI2_E_LIMIT || c.status == DCAPI2_E_NOTFOUND) continue;     // (NOTFOUND: a setting that was never stored)
			++other;
			cerr << "  failed: " << c.fn << " " << c.status << "\n";
		}
		CHECK_EQ(other, size_t(0));
	}
	w.m.stop();
	CHECK_EQ(w.subs(), size_t(0));
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(it_can_be_stopped_and_started_again) {
	auto o = options("hub-sentinel", "hub_sentinel", "rounds");
	o.win32 = true;
	World w(std::move(o));
	// Each start has a new allowance of notifications in the plugin, while the mock counts the plugin's calls across them all.
	w.m.enforceNotifyLimit = false;
	for(int round = 0; round < 3; ++round) {
		w.startOk(DCAPI2_UIF_WIN32);
		w.set("search_limit", "5");
		w.set("block_redirects", "1");
		blocklist(w, "nick:evil");
		CHECK_EQ(w.subs(), kBase + 2);
		w.command("/sentinel watch bob", w.adc);
		w.offline(w.bob);
		w.online(w.bob);
		w.tick(12);
		w.set("blocklist_url", "https://raw.githubusercontent.com/x/other");     // a request under way when it stops
		w.m.stop();
		CHECK_EQ(w.subs(), size_t(0));
		CHECK_EQ(w.m.registeredCommands(), size_t(0));
		CHECK_EQ(w.m.registeredMenus(), size_t(0));
		CHECK_EQ(w.m.openLogs(), size_t(0));
		w.m.drainUi();
	}
	CHECK(w.m.postedRuns.load() + w.m.postedDropped.load() >= 3);
	CHECK_NO_MISTAKES(w.m);
	CHECK_STOPPED_CLEANLY(w.m);
}

int main(int argc, char** argv) { return runTests(argc, argv); }

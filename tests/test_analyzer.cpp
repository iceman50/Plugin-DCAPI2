/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// Protocol Analyzer, as the program loads it: the observers, the log file, /raw, the menu, and above all starting and stopping with a
// window. Elsewhere than on Windows this program has a QApplication, like a program made with Qt, and the plugin's window is in it. On
// Windows it has none: the window is on a thread of the plugin, and what it stores shows that it is there.
// Run it with QT_QPA_PLATFORM=offscreen.
#include "testing.hpp"

#include <chrono>
#include <fstream>
#include <functional>
#include <iterator>
#include <thread>

#ifndef _WIN32
#include <QApplication>
#include <QLabel>
#include <QWidget>
#endif

using namespace mock;
namespace chrono = std::chrono;

namespace {

Options analyzer(const string& tag = "data") { return options("ProtocolAnalyzer", "ProtocolAnalyzer", tag, "plugins"); }

/** Wait for something, while the interface goes on. */
bool until(const std::function<bool ()>& so, int patience = 5000) {
	const auto end = chrono::steady_clock::now() + chrono::milliseconds(patience);
	for(;;) {
#ifndef _WIN32
		if(qApp) QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
#endif
		if(so()) return true;
		if(chrono::steady_clock::now() > end) return false;
		std::this_thread::sleep_for(chrono::milliseconds(2));
	}
}
void settle(int time) {
	until([] { return false; }, time);
}

#ifndef _WIN32
QWidget* findWindow() {
	for(auto* widget : QApplication::topLevelWidgets()) {
		// (The title ends with the version. That of the preferences does not.)
		const auto title = widget->windowTitle();
		if(title.startsWith(QLatin1String("Protocol Analyzer ")) && title.back().isDigit()) return widget;
	}
	return nullptr;
}
bool windowSays(const char* part) {
	auto* window = findWindow();
	if(!window) return false;
	for(auto* label : window->findChildren<QLabel*>()) {
		if(label->text().contains(QString::fromUtf8(part))) return true;
	}
	return false;
}
#endif

struct World {
	Mock m;
	Options given;
	dcapi2_id hub = 0;

	explicit World(Options o = analyzer()) : m(o), given(std::move(o)) {
		string error;
		if(!m.load(error)) { cerr << "load failed: " << error << "\n"; exit(3); }
		hub = m.addHub("adcs://hub.example:5000", "Hub", "me").id;
	}
	~World() { m.stop(); }

	void startOk() {
		CHECK_EQ(m.start(), DCAPI2_OK);
		m.emitUiReady();
		m.sync();
	}
	void logTo(const string& file) { m.setConfigRaw("log", file, 's'); }
	string logText(const string& file = "traffic.log") {
		std::ifstream in(fs::u8path(given.dataDir + file), std::ios::binary);
		return string(std::istreambuf_iterator<char>(in), {});
	}
	bool logged(const string& part) {
		return until([&] { return logText().find(part) != string::npos; });
	}
	bool said(const string& part) {
		for(const auto& line : m.systemLog) if(line.find(part) != string::npos) return true;
		return false;
	}
	/** The window is there, as far as one can see from outside. */
	bool isOpen() {
#ifdef _WIN32
		return m.configText("dialog") == "1" || m.configText("dialog") == "true";
#else
		auto* window = findWindow();
		return window && window->isVisible();
#endif
	}
	void line(int32_t event, const string& payload, int32_t protocol = DCAPI2_PROTO_ADC, dcapi2_id peer = 0) {
		NetMsg n;
		n.event = event;
		n.channel = event <= DCAPI2_EV_NET_HUB_OUT ? DCAPI2_NET_HUB : event <= DCAPI2_EV_NET_PEER_OUT ? DCAPI2_NET_PEER : DCAPI2_NET_UDP;
		n.protocol = protocol;
		n.payload = payload;
		if(n.channel == DCAPI2_NET_HUB) n.hub = hub;
		n.peer = peer;
		m.net(n);
	}
	void hubIn(const string& payload) { line(DCAPI2_EV_NET_HUB_IN, payload); }
};

const char* const SHOW = "Protocol Analyzer: show window";
const char* const HIDE = "Protocol Analyzer: hide window";
const char* const PREFERENCES = "Protocol Analyzer: preferences";

} // namespace

TEST(describe_and_start) {
	World w;
	CHECK_EQ(w.m.describedName, string("Protocol Analyzer"));
	CHECK_EQ(w.m.describedUuid, w.m.manifestUuid);
	CHECK_EQ(w.m.describedVersion, w.m.manifestVersion);
	CHECK_EQ(w.m.manifestCaps(), uint64_t(DCAPI2_CAP_NET_TAP | DCAPI2_CAP_HUB_READ | DCAPI2_CAP_HUB_CONTROL | DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_NOTIFY));
	CHECK_EQ(w.m.description().capabilities, w.m.manifestCaps());
	w.startOk();
	CHECK(until([&] { return w.isOpen(); }));
#ifndef _WIN32
	CHECK_EQ(findWindow()->windowTitle().toStdString(), "Protocol Analyzer " + w.m.manifestVersion);
#endif
	CHECK_EQ(w.m.subscriptions(), size_t(9));
	CHECK_EQ(w.m.registeredCommands(), size_t(1));
	CHECK_EQ(w.m.registeredMenus(), size_t(3));
	CHECK(w.said("from protocol-definitions.xml (en)"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_EQ(w.m.subscriptions(), size_t(0));
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(traffic_goes_to_the_log) {
	World w;
	w.logTo("traffic.log");
	const auto user = w.m.addUser(w.hub, "Alice", cid(1)).id;
	const auto known = w.m.addPeer(user).id, unknown = w.m.addPeer(0).id;
	w.startOk();
	w.line(DCAPI2_EV_NET_HUB_IN, "BMSG AAAB first", DCAPI2_PROTO_ADC);
	w.line(DCAPI2_EV_NET_HUB_OUT, "BMSG AAAA second", DCAPI2_PROTO_ADC);
	w.line(DCAPI2_EV_NET_HUB_IN, "$Hello third", DCAPI2_PROTO_NMDC);
	w.line(DCAPI2_EV_NET_PEER_IN, "CSUP ADBASE", DCAPI2_PROTO_ADC, known);
	w.line(DCAPI2_EV_NET_PEER_OUT, "CSUP ADTIGR", DCAPI2_PROTO_ADC, unknown);
	w.line(DCAPI2_EV_NET_UDP_IN, "URES fourth", DCAPI2_PROTO_ADC);
	CHECK(w.logged("URES fourth"));
	const auto text = w.logText();
	CHECK_CONTAINS(text, "[In] [ADC] 10.0.0.1:411 (Hub <adcs://hub.example:5000>): BMSG AAAB first");
	CHECK_CONTAINS(text, "[Out] [ADC] 10.0.0.1:411 (Hub <adcs://hub.example:5000>): BMSG AAAA second");
	CHECK_CONTAINS(text, "[In] [NMDC] 10.0.0.1:411 (Hub <adcs://hub.example:5000>): $Hello third");
	CHECK_CONTAINS(text, "(User Alice <adcs://hub.example:5000>): CSUP ADBASE");
	CHECK_CONTAINS(text, "(User [unknown]): CSUP ADTIGR");

	// Who a connection is with can turn out later.
	w.m.identifyPeer(unknown, user);
	w.line(DCAPI2_EV_NET_PEER_IN, "CINF IDlater", DCAPI2_PROTO_ADC, unknown);
	CHECK(w.logged("(User Alice <adcs://hub.example:5000>): CINF IDlater"));
	// Passwords are taken out by the program, and what it leaves by the plugin.
	w.line(DCAPI2_EV_NET_HUB_OUT, "$MyPass hunter2", DCAPI2_PROTO_NMDC);
	w.hubIn("BMSG AAAB last");
	CHECK(w.logged("BMSG AAAB last"));
	CHECK(w.logText().find("hunter2") == string::npos);
	CHECK_NO_MISTAKES(w.m);
	// What was captured right before the end is still written.
	for(int i = 0; i < 300; ++i) w.hubIn("BMSG AAAB n" + to_string(i) + ".");
	w.m.sync();
	w.m.stop();
	CHECK_CONTAINS(w.logText(), "BMSG AAAB n299.");
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(what_the_real_program_sends) {
	// NoxDC++ gives a charset the name that Windows has for it, and calls a datagram binary as soon as there is a control character in it.
	World w;
	w.logTo("traffic.log");
	w.startOk();
	NetMsg n;
	n.hub = w.hub;
	n.protocol = DCAPI2_PROTO_NMDC;
	n.encoding = "1251 (ANSI - Cyrillic)";
	n.payload = "<\xC1\xEE\xF2> \xCF\xF0\xE8\xE2\xE5\xF2";
	w.m.net(n);
	n.encoding = "65001 (UTF-8)";
	n.payload = "<Bob> Gr\xC3\xBC\xC3\x9F" "e";
	w.m.net(n);
	n.event = DCAPI2_EV_NET_UDP_IN;
	n.channel = DCAPI2_NET_UDP;
	n.hub = 0;
	n.protocol = DCAPI2_PROTO_UNKNOWN;
	n.flags = DCAPI2_NETF_BINARY;
	n.encoding = "English_United States.1252";
	n.payload = "$SR Alice caf\xE9.bin\x05" "1234 2/3\x05TTH:ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFA (127.0.0.1:411)|";
	w.m.net(n);
	n.payload = "\x01\x02\x03";
	w.m.net(n);
	CHECK(w.logged("3-byte binary payload"));
	const auto text = w.logText();
	CHECK_CONTAINS(text, "<\xD0\x91\xD0\xBE\xD1\x82> \xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82");
	CHECK_CONTAINS(text, "<Bob> Gr\xC3\xBC\xC3\x9F" "e");
	CHECK_CONTAINS(text, "$SR Alice caf\xC3\xA9.bin");
	CHECK(text.find('\x05') == string::npos);

	// A hub with many users tells of all of them at once.
	for(int i = 0; i < 6000; ++i) w.hubIn("BINF AAAC NIuser" + to_string(i) + ".");
	w.m.sync();
	CHECK(w.logged("NIuser5999."));
	const auto all = w.logText();
	size_t users = 0;
	for(size_t at = 0; (at = all.find("NIuser", at)) != string::npos; ++at) ++users;
	CHECK_EQ(users, size_t(6000));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(the_window_opens_as_it_was_left) {
	World w;
	w.m.setConfigRaw("dialog", "0", 'b');
	w.startOk();
	settle(100);
	CHECK(!w.isOpen());
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, SHOW));
	CHECK(until([&] { return w.isOpen(); }));
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, HIDE));
	CHECK(until([&] { return !w.isOpen(); }));
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, PREFERENCES));
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, SHOW));
	CHECK(until([&] { return w.isOpen(); }));
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
#ifndef _WIN32
	CHECK(!findWindow());
#endif
	// The end of the program is not the user closing it.
	w.startOk();
	CHECK(until([&] { return w.isOpen(); }));
	CHECK_NO_MISTAKES(w.m);
}

#ifndef _WIN32
TEST(the_window_shows_the_traffic) {
	World w;
	w.startOk();
	CHECK(until([&] { return w.isOpen(); }));
	w.hubIn("BMSG AAAB hello");
	CHECK(until([&] { return windowSays("1 shown · 1 captured"); }));
	// Six observers are told of the same loss.
	for(const auto event : { DCAPI2_EV_NET_HUB_IN, DCAPI2_EV_NET_HUB_OUT, DCAPI2_EV_NET_UDP_IN }) w.m.emitDropped(event, 5);
	w.m.emitDropped(DCAPI2_EV_NET_HUB_IN, 7);
	CHECK(until([&] { return windowSays("7 dropped"); }));
	CHECK(!findWindow()->testAttribute(Qt::WA_QuitOnClose));
	// Messages wait for a window that is made later.
	w.m.stop();
	w.m.setConfigRaw("dialog", "0", 'b');
	w.startOk();
	for(int i = 0; i < 50; ++i) w.hubIn("BMSG AAAB " + to_string(i));
	settle(300);
	CHECK(!findWindow());
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, SHOW));
	CHECK(until([&] { return windowSays("50 shown · 50 captured"); }));
}
#endif

TEST(raw_lines) {
	World w;
	const auto adc = w.m.addHub("adc://a.example:1", "A", "me").id;
	auto& other = w.m.addHub("dchub://n.example", "N", "me");
	other.protocol = DCAPI2_PROTO_NMDC;
	const auto nmdc = other.id;
	w.m.enforceNotifyLimit = false;
	w.startOk();
	CHECK(w.m.runCommand("/raw BINF IDSMOKE", adc));
	CHECK_EQ(w.m.sentOf("raw").size(), size_t(1));
	CHECK_EQ(w.m.sentOf("raw").back().text, string("BINF IDSMOKE"));
	CHECK(w.said("/raw sent 12 bytes") && !w.said("IDSMOKE"));
	CHECK(w.m.notices.empty());
	const auto refused = [&](const string& command, dcapi2_id hub, const string& why) {
		const auto before = w.m.sentOf("raw").size();
		w.m.runCommand(command, hub);
		CHECK_EQ(w.m.sentOf("raw").size(), before);
		CHECK_CONTAINS(w.m.lastNotification(), why);
		w.m.clearOutput();
	};
	refused("/raw BINF IDX\r\nHUB", adc, "control characters");
	refused("/raw BINF ID\x01X", adc, "control characters");
	refused("/raw", adc, "needs a protocol line");
	refused("/raw BINF IDSMOKE", 0, "in whose window");
	refused("/raw $MyINFO $ALL a b|$Quit a", nmdc, "cannot have a '|'");
	refused("/raw " + string(70000, 'a'), adc, "too long");
	w.m.runCommand("/raw BMSG AAAA a|b", adc);
	CHECK_EQ(w.m.sentOf("raw").size(), size_t(1));
	w.m.runCommand("/raw $GetNickList", nmdc);
	CHECK_EQ(w.m.sentOf("raw").size(), size_t(2));
	CHECK_NO_MISTAKES(w.m);
}

TEST(a_capability_that_is_refused_costs_its_feature) {
	{
		auto o = analyzer();
		o.deny = { "net.tap" };
		World w(o);
		CHECK_EQ(w.m.start(), DCAPI2_E_DENIED);
		CHECK(w.said("allow net.tap"));
		CHECK_EQ(w.m.subscriptions(), size_t(0));
		CHECK_EQ(w.m.registeredCommands(), size_t(0));
	}
	{
		auto o = analyzer();
		o.deny = { "hub.read", "hub.control", "ui.menu", "ui.notify" };
		World w(o);
		w.logTo("traffic.log");
		w.startOk();
		CHECK(until([&] { return w.isOpen(); }));
		w.line(DCAPI2_EV_NET_HUB_IN, "BMSG AAAB hello", DCAPI2_PROTO_ADC);
		CHECK(w.logged("(Hub #" + to_string(w.hub) + "): BMSG AAAB hello"));
		w.m.runCommand("/raw BMSG AAAA x", w.hub);
		CHECK(w.said("allow hub.control"));
		// Without hub.read nobody knows that it is an ADC hub.
		w.m.runCommand("/raw BMSG AAAA x|y", w.hub);
		CHECK(w.said("cannot have a '|'"));
		CHECK(w.m.sentOf("raw").empty());
		CHECK_NO_MISTAKES(w.m);
		w.m.stop();
		CHECK_STOPPED_CLEANLY(w.m);
	}
}

TEST(without_an_interface) {
	auto o = analyzer();
	o.ui = false;
	{
		World w(o);
		CHECK_EQ(w.m.start(), DCAPI2_OK);
		CHECK(w.said("nothing is captured"));
		CHECK_EQ(w.m.subscriptions(), size_t(0));
		CHECK_NO_MISTAKES(w.m);
	}
	World w(o);
	w.logTo("traffic.log");
	CHECK_EQ(w.m.start(), DCAPI2_OK);
	w.hubIn("BMSG AAAB daemon");
	CHECK(w.logged("BMSG AAAB daemon"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}

TEST(what_is_stored_can_be_anything) {
	World w;
	w.m.setConfigRaw("dialog", "maybe", 's');
	w.m.setConfigRaw("log", "../../outside.log", 's');
	w.m.setConfigRaw("timestamp_format", "%Q%n%", 's');
	w.m.setConfigRaw("capture_queue_capacity", "-1", 'i');
	w.m.setConfigRaw("window_width", "2000000000", 'i');
	w.m.setConfigRaw("columns", "0:1,,,", 's');
	w.m.setConfigRaw("regex", "(((", 's');
	w.startOk();
	CHECK(w.said("the log file of the settings is not used"));
	CHECK(until([&] { return w.m.hasConfig("dialog") && w.isOpen(); }));
	w.hubIn("BMSG AAAB hello");
	settle(100);
	CHECK(!fs::exists(fs::u8path(w.given.dataDir) / ".." / ".." / "outside.log"));
}

TEST(without_its_definitions) {
	auto o = analyzer();
	o.installDir = o.dataDir;
	World w(o);
	w.logTo("traffic.log");
	w.startOk();
	CHECK(w.said("could not read protocol-definitions.xml"));
	w.hubIn("BMSG AAAB hello");
	CHECK(w.logged("BMSG AAAB hello"));
}

TEST(start_and_stop_at_any_time) {
	World w;
	for(int round = 0; round < 24; ++round) {
		w.startOk();
		std::atomic<bool> enough { false };
		std::thread traffic([&] { for(int i = 0; i < 3000 && !enough; ++i) w.hubIn("BMSG AAAB n" + to_string(i)); });
		if(round % 3) settle(round * 3);
		if(round % 4 == 1) w.m.clickMenu(DCAPI2_MENU_PLUGINS, PREFERENCES);
		if(round % 4 == 3) w.m.clickMenu(DCAPI2_MENU_PLUGINS, HIDE);
		// By the thread of the interface, and by another one while the interface goes on.
		const auto before = chrono::steady_clock::now();
		if(round % 2) {
			w.m.stop();
		} else {
			std::atomic<bool> done { false };
			std::thread other([&] { w.m.stop(); done = true; });
			CHECK(until([&] { return done.load(); }, 15000));
			other.join();
		}
		CHECK(chrono::steady_clock::now() - before < chrono::seconds(4));
		enough = true;
		traffic.join();
		// (No look at the calls during the stop here: a callback that was running when it began may have made one.)
#ifndef _WIN32
		CHECK(!findWindow());
#endif
	}
}

#ifndef _WIN32
/** In a program that is not made with Qt. */
static void withoutQt() {
	World w;
	w.logTo("traffic.log");
	w.startOk();
	CHECK(w.said("there is no window: the program has no Qt application"));
	w.hubIn("BMSG AAAB no window");
	CHECK(w.logged("BMSG AAAB no window"));
	CHECK(w.m.clickMenu(DCAPI2_MENU_PLUGINS, SHOW));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
	CHECK_STOPPED_CLEANLY(w.m);
}
#endif

int main(int argc, char** argv) {
#ifndef _WIN32
	if(argc == 3) {
		paths().repo = argv[1];
		paths().build = argv[2];
		withoutQt();
	}
	int count = 1;
	QApplication app(count, argv);
	app.setQuitOnLastWindowClosed(false);
#endif
	return runTests(argc, argv);
}

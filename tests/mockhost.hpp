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

// A mock of the NoxDC++ DCAPI2 host, for testing plugins without the program. It follows the rules of the real host
// (dcpp/plugins/*.cpp): capabilities are checked at every call, text must be valid UTF-8 without control characters,
// sizes and rates are limited, records are packed into the caller's buffer, observers run on one dispatcher thread, commands
// and menu callbacks run on a UI thread, interceptors run on the caller's thread. It loads the plugin's real library.
#pragma once

#include <dcapi2.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace mock {

using std::string;
using std::map, std::set, std::vector;
using std::unique_ptr;
using std::atomic, std::mutex, std::thread;
using std::function;

struct Hub {
	dcapi2_id id = 0;
	string url, ip = "10.0.0.1", name, nick;
	uint32_t flags = DCAPI2_HUBF_CONNECTED, port = 411, users = 0;
	int32_t protocol = DCAPI2_PROTO_ADC;
};
struct User {
	dcapi2_id id = 0, hub = 0;
	string nick, cid, hub_url, ip;
	uint32_t flags = 0, sid = 0;
	int32_t protocol = DCAPI2_PROTO_ADC;
};
struct QueueItem {
	string target, location, tth, source;
	uint64_t size = 0, downloaded = 0;
	int32_t priority = 3;
	uint32_t sources = 1, flags = 0;
};
struct Peer {
	dcapi2_id id = 0, user = 0;              // user: 0 until the other side has said who it is
	string ip = "203.0.113.5";
	uint32_t port = 412, flags = 0;          // flags: DCAPI2_NETF_TLS
	int32_t protocol = DCAPI2_PROTO_ADC;
	bool privateTransfer = false;            // a Private Send connection: no raw lines on it
	bool refuseCommands = false;             // the state of the connection allows no ADC command now (peer_send answers E_STATE)
};
struct NetMsg {
	int32_t event = DCAPI2_EV_NET_HUB_IN, channel = DCAPI2_NET_HUB, protocol = DCAPI2_PROTO_ADC;
	uint32_t flags = 0, port = 411;
	dcapi2_id hub = 0, peer = 0;
	string ip = "10.0.0.1", encoding = "utf-8", payload;
};
struct Stats { dcapi2_core_stats s {}; };

struct Sent { string kind; dcapi2_id target = 0; string text; uint32_t flags = 0; int32_t localKind = 0; };
struct Notice { string title, text; };
struct DecorateOp { enum Type { Style, Link, Replace } type; uint32_t start, end; int32_t style; uint32_t arg; string text; };
struct Verdict {
	int32_t answer = DCAPI2_PASS;
	bool hasText = false, hasBytes = false;
	string text, bytes;
	vector<DecorateOp> ops;
};
struct HttpCall { dcapi2_id id = 0; string url, savePath; uint64_t maxBytes = 0; dcapi2_http_done_fn done = nullptr; void* user = nullptr; };
struct CallStatus { string fn; dcapi2_status status; };

struct Options {
	string library, manifest;
	bool grantAll = true;              // grant every capability the manifest lists
	set<string> deny;                  // capability names the user refuses
	bool ui = true;                    // false: the daemon
	bool win32 = false;                // the interface offers dcapi2.ui.win32 (the Windows build of the program)
	set<string> runningPlugins;        // UUIDs of other plugins that plugin_running says are running
	string dataDir, installDir;
};

uint64_t usedCapabilities();                 // the capabilities some call of some plugin was checked against (granted or not)
uint64_t listedCapabilities();               // the capabilities of the manifests loaded
string capabilityNames(uint64_t mask);

class Mock {
public:
	explicit Mock(Options options);
	~Mock();

	// ---- lifecycle
	bool load(string& error);                      // loads the library, runs describe and checks it against the manifest
	dcapi2_status start();
	void stop();
	enum State { Stopped, Starting, Running, Stopping };
	bool running() const { return state == Running; }
	atomic<State> state { Stopped };              // read by every thread of the plugin, written by start() and stop()
	uint64_t grantedCaps = 0, declaredCaps = 0;
	void sync();                                   // wait until the dispatcher has nothing to do
	uint64_t granted() const { return grantedCaps; }
	uint64_t manifestCaps() const { return declaredCaps; }
	const dcapi2_plugin_desc& description() const { return desc; }
	string manifestUuid, manifestVersion;
	string describedUuid, describedName, describedVersion;

	// ---- the world
	Hub& addHub(const string& url, const string& name, const string& nick);
	User& addUser(dcapi2_id hub, const string& nick, const string& cid, uint32_t flags = 0);
	void removeUser(dcapi2_id user);
	QueueItem& addQueueItem(const QueueItem& item);
	void removeQueueItem(const string& target);
	Peer& addPeer(dcapi2_id user, int32_t protocol = DCAPI2_PROTO_ADC);
	void identifyPeer(dcapi2_id peer, dcapi2_id user);        // the other side of a connection has said who it is
	const Peer* peer(dcapi2_id id) const;
	void setHubFlags(dcapi2_id hub, uint32_t flags);
	Stats stats;
	string downloadDir = "C:/Downloads/";
	const Hub* hub(dcapi2_id id) const;
	const User* user(dcapi2_id id) const;

	// ---- events (observers: queued for the dispatcher thread; interceptors: run on the caller's thread)
	void emitUserOnline(const User& user);
	void emitUserOffline(const User& user);
	void emitHubOnline(const Hub& hub);
	void emitHubOffline(const Hub& hub);
	void emitQueue(int32_t event, const QueueItem& item);
	void emitTimerSecond(uint64_t utc, uint64_t tick = 0);
	void emitTimerMinute(uint64_t utc, uint64_t tick = 0);
	void emitUiReady(uint32_t flags = 0);
	void emitConfigChanged(const string& key);
	void emitDropped(int32_t forEvent, uint64_t dropped);    // tell the observers of an event that events were lost
	Verdict chat(int32_t event, dcapi2_id hub, dcapi2_id user, const string& nick, const string& text, uint32_t flags = 0);
	Verdict decorate(dcapi2_id hub, dcapi2_id user, const string& nick, const string& text, uint32_t flags = 0);
	Verdict net(const NetMsg& message);
	// The text that decorating produces: styles as markers like <b>..</b>, links <a href=..>, replacements applied.
	static string render(const string& text, const vector<DecorateOp>& ops);

	// ---- things the user does
	bool runCommand(const string& line, dcapi2_id hub = 0, dcapi2_id user = 0);
	bool clickMenu(int32_t menu, const string& label, dcapi2_id hub = 0, dcapi2_id user = 0);
	dcapi2_status userSetting(const string& key, const string& text);     // changes a declared setting, then CONFIG_CHANGED
	void runOnUi(function<void()> fn);                                    // run fn on the UI thread and wait for it
	vector<string> menuLabels(int32_t menu) const;
	vector<string> commandNames() const;

	// ---- what the plugin did
	vector<Sent> sent;                         // chat_send, pm_send, chat_local, hub_send_raw, hub_emulate, hub_connect, hub_close,
	                                           // peer_send ("peer"), peer_close ("peerclose", text "graceless" or ""), udp_send ("udp", "ip port data")
	vector<Sent> sentOf(const string& kind) const;
	vector<Notice> notices;
	vector<string> sounds;
	vector<string> systemLog;                  // host->log
	map<dcapi2_id, string> logTitles;
	map<dcapi2_id, vector<string>> logLines;
	vector<string> logLinesOf(const string& title) const;
	vector<HttpCall> httpCalls;                // requests, in order (completed ones stay listed)
	vector<string> queueOps;                   // "priority <target> <n>", "remove <target>", "pause <target> <0|1>", ...
	vector<CallStatus> statusLog;              // every call that did not return OK
	vector<CallStatus> stoppingLog;            // calls answered E_STATE because the plugin was stopping (handles given back)
	size_t countStatus(dcapi2_status status) const;
	string lastNotification() const { return notices.empty() ? string() : notices.back().text; }
	void clearOutput();

	// HTTP: finish a request the plugin made.
	void completeHttp(dcapi2_id id, int32_t status, dcapi2_status error, const string& message, const string& body);
	bool httpPending(dcapi2_id id) const;

	// counters of callbacks, by thread
	set<thread::id> observerThreads, uiThreads, interceptThreads;
	mutex threadMutex;

	// Config (plugin side)
	bool hasConfig(const string& key) const;
	string configText(const string& key) const;
	void setConfigRaw(const string& key, const string& text, char type);   // preload a stored value ('s', 'i', 'b')
	size_t subscriptions() const;
	size_t registeredCommands() const;
	size_t registeredMenus() const;
	size_t openLogs() const;

	// The call limits of the real host, switched off for a test that wants to see what the plugin does without them.
	bool enforceNotifyLimit = true;

	// dcapi2.ui.win32: what main_window answers (not a real window: a plugin must check it before it uses it), and what became of
	// the calls post() was given (run on the UI thread while the plugin ran, or dropped because it had stopped).
	void* fakeMainWindow = reinterpret_cast<void*>(static_cast<uintptr_t>(0x5e17));
	atomic<size_t> postedRuns { 0 }, postedDropped { 0 };
	void drainUi();                                                       // wait until the UI thread has run what was posted to it

	// ---- the table (public so static C functions can reach the state)
	struct Impl;
	Impl* impl() { return pimpl.get(); }

private:
	friend struct Impl;
	unique_ptr<Impl> pimpl;
	dcapi2_plugin_desc desc {};
};

} // namespace mock

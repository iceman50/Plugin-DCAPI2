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

struct Hub {
	dcapi2_id id = 0;
	std::string url, ip = "10.0.0.1", name, nick;
	uint32_t flags = DCAPI2_HUBF_CONNECTED, port = 411, users = 0;
	int32_t protocol = DCAPI2_PROTO_ADC;
};
struct User {
	dcapi2_id id = 0, hub = 0;
	std::string nick, cid, hub_url, ip;
	uint32_t flags = 0, sid = 0;
	int32_t protocol = DCAPI2_PROTO_ADC;
};
struct QueueItem {
	std::string target, location, tth, source;
	uint64_t size = 0, downloaded = 0;
	int32_t priority = 3;
	uint32_t sources = 1, flags = 0;
};
struct NetMsg {
	int32_t event = DCAPI2_EV_NET_HUB_IN, channel = DCAPI2_NET_HUB, protocol = DCAPI2_PROTO_ADC;
	uint32_t flags = 0, port = 411;
	dcapi2_id hub = 0, peer = 0;
	std::string ip = "10.0.0.1", encoding = "utf-8", payload;
};
struct Stats { dcapi2_core_stats s {}; };

struct Sent { std::string kind; dcapi2_id target = 0; std::string text; uint32_t flags = 0; int32_t localKind = 0; };
struct Notice { std::string title, text; };
struct DecorateOp { enum Type { Style, Link, Replace } type; uint32_t start, end; int32_t style; uint32_t arg; std::string text; };
struct Verdict {
	int32_t answer = DCAPI2_PASS;
	bool hasText = false, hasBytes = false;
	std::string text, bytes;
	std::vector<DecorateOp> ops;
};
struct HttpCall { dcapi2_id id = 0; std::string url, savePath; uint64_t maxBytes = 0; dcapi2_http_done_fn done = nullptr; void* user = nullptr; };
struct CallStatus { std::string fn; dcapi2_status status; };

struct Options {
	std::string library, manifest;
	bool grantAll = true;                    // grant every capability the manifest lists
	std::set<std::string> deny;              // capability names the user refuses
	bool ui = true;                          // false: the daemon
	std::string dataDir, installDir;
};

uint64_t usedCapabilities();                 // the capabilities some call of some plugin was checked against (granted or not)
uint64_t listedCapabilities();               // the capabilities of the manifests loaded
std::string capabilityNames(uint64_t mask);

class Mock {
public:
	explicit Mock(Options options);
	~Mock();

	// ---- lifecycle
	bool load(std::string& error);                 // loads the library, runs describe and checks it against the manifest
	dcapi2_status start();
	void stop();
	enum State { Stopped, Starting, Running, Stopping };
	bool running() const { return state_ == Running; }
	State state_ = Stopped;
	uint64_t granted_ = 0, manifestCaps_ = 0;
	void sync();                                   // wait until the dispatcher has nothing to do
	uint64_t granted() const { return granted_; }
	uint64_t manifestCaps() const { return manifestCaps_; }
	const dcapi2_plugin_desc& description() const { return desc_; }
	std::string manifestUuid, manifestVersion;
	std::string describedUuid, describedName, describedVersion;

	// ---- the world
	Hub& addHub(const std::string& url, const std::string& name, const std::string& nick);
	User& addUser(dcapi2_id hub, const std::string& nick, const std::string& cid, uint32_t flags = 0);
	void removeUser(dcapi2_id user);
	QueueItem& addQueueItem(const QueueItem& item);
	void removeQueueItem(const std::string& target);
	Stats stats;
	std::string downloadDir = "C:/Downloads/";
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
	void emitConfigChanged(const std::string& key);
	void emitDropped(int32_t forEvent, uint64_t dropped);    // tell the observers of an event that events were lost
	Verdict chat(int32_t event, dcapi2_id hub, dcapi2_id user, const std::string& nick, const std::string& text, uint32_t flags = 0);
	Verdict decorate(dcapi2_id hub, dcapi2_id user, const std::string& nick, const std::string& text, uint32_t flags = 0);
	Verdict net(const NetMsg& message);
	// The text that decorating produces: styles as markers like <b>..</b>, links <a href=..>, replacements applied.
	static std::string render(const std::string& text, const std::vector<DecorateOp>& ops);

	// ---- things the user does
	bool runCommand(const std::string& line, dcapi2_id hub = 0, dcapi2_id user = 0);
	bool clickMenu(int32_t menu, const std::string& label, dcapi2_id hub = 0, dcapi2_id user = 0);
	dcapi2_status userSetting(const std::string& key, const std::string& text);     // changes a declared setting, then CONFIG_CHANGED
	void runOnUi(std::function<void()> fn);                // run fn on the UI thread and wait for it
	std::vector<std::string> menuLabels(int32_t menu) const;
	std::vector<std::string> commandNames() const;

	// ---- what the plugin did
	std::vector<Sent> sent;                         // chat_send, pm_send, chat_local, hub_send_raw
	std::vector<Notice> notices;
	std::vector<std::string> sounds;
	std::vector<std::string> systemLog;             // host->log
	std::map<dcapi2_id, std::string> logTitles;
	std::map<dcapi2_id, std::vector<std::string>> logLines;
	std::vector<std::string> logLinesOf(const std::string& title) const;
	std::vector<HttpCall> httpCalls;                // requests, in order (completed ones stay listed)
	std::vector<std::string> queueOps;              // "priority <target> <n>", "remove <target>", "pause <target> <0|1>", ...
	std::vector<CallStatus> statusLog;              // every call that did not return OK
	std::vector<CallStatus> stoppingLog;            // calls answered E_STATE because the plugin was stopping (handles given back)
	size_t countStatus(dcapi2_status status) const;
	std::string lastNotification() const { return notices.empty() ? std::string() : notices.back().text; }
	void clearOutput();

	// HTTP: finish a request the plugin made.
	void completeHttp(dcapi2_id id, int32_t status, dcapi2_status error, const std::string& message, const std::string& body);
	bool httpPending(dcapi2_id id) const;

	// counters of callbacks, by thread
	std::set<std::thread::id> observerThreads, uiThreads, interceptThreads;
	std::mutex threadMutex;

	// Config (plugin side)
	bool hasConfig(const std::string& key) const;
	std::string configText(const std::string& key) const;
	void setConfigRaw(const std::string& key, const std::string& text, char type);   // preload a stored value ('s', 'i', 'b')
	size_t subscriptions() const;
	size_t registeredCommands() const;
	size_t registeredMenus() const;
	size_t openLogs() const;

	// The call limits of the real host, switched off for a test that wants to see what the plugin does without them.
	bool enforceNotifyLimit = true;

	// ---- the table (public so static C functions can reach the state)
	struct Impl;
	Impl* impl() { return impl_.get(); }

private:
	friend struct Impl;
	std::unique_ptr<Impl> impl_;
	dcapi2_plugin_desc desc_ {};
};

} // namespace mock

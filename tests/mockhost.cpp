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

#include "mockhost.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <regex>
#include <sstream>

#ifdef _WIN32
# define WIN32_LEAN_AND_MEAN
# include <windows.h>
#else
# include <dlfcn.h>
#endif

using std::string, std::stringstream, std::to_string;
using std::deque, std::initializer_list, std::map, std::pair, std::vector;
using std::make_shared, std::shared_ptr;
using std::atomic, std::condition_variable, std::lock_guard, std::mutex, std::promise, std::thread, std::unique_lock;
using std::find_if, std::stable_sort;
using std::function;
using std::error_code;
using std::ifstream, std::ios;
using std::regex, std::regex_search, std::smatch, std::sregex_iterator;
namespace chrono = std::chrono;
namespace this_thread = std::this_thread;

namespace fs = std::filesystem;

namespace mock {

static atomic<uint64_t> g_usedCaps { 0 }, g_listedCaps { 0 };        // across every Mock of the process: for the audit of what a plugin asks for
uint64_t usedCapabilities() { return g_usedCaps; }
uint64_t listedCapabilities() { return g_listedCaps; }
string capabilityNames(uint64_t mask) {
	static const pair<const char*, uint64_t> names[] = {
		{ "chat.read", DCAPI2_CAP_CHAT_READ }, { "chat.write", DCAPI2_CAP_CHAT_WRITE }, { "chat.intercept", DCAPI2_CAP_CHAT_INTERCEPT },
		{ "net.tap", DCAPI2_CAP_NET_TAP }, { "net.tap.credentials", DCAPI2_CAP_NET_TAP_CREDENTIALS }, { "net.intercept", DCAPI2_CAP_NET_INTERCEPT },
		{ "net.udp.send", DCAPI2_CAP_NET_UDP_SEND }, { "hub.read", DCAPI2_CAP_HUB_READ }, { "hub.control", DCAPI2_CAP_HUB_CONTROL },
		{ "queue.read", DCAPI2_CAP_QUEUE_READ }, { "queue.write", DCAPI2_CAP_QUEUE_WRITE }, { "http", DCAPI2_CAP_HTTP },
		{ "core.stats", DCAPI2_CAP_CORE_STATS }, { "ui.menu", DCAPI2_CAP_UI_MENU }, { "ui.view", DCAPI2_CAP_UI_VIEW },
		{ "ui.notify", DCAPI2_CAP_UI_NOTIFY }, { "ui.native", DCAPI2_CAP_UI_NATIVE },
	};
	string out;
	for(const auto& n: names) if(mask & n.second) out += (out.empty() ? "" : " ") + string(n.first);
	return out.empty() ? string("(none)") : out;
}

namespace {

// ---- the rules of the real host ---------------------------------------------------------------------------

bool validText(const char* data, size_t length) {
	size_t i = 0;
	while(i < length) {
		const auto c = static_cast<unsigned char>(data[i]);
		size_t extra;
		uint32_t code;
		if(c < 0x80) {
			if(c < 0x20 && c != '\t' && c != '\n' && c != '\r') return false;
			if(c == 0x7f) return false;
			++i;
			continue;
		}
		if(c >= 0xC2 && c <= 0xDF) { extra = 1; code = c & 0x1F; }
		else if(c >= 0xE0 && c <= 0xEF) { extra = 2; code = c & 0x0F; }
		else if(c >= 0xF0 && c <= 0xF4) { extra = 3; code = c & 0x07; }
		else return false;
		if(i + extra >= length) return false;
		for(size_t k = 1; k <= extra; ++k) {
			const auto cc = static_cast<unsigned char>(data[i + k]);
			if((cc & 0xC0) != 0x80) return false;
			code = (code << 6) | (cc & 0x3F);
		}
		if((extra == 2 && code < 0x800) || (extra == 3 && (code < 0x10000 || code > 0x10FFFF))) return false;
		if(code >= 0xD800 && code <= 0xDFFF) return false;
		i += extra + 1;
	}
	return true;
}

bool validSaveName(const string& name) {
	if(name.empty() || name.size() > 128 || name[0] == '.') return false;
	for(const auto c: name) {
		const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ' ';
		if(!ok) return false;
	}
	if(name.back() == '.' || name.back() == ' ') return false;
	string stem = name.substr(0, name.find('.'));
	for(auto& c: stem) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
	while(!stem.empty() && stem.back() == ' ') stem.pop_back();
	static const char* const reserved[] = { "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
		"lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9" };
	for(const auto r: reserved) if(stem == r) return false;
	return true;
}

bool isBase32(const string& s) {
	if(s.size() != 39) return false;
	for(const char c: s) if(!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7'))) return false;
	return true;
}

string lowered(string s) {
	for(auto& c: s) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
	return s;
}

// validPluginUuid: "{8-4-4-4-12}" in hex digits, either case.
bool validUuid(const string& s) {
	if(s.size() != 38 || s.front() != '{' || s.back() != '}') return false;
	for(size_t i = 1; i < 37; ++i) {
		const char c = s[i];
		if(i == 9 || i == 14 || i == 19 || i == 24) { if(c != '-') return false; continue; }
		if(!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
	}
	return true;
}

// The addresses udp_send takes (Util::isSafePeerEndpoint without a hub: public addresses only). A small parser of the two forms
// inet_pton reads, so that the mock needs no socket library.
bool parseIp4(const string& s, uint8_t out[4]) {
	size_t i = 0;
	for(int part = 0; part < 4; ++part) {
		if(part > 0) { if(i >= s.size() || s[i] != '.') return false; ++i; }
		const size_t from = i;
		unsigned value = 0;
		while(i < s.size() && s[i] >= '0' && s[i] <= '9' && i - from < 3) value = value * 10 + static_cast<unsigned>(s[i++] - '0');
		if(i == from || value > 255 || (i - from > 1 && s[from] == '0')) return false;
		out[part] = static_cast<uint8_t>(value);
	}
	return i == s.size();
}
bool parseIp6(const string& s, uint8_t out[16]) {
	uint16_t head[8] = {}, tail[8] = {};
	size_t heads = 0, tails = 0, i = 0;
	bool gap = false;
	if(s.compare(0, 2, "::") == 0) { gap = true; i = 2; }
	while(i < s.size()) {
		if(heads + tails >= 8) return false;
		// An IPv4 address as the last 32 bits.
		const size_t dot = s.find('.', i);
		if(dot != string::npos && s.find(':', i) == string::npos) {
			uint8_t v4[4];
			if(!parseIp4(s.substr(i), v4) || heads + tails > 6) return false;
			uint16_t* group = gap ? tail : head;
			size_t& count = gap ? tails : heads;
			group[count++] = static_cast<uint16_t>(v4[0] << 8 | v4[1]);
			group[count++] = static_cast<uint16_t>(v4[2] << 8 | v4[3]);
			i = s.size();
			break;
		}
		unsigned value = 0;
		size_t digits = 0;
		while(i < s.size() && digits < 4 && isxdigit(static_cast<unsigned char>(s[i]))) {
			const char c = static_cast<char>(tolower(static_cast<unsigned char>(s[i++])));
			value = value * 16 + static_cast<unsigned>(c <= '9' ? c - '0' : c - 'a' + 10);
			++digits;
		}
		if(!digits) return false;
		(gap ? tail[tails++] : head[heads++]) = static_cast<uint16_t>(value);
		if(i == s.size()) break;
		if(s[i] != ':') return false;
		++i;
		if(i < s.size() && s[i] == ':') {
			if(gap) return false;
			gap = true;
			++i;
		} else if(i == s.size()) {
			return false;
		}
	}
	if(gap ? heads + tails > 7 : heads != 8) return false;
	uint16_t groups[8] = {};
	for(size_t k = 0; k < heads; ++k) groups[k] = head[k];
	for(size_t k = 0; k < tails; ++k) groups[8 - tails + k] = tail[k];
	for(size_t k = 0; k < 8; ++k) { out[2 * k] = static_cast<uint8_t>(groups[k] >> 8); out[2 * k + 1] = static_cast<uint8_t>(groups[k] & 0xFF); }
	return true;
}
bool publicAddress(const string& ip) {
	uint8_t a[16];
	if(parseIp4(ip, a)) {
		const uint32_t v = uint32_t(a[0]) << 24 | uint32_t(a[1]) << 16 | uint32_t(a[2]) << 8 | a[3];
		if(v == 0 || v == 0xFFFFFFFFu || (v & 0xF0000000u) == 0xE0000000u || (v & 0xF0000000u) == 0xF0000000u) return false;
		if((v & 0xFF000000u) == 0x7F000000u || (v & 0xFFFF0000u) == 0xA9FE0000u) return false;        // loopback, link-local
		if((v & 0xFF000000u) == 0x0A000000u || (v & 0xFFF00000u) == 0xAC100000u || (v & 0xFFFF0000u) == 0xC0A80000u) return false;
		return true;
	}
	if(parseIp6(ip, a)) {
		bool zero = true;
		for(int k = 0; k < 16; ++k) if(a[k]) zero = false;
		if(zero) return false;                                                      // unspecified
		if(a[0] == 0xFF) return false;                                              // multicast
		bool firstTenZero = true;
		for(int k = 0; k < 10; ++k) if(a[k]) firstTenZero = false;
		if(firstTenZero && ((a[10] == 0xFF && a[11] == 0xFF) || (a[10] == 0 && a[11] == 0))) return false;     // v4-mapped, v4-compatible, ::1
		if(a[0] == 0xFE && (a[1] & 0xC0) == 0x80) return false;                    // link-local
		if((a[0] & 0xFE) == 0xFC) return false;                                     // unique local
		return true;
	}
	return false;
}

// Chat as a hub sends it, for what an emulated line shows to observers.
string adcUnescape(const string& s) {
	string out;
	for(size_t i = 0; i < s.size(); ++i) {
		if(s[i] == '\\' && i + 1 < s.size()) {
			const char n = s[++i];
			out += n == 's' ? ' ' : n == 'n' ? '\n' : n;
		} else {
			out += s[i];
		}
	}
	return out;
}
string nmdcUnescape(string s) {
	const pair<const char*, const char*> table[] = { { "&#36;", "$" }, { "&#124;", "|" }, { "&amp;", "&" } };
	for(const auto& t: table) {
		for(size_t pos = 0; (pos = s.find(t.first, pos)) != string::npos; ) { s.replace(pos, strlen(t.first), t.second); pos += strlen(t.second); }
	}
	return s;
}

// The credentials the host removes from what a plugin without net.tap.credentials may see.
bool redactNetLine(bool nmdc, const char* data, size_t length, string& out) {
	if(nmdc) {
		static const char prefix[] = "$MyPass ";
		if(length >= sizeof(prefix) - 1 && memcmp(data, prefix, sizeof(prefix) - 1) == 0) { out = "$MyPass *"; return true; }
		return false;
	}
	const bool password = length >= 5 && memcmp(data, "HPAS ", 5) == 0;
	bool changed = false;
	string result;
	size_t i = 0;
	bool first = true;
	for(;;) {
		size_t j = i;
		while(j < length && data[j] != ' ') ++j;
		const char* token = data + i;
		const size_t size = j - i;
		if(!first && size > 0 && password) { result += '*'; changed = true; }
		else if(!first && size > 2 && ((token[0] == 'P' && token[1] == 'D') || (token[0] == 'K' && token[1] == 'Y'))) { result.append(token, 2); result += '*'; changed = true; }
		else result.append(token, size);
		if(j >= length) break;
		result += ' ';
		i = j + 1;
		first = false;
	}
	if(changed) out = std::move(result);
	return changed;
}

struct Window {
	mutex lock;
	deque<chrono::steady_clock::time_point> hits;
	bool allow(size_t count, int64_t windowMs) {
		lock_guard<mutex> guard(lock);
		const auto now = chrono::steady_clock::now();
		while(!hits.empty() && now - hits.front() > chrono::milliseconds(windowMs)) hits.pop_front();
		if(hits.size() >= count) return false;
		hits.push_back(now);
		return true;
	}
};

uint64_t capabilityBit(const string& name) {
	static const map<string, uint64_t> bits = {
		{ "chat.read", DCAPI2_CAP_CHAT_READ }, { "chat.write", DCAPI2_CAP_CHAT_WRITE }, { "chat.intercept", DCAPI2_CAP_CHAT_INTERCEPT },
		{ "net.tap", DCAPI2_CAP_NET_TAP }, { "net.tap.credentials", DCAPI2_CAP_NET_TAP_CREDENTIALS }, { "net.intercept", DCAPI2_CAP_NET_INTERCEPT },
		{ "net.udp.send", DCAPI2_CAP_NET_UDP_SEND }, { "hub.read", DCAPI2_CAP_HUB_READ }, { "hub.control", DCAPI2_CAP_HUB_CONTROL },
		{ "queue.read", DCAPI2_CAP_QUEUE_READ }, { "queue.write", DCAPI2_CAP_QUEUE_WRITE }, { "http", DCAPI2_CAP_HTTP },
		{ "core.stats", DCAPI2_CAP_CORE_STATS }, { "ui.menu", DCAPI2_CAP_UI_MENU }, { "ui.view", DCAPI2_CAP_UI_VIEW },
		{ "ui.notify", DCAPI2_CAP_UI_NOTIFY }, { "ui.native", DCAPI2_CAP_UI_NATIVE },
	};
	const auto found = bits.find(name);
	return found == bits.end() ? 0 : found->second;
}

struct EventInfo { uint64_t observe, intercept; bool interceptOnly; };
bool eventInfo(int32_t event, EventInfo& out) {
	switch(event) {
	case DCAPI2_EV_CHAT_IN: case DCAPI2_EV_CHAT_OUT: case DCAPI2_EV_PM_IN: case DCAPI2_EV_PM_OUT:
		out = { DCAPI2_CAP_CHAT_READ, DCAPI2_CAP_CHAT_INTERCEPT, false }; return true;
	case DCAPI2_EV_CHAT_DECORATE: out = { 0, DCAPI2_CAP_CHAT_INTERCEPT, true }; return true;
	case DCAPI2_EV_NET_HUB_IN: case DCAPI2_EV_NET_HUB_OUT: case DCAPI2_EV_NET_PEER_IN: case DCAPI2_EV_NET_PEER_OUT:
	case DCAPI2_EV_NET_UDP_IN: case DCAPI2_EV_NET_UDP_OUT:
		out = { DCAPI2_CAP_NET_TAP, DCAPI2_CAP_NET_INTERCEPT, false }; return true;
	case DCAPI2_EV_HUB_ONLINE: case DCAPI2_EV_HUB_OFFLINE: case DCAPI2_EV_USER_ONLINE: case DCAPI2_EV_USER_OFFLINE:
		out = { DCAPI2_CAP_HUB_READ, 0, false }; return true;
	case DCAPI2_EV_QUEUE_ADDED: case DCAPI2_EV_QUEUE_MOVED: case DCAPI2_EV_QUEUE_REMOVED: case DCAPI2_EV_QUEUE_FINISHED:
		out = { DCAPI2_CAP_QUEUE_READ, 0, false }; return true;
	case DCAPI2_EV_TIMER_SECOND: case DCAPI2_EV_TIMER_MINUTE: case DCAPI2_EV_UI_READY: case DCAPI2_EV_CONFIG_CHANGED:
		out = { 0, 0, false }; return true;
	default: return false;
	}
}

struct Decl {
	string key, type, def;
	bool hasDef = false, hasRange = false;
	int64_t min = 0, max = 0;
	vector<string> choices;
};
struct Entry { char kind = 's'; string text; int64_t number = 0; };

string attribute(const string& tag, const string& name, bool& found) {
	const regex re("\\b" + name + "=\"([^\"]*)\"");
	smatch m;
	found = regex_search(tag, m, re);
	return found ? m[1].str() : string();
}

string unescapeXml(string s) {
	const pair<const char*, const char*> table[] = { { "&lt;", "<" }, { "&gt;", ">" }, { "&quot;", "\"" }, { "&apos;", "'" }, { "&amp;", "&" } };
	for(const auto& t: table) {
		for(size_t pos = 0; (pos = s.find(t.first, pos)) != string::npos; ) { s.replace(pos, strlen(t.first), t.second); pos += strlen(t.second); }
	}
	return s;
}

} // namespace

// ---- the state ---------------------------------------------------------------------------------------------

struct Sub {
	dcapi2_id id = 0;
	int32_t event = 0;
	bool interceptor = false, published = false;
	dcapi2_observer_fn observer = nullptr;
	dcapi2_intercept_fn intercept = nullptr;
	void* user = nullptr;
	uint32_t maxPayload = 0;
	atomic<bool> removed { false };
	atomic<int> running { 0 };
};

// As in the host: a call is counted first and `removed` looked at after, so an unsubscribe that has begun either sees the call
// (and waits for it) or the call sees the unsubscribe (and does not run).
bool enterSub(Sub& s) {
	++s.running;
	if(!s.removed) return true;
	--s.running;
	return false;
}
// The interceptor this thread is inside (the host lets an interceptor unsubscribe itself without waiting for itself).
thread_local const Sub* insideIntercept = nullptr;
struct InterceptScope {
	explicit InterceptScope(Sub& s) : sub(s), previous(insideIntercept) { insideIntercept = &s; }
	~InterceptScope() { insideIntercept = previous; --sub.running; }
	Sub& sub;
	const Sub* previous;
};
struct CommandRec { dcapi2_id id; string name, help; dcapi2_command_fn fn; void* user; };
struct MenuRec { dcapi2_id id; int32_t menu; string label; dcapi2_menu_fn fn; void* user; };
struct PendingHttp { HttpCall call; bool done = false; };

struct Mock::Impl {
	Mock& m;
	Options opt;
	explicit Impl(Mock& mock, Options o) : m(mock), opt(std::move(o)) {}

	// library
#ifdef _WIN32
	HMODULE lib = nullptr;
#else
	void* lib = nullptr;
#endif
	dcapi2_plugin_describe_fn fnDescribe = nullptr;
	dcapi2_plugin_start_fn fnStart = nullptr;
	dcapi2_plugin_stop_fn fnStop = nullptr;

	// manifest
	vector<Decl> decls;
	vector<string> hosts;

	mutex mtx;                                  // the ledger
	atomic<dcapi2_id> nextId { 1 };
	vector<shared_ptr<Sub>> subs;
	vector<CommandRec> commands;
	vector<MenuRec> menus;
	vector<dcapi2_id> views;
	map<string, Entry> config;
	map<dcapi2_id, Hub> hubs;
	map<dcapi2_id, User> users;
	map<string, QueueItem> queue;
	map<dcapi2_id, Peer> peers;
	vector<PendingHttp> https;
	bool uiReady = false;
	// dcapi2.ui.win32 post(): a call runs only while the plugin runs, and a stop waits for one that has begun (as the host's
	// session counts calls in flight).
	atomic<bool> accepting { false };
	atomic<int> inflight { 0 };
	uint32_t uiFlags = 0;
	Window sendRate, queueRate, hubRate, notifyRate, viewRate, logRate;

	// dispatcher thread
	mutex qmutex;
	condition_variable qcv, idlecv;
	deque<function<void()>> tasks;
	bool busy = false, quitDispatcher = false;
	thread dispatcher;
	size_t queued = 0, droppedTotal = 0;

	// UI thread
	mutex umutex;
	condition_variable ucv;
	deque<function<void()>> uiTasks;
	bool quitUi = false;
	thread uiThread;

	dcapi2_session* session() { return reinterpret_cast<dcapi2_session*>(&m); }
	static Mock* from(dcapi2_session* s) { return reinterpret_cast<Mock*>(s); }

	bool granted(uint64_t cap) const { g_usedCaps |= cap; return cap == 0 || (m.grantedCaps & cap) != 0; }

	mutex smutex;                                 // the status log alone: note() is called with the ledger locked
	dcapi2_status note(const char* fn, dcapi2_status status) {
		if(status != DCAPI2_OK) {
			lock_guard<mutex> lock(smutex);
			// Once stop has begun the host has revoked everything, so the plugin giving its handles back is answered E_STATE:
			// that is how it is meant to go and is kept apart, for a test that wants to see what the plugin did while stopping.
			if(status == DCAPI2_E_STATE && m.state == Mock::Stopping) m.stoppingLog.push_back({ fn, status });
			else m.statusLog.push_back({ fn, status });
		}
		return status;
	}

	// enter(): the state and the capability, as the host checks them.
	dcapi2_status enter(uint64_t cap, bool allowStarting = true) {
		const Mock::State st = m.state;
		if(st != Mock::Running && !(allowStarting && st == Mock::Starting)) return DCAPI2_E_STATE;
		if(!granted(cap)) return DCAPI2_E_DENIED;
		return DCAPI2_OK;
	}

	dcapi2_status readStr(const dcapi2_str& in, size_t max, string& out, bool text = true) {
		if(in.len && !in.data) return DCAPI2_E_ARG;
		if(in.len > max) return DCAPI2_E_LIMIT;
		if(text && in.len && !validText(in.data, in.len)) return DCAPI2_E_ARG;
		out.assign(in.data ? in.data : "", in.len);
		return DCAPI2_OK;
	}
	dcapi2_status readBytes(const dcapi2_bytes& in, size_t max, string& out) {
		if(in.len && !in.data) return DCAPI2_E_ARG;
		if(in.len > max) return DCAPI2_E_LIMIT;
		out.assign(reinterpret_cast<const char*>(in.data), in.len);
		return DCAPI2_OK;
	}

	// packed records
	struct Field { size_t offset; const string* text; };
	template<class T> dcapi2_status fill(const T& base, initializer_list<Field> fields, void* buf, size_t cap, size_t* needed) {
		size_t total = sizeof(T);
		for(const auto& f: fields) total += f.text->size() + 1;
		total = (total + 7) & ~size_t(7);
		if(needed) *needed = total;
		if(buf && (reinterpret_cast<uintptr_t>(buf) % 8) != 0) return DCAPI2_E_ARG;
		if(!buf || cap < total) return DCAPI2_E_BUFFER;
		auto* out = static_cast<char*>(buf);
		memcpy(out, &base, sizeof(T));
		size_t at = sizeof(T);
		for(const auto& f: fields) {
			memcpy(out + at, f.text->data(), f.text->size());
			out[at + f.text->size()] = 0;
			dcapi2_str ref { out + at, f.text->size() };
			memcpy(out + f.offset, &ref, sizeof(ref));
			at += f.text->size() + 1;
		}
		return DCAPI2_OK;
	}

	// dispatcher
	void startThreads() {
		quitDispatcher = quitUi = false;
		dispatcher = thread([this] {
			for(;;) {
				function<void()> task;
				{
					unique_lock<mutex> lock(qmutex);
					busy = false;
					idlecv.notify_all();
					qcv.wait(lock, [&] { return quitDispatcher || !tasks.empty(); });
					if(tasks.empty() && quitDispatcher) return;
					task = std::move(tasks.front());
					tasks.pop_front();
					busy = true;
				}
				{ lock_guard<mutex> lock(m.threadMutex); m.observerThreads.insert(this_thread::get_id()); }
				task();
			}
		});
		uiThread = thread([this] {
			for(;;) {
				function<void()> task;
				{
					unique_lock<mutex> lock(umutex);
					ucv.wait(lock, [&] { return quitUi || !uiTasks.empty(); });
					if(uiTasks.empty() && quitUi) return;
					task = std::move(uiTasks.front());
					uiTasks.pop_front();
				}
				{ lock_guard<mutex> lock(m.threadMutex); m.uiThreads.insert(this_thread::get_id()); }
				task();
			}
		});
	}
	void stopThreads() {
		{ lock_guard<mutex> lock(qmutex); quitDispatcher = true; }
		qcv.notify_all();
		if(dispatcher.joinable()) dispatcher.join();
		{ lock_guard<mutex> lock(umutex); quitUi = true; }
		ucv.notify_all();
		if(uiThread.joinable()) uiThread.join();
	}
	void post(function<void()> task) {
		lock_guard<mutex> lock(qmutex);
		if(tasks.size() >= 20000) { ++droppedTotal; return; }
		tasks.push_back(std::move(task));
		qcv.notify_one();
	}
	void sync() {
		unique_lock<mutex> lock(qmutex);
		idlecv.wait(lock, [&] { return tasks.empty() && !busy; });
	}
	void onUi(function<void()> fn) {
		auto done = make_shared<promise<void>>();
		auto future = done->get_future();
		{
			lock_guard<mutex> lock(umutex);
			uiTasks.push_back([fn = std::move(fn), done] { fn(); done->set_value(); });
		}
		ucv.notify_one();
		future.get();
	}

	// Queue one observer callback.
	void deliver(int32_t event, const function<void(Sub&)>& call) {
		vector<shared_ptr<Sub>> targets;
		{
			lock_guard<mutex> lock(mtx);
			for(const auto& s: subs) if(s->published && !s->interceptor && s->event == event && !s->removed) targets.push_back(s);
		}
		for(const auto& s: targets) {
			post([this, s, call] {
				if(m.state != Mock::Running || !enterSub(*s)) return;
				call(*s);
				--s->running;
			});
		}
	}
	vector<shared_ptr<Sub>> interceptors(int32_t event) {
		vector<shared_ptr<Sub>> out;
		lock_guard<mutex> lock(mtx);
		for(const auto& s: subs) if(s->published && s->interceptor && s->event == event && !s->removed) out.push_back(s);
		return out;
	}

	// ---- the interceptor context (as in the host)
	struct Ctx : dcapi2_intercept_ctx {
		enum class Kind { Chat, Net, Decorate };
		Kind kind;
		const string* original;
		vector<DecorateOp>* ops;
		string text, bytes;
		bool hasText = false, hasBytes = false;
		Ctx(Kind k, const string* o = nullptr, vector<DecorateOp>* p = nullptr) : kind(k), original(o), ops(p) {
			size = sizeof(dcapi2_intercept_ctx);
			reserved = 0;
			set_text = &Ctx::setText; set_bytes = &Ctx::setBytes; style = &Ctx::setStyle; link = &Ctx::setLink; replace_range = &Ctx::replaceRange;
		}
		static Ctx* self(dcapi2_intercept_ctx* c) { return static_cast<Ctx*>(c); }
		static dcapi2_status setText(dcapi2_intercept_ctx* c, dcapi2_str v) {
			auto* x = self(c);
			if(x->kind != Kind::Chat) return DCAPI2_E_TYPE;
			if(v.len && !v.data) return DCAPI2_E_ARG;
			if(v.len > 256 * 1024) return DCAPI2_E_LIMIT;
			if(!validText(v.data, v.len)) return DCAPI2_E_ARG;
			x->text.assign(v.data ? v.data : "", v.len); x->hasText = true;
			return DCAPI2_OK;
		}
		static dcapi2_status setBytes(dcapi2_intercept_ctx* c, dcapi2_bytes v) {
			auto* x = self(c);
			if(x->kind != Kind::Net) return DCAPI2_E_TYPE;
			if(v.len && !v.data) return DCAPI2_E_ARG;
			if(v.len > 1024 * 1024) return DCAPI2_E_LIMIT;
			x->bytes.assign(reinterpret_cast<const char*>(v.data), v.len); x->hasBytes = true;
			return DCAPI2_OK;
		}
		static bool boundary(const string& t, uint32_t p) { return p == 0 || p >= t.size() || (static_cast<unsigned char>(t[p]) & 0xC0) != 0x80; }
		dcapi2_status checkRange(uint32_t s, uint32_t e) const {
			if(kind != Kind::Decorate || !original || !ops) return DCAPI2_E_TYPE;
			if(s >= e || e > original->size()) return DCAPI2_E_ARG;
			if(!boundary(*original, s) || !boundary(*original, e)) return DCAPI2_E_ARG;
			if(ops->size() >= 512) return DCAPI2_E_LIMIT;
			return DCAPI2_OK;
		}
		static dcapi2_status setStyle(dcapi2_intercept_ctx* c, uint32_t s, uint32_t e, int32_t st, uint32_t arg) {
			auto* x = self(c);
			if(auto r = x->checkRange(s, e)) return r;
			if(st < DCAPI2_STYLE_BOLD || st > DCAPI2_STYLE_BACKGROUND) return DCAPI2_E_ARG;
			if((st == DCAPI2_STYLE_COLOR || st == DCAPI2_STYLE_BACKGROUND) && arg > 0xFFFFFFu) return DCAPI2_E_ARG;
			x->ops->push_back({ DecorateOp::Style, s, e, st, arg, string() });
			return DCAPI2_OK;
		}
		static bool allowedLink(const string& url) {
			if(url.empty() || url.size() > 2048 || !validText(url.data(), url.size())) return false;
			for(const auto ch: url) if(ch == ' ' || ch == '"' || ch == '\'' || ch == '<' || ch == '>' || ch == '\\' || ch == '\t' || ch == '\r' || ch == '\n') return false;
			const auto colon = url.find(':');
			if(colon == string::npos || colon == 0 || colon > 8) return false;
			const auto scheme = lowered(url.substr(0, colon));
			for(const char* a: { "http", "https", "magnet", "dchub", "nmdcs", "adc", "adcs" }) if(scheme == a) return true;
			return false;
		}
		static dcapi2_status setLink(dcapi2_intercept_ctx* c, uint32_t s, uint32_t e, dcapi2_str url) {
			auto* x = self(c);
			if(auto r = x->checkRange(s, e)) return r;
			if(url.len && !url.data) return DCAPI2_E_ARG;
			string target(url.data ? url.data : "", url.len);
			if(!allowedLink(target)) return DCAPI2_E_ARG;
			x->ops->push_back({ DecorateOp::Link, s, e, 0, 0, std::move(target) });
			return DCAPI2_OK;
		}
		static dcapi2_status replaceRange(dcapi2_intercept_ctx* c, uint32_t s, uint32_t e, dcapi2_str v) {
			auto* x = self(c);
			if(auto r = x->checkRange(s, e)) return r;
			if(v.len && !v.data) return DCAPI2_E_ARG;
			if(v.len > 4096 || !validText(v.data, v.len)) return DCAPI2_E_ARG;
			for(const auto& op: *x->ops) if(op.type == DecorateOp::Replace && s < op.end && op.start < e) return DCAPI2_E_ARG;
			x->ops->push_back({ DecorateOp::Replace, s, e, 0, 0, string(v.data ? v.data : "", v.len) });
			return DCAPI2_OK;
		}
	};

	// ---- config
	const Decl* decl(const string& key) const { for(const auto& d: decls) if(d.key == key) return &d; return nullptr; }
	static bool parseInt(const string& s, int64_t& out) {
		if(s.empty()) return false;
		char* end = nullptr;
		errno = 0;
		const long long v = strtoll(s.c_str(), &end, 10);
		if(errno || end != s.c_str() + s.size()) return false;
		out = v;
		return true;
	}
	bool find(const string& key, Entry& out) {
		auto i = config.find(key);
		if(i != config.end()) { out = i->second; return true; }
		if(const auto* d = decl(key)) {
			if(!d->hasDef) return false;
			if(d->type == "bool") { out.kind = 'b'; if(d->def == "1" || d->def == "true") out.number = 1; else if(d->def == "0" || d->def == "false") out.number = 0; else return false; return true; }
			if(d->type == "int") { out.kind = 'i'; return parseInt(d->def, out.number); }
			out.kind = 's'; out.text = d->def; return true;
		}
		return false;
	}
	static char kindOf(const Decl& d) { return d.type == "bool" ? 'b' : d.type == "int" ? 'i' : 's'; }
	static bool validKey(const string& k) {
		if(k.empty() || k.size() > 64) return false;
		for(const char c: k) if(!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-')) return false;
		return true;
	}
	dcapi2_status cfgPrologue(dcapi2_str key, string& name) {
		if(auto st = enter(0)) return st;
		if(auto st = readStr(key, 64, name)) return st;
		if(!validKey(name)) return DCAPI2_E_ARG;
		return DCAPI2_OK;
	}
	dcapi2_status cfgStore(const string& key, Entry e) {
		if(config.size() >= 256 && !config.count(key)) return DCAPI2_E_LIMIT;
		size_t total = 0;
		for(const auto& kv: config) if(kv.first != key) total += kv.first.size() + kv.second.text.size() + 16;
		if(total + key.size() + e.text.size() + 16 > 1024 * 1024) return DCAPI2_E_LIMIT;
		config[key] = std::move(e);
		return DCAPI2_OK;
	}
};

// ---- the host table ------------------------------------------------------------------------------------------

namespace {

Mock::Impl& impl(dcapi2_session* s) { return *reinterpret_cast<Mock*>(s)->impl(); }

dcapi2_status h_host_info(dcapi2_session* s, dcapi2_host_info* out) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return I.note("host_info", st);
	if(!out || out->size < 8) return I.note("host_info", DCAPI2_E_ARG);
	static const string name = "Mock host", version = "0.0", platform = "pe-x64", locale = "en";
	dcapi2_host_info info {};
	info.size = static_cast<uint32_t>(std::min<size_t>(out->size, sizeof(info)));
	info.flags = I.opt.ui ? DCAPI2_HOSTF_UI : DCAPI2_HOSTF_DAEMON;
	info.api_major = DCAPI2_MAJOR; info.api_minor = DCAPI2_MINOR;
	info.host_name = { name.c_str(), name.size() };
	info.host_version = { version.c_str(), version.size() };
	info.platform = { platform.c_str(), platform.size() };
	info.locale = { locale.c_str(), locale.size() };
	info.install_dir = { I.opt.installDir.c_str(), I.opt.installDir.size() };
	info.data_dir = { I.opt.dataDir.c_str(), I.opt.dataDir.size() };
	memcpy(out, &info, info.size);
	return DCAPI2_OK;
}

void h_log(dcapi2_session* s, int32_t, dcapi2_str text) {
	auto& I = impl(s);
	if(I.enter(0)) return;
	if(!I.logRate.allow(50, 1000)) return;
	string line;
	if(I.readStr(text, 4096, line)) { I.note("log", DCAPI2_E_ARG); return; }
	lock_guard<mutex> lock(I.mtx);
	I.m.systemLog.push_back(line);
}

extern const dcapi2_ui uiTable;
extern const dcapi2_ui_win32 win32Table;

const void* h_extension(dcapi2_session* s, const char* name, uint32_t minVersion) {
	auto& I = impl(s);
	if(I.enter(0) || !name) return nullptr;
	const string wanted(name);
	if(wanted == DCAPI2_EXT_UI) {
		if(!I.opt.ui || minVersion > 1) return nullptr;
		if((I.m.grantedCaps & (DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY)) == 0) return nullptr;
		return &uiTable;
	}
	if(wanted == DCAPI2_EXT_UI_WIN32) {
		if(!I.opt.ui || !I.opt.win32 || minVersion > 1 || !I.granted(DCAPI2_CAP_UI_NATIVE)) return nullptr;
		return &win32Table;
	}
	return nullptr;
}

dcapi2_status h_plugin_running(dcapi2_session* s, dcapi2_str uuid, int32_t* running) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return I.note("plugin_running", st);
	string text;
	if(!running) return I.note("plugin_running", DCAPI2_E_ARG);
	if(auto st = I.readStr(uuid, 64, text)) return I.note("plugin_running", st);
	if(!validUuid(text)) return I.note("plugin_running", DCAPI2_E_ARG);
	const string canonical = lowered(text);
	if(canonical == lowered(I.m.manifestUuid)) { *running = I.m.state == Mock::Running ? 1 : 0; return DCAPI2_OK; }
	bool found = false;
	for(const auto& other: I.opt.runningPlugins) if(lowered(other) == canonical) found = true;
	*running = found ? 1 : 0;
	return DCAPI2_OK;
}

dcapi2_status subscribe(dcapi2_session* s, int32_t event, bool interceptor, const dcapi2_observe_opts* opts, dcapi2_observer_fn observer,
	dcapi2_intercept_fn fn, void* user, dcapi2_id* out)
{
	auto& I = impl(s);
	const char* name = interceptor ? "intercept" : "observe";
	if(!out || (interceptor ? !fn : !observer)) return I.note(name, DCAPI2_E_ARG);
	EventInfo info;
	if(!eventInfo(event, info) || event == DCAPI2_EV_DROPPED) return I.note(name, DCAPI2_E_ARG);
	const uint64_t cap = interceptor ? info.intercept : info.observe;
	if(interceptor ? cap == 0 : info.interceptOnly) return I.note(name, DCAPI2_E_UNSUPPORTED);
	if(auto st = I.enter(cap)) return I.note(name, st);
	auto sub = make_shared<Sub>();
	sub->id = I.nextId++;
	sub->event = event; sub->interceptor = interceptor; sub->observer = observer; sub->intercept = fn; sub->user = user;
	if(!interceptor && opts && DCAPI2_HAS(opts, dcapi2_observe_opts, max_payload)) sub->maxPayload = std::min<uint32_t>(opts->max_payload, 1u << 20);
	bool replay = false;
	{
		lock_guard<mutex> lock(I.mtx);
		if(I.m.state != Mock::Running && I.m.state != Mock::Starting) return I.note(name, DCAPI2_E_STATE);
		if(I.subs.size() >= 128) return I.note(name, DCAPI2_E_LIMIT);
		if(interceptor) {
			size_t count = 0;
			for(const auto& other: I.subs) if(other->interceptor && other->event == event) ++count;
			if(count >= 16) return I.note(name, DCAPI2_E_LIMIT);
		}
		sub->published = I.m.state == Mock::Running;
		I.subs.push_back(sub);
		replay = sub->published && !interceptor && event == DCAPI2_EV_UI_READY && I.uiReady;
	}
	if(replay) {
		const uint32_t flags = I.uiFlags;
		I.post([sub, &I, flags] {
			if(!enterSub(*sub)) return;
			dcapi2_ui_event ev {}; ev.size = sizeof(ev); ev.flags = flags;
			sub->observer(I.session(), sub->user, DCAPI2_EV_UI_READY, &ev); --sub->running;
		});
	}
	*out = sub->id;
	return DCAPI2_OK;
}
dcapi2_status h_observe(dcapi2_session* s, int32_t event, const dcapi2_observe_opts* opts, dcapi2_observer_fn fn, void* user, dcapi2_id* out) {
	return subscribe(s, event, false, opts, fn, nullptr, user, out);
}
dcapi2_status h_intercept(dcapi2_session* s, int32_t event, dcapi2_intercept_fn fn, void* user, dcapi2_id* out) {
	return subscribe(s, event, true, nullptr, nullptr, fn, user, out);
}
dcapi2_status h_unsubscribe(dcapi2_session* s, dcapi2_id id) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return I.note("unsubscribe", st);
	shared_ptr<Sub> found;
	{
		lock_guard<mutex> lock(I.mtx);
		auto it = find_if(I.subs.begin(), I.subs.end(), [&](const auto& x) { return x->id == id; });
		if(it == I.subs.end()) return I.note("unsubscribe", DCAPI2_E_STALE);
		found = *it;
		I.subs.erase(it);
	}
	found->removed = true;
	// As in the host: do not return while the callback runs on another thread (the plugin frees what it uses once this returns).
	// An observer may unsubscribe from the dispatcher thread, and an interceptor itself, without waiting for its own call.
	const bool own = found->interceptor ? insideIntercept == found.get() : this_thread::get_id() == I.dispatcher.get_id();
	const auto until = chrono::steady_clock::now() + chrono::seconds(5);
	while(found->running.load() > (own ? 1 : 0) && chrono::steady_clock::now() < until) this_thread::sleep_for(chrono::milliseconds(1));
	return DCAPI2_OK;
}

dcapi2_status h_register_command(dcapi2_session* s, dcapi2_str name, dcapi2_str help, dcapi2_command_fn fn, void* user, dcapi2_id* out) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return I.note("register_command", st);
	if(!fn || !out) return I.note("register_command", DCAPI2_E_ARG);
	string n, h;
	if(auto st = I.readStr(name, 32, n)) return I.note("register_command", st);
	if(auto st = I.readStr(help, 256, h)) return I.note("register_command", st);
	n = lowered(n);
	if(n.empty()) return I.note("register_command", DCAPI2_E_ARG);
	for(const char c: n) if(!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return I.note("register_command", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	if(I.commands.size() >= 64) return I.note("register_command", DCAPI2_E_LIMIT);
	for(const auto& c: I.commands) if(c.name == n) return I.note("register_command", DCAPI2_E_EXISTS);
	if(n == "help" || n == "me" || n == "clear") return I.note("register_command", DCAPI2_E_EXISTS);   // the program's own
	const auto id = I.nextId++;
	I.commands.push_back({ id, n, h, fn, user });
	*out = id;
	return DCAPI2_OK;
}
dcapi2_status h_unregister_command(dcapi2_session* s, dcapi2_id id) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return I.note("unregister_command", st);
	lock_guard<mutex> lock(I.mtx);
	auto it = find_if(I.commands.begin(), I.commands.end(), [&](const auto& c) { return c.id == id; });
	if(it == I.commands.end()) return I.note("unregister_command", DCAPI2_E_STALE);
	I.commands.erase(it);
	return DCAPI2_OK;
}

dcapi2_status h_cfg_get_str(dcapi2_session* s, dcapi2_str key, char* buf, size_t cap, size_t* needed) {
	auto& I = impl(s);
	string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_get_str", st);
	lock_guard<mutex> lock(I.mtx);
	Entry e;
	if(!I.find(name, e)) return I.note("cfg_get_str", DCAPI2_E_NOTFOUND);
	if(e.kind != 's') return I.note("cfg_get_str", DCAPI2_E_TYPE);
	if(needed) *needed = e.text.size() + 1;
	if(!buf || cap < e.text.size() + 1) return DCAPI2_E_BUFFER;      // the caller asked for the size: not a mistake
	memcpy(buf, e.text.data(), e.text.size());
	buf[e.text.size()] = 0;
	return DCAPI2_OK;
}
dcapi2_status h_cfg_get_i64(dcapi2_session* s, dcapi2_str key, int64_t* out) {
	auto& I = impl(s);
	string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_get_i64", st);
	if(!out) return I.note("cfg_get_i64", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	Entry e;
	if(!I.find(name, e)) return I.note("cfg_get_i64", DCAPI2_E_NOTFOUND);
	if(e.kind != 'i') return I.note("cfg_get_i64", DCAPI2_E_TYPE);
	*out = e.number;
	return DCAPI2_OK;
}
dcapi2_status h_cfg_get_bool(dcapi2_session* s, dcapi2_str key, int32_t* out) {
	auto& I = impl(s);
	string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_get_bool", st);
	if(!out) return I.note("cfg_get_bool", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	Entry e;
	if(!I.find(name, e)) return I.note("cfg_get_bool", DCAPI2_E_NOTFOUND);
	if(e.kind != 'b') return I.note("cfg_get_bool", DCAPI2_E_TYPE);
	*out = e.number ? 1 : 0;
	return DCAPI2_OK;
}
dcapi2_status h_cfg_set_str(dcapi2_session* s, dcapi2_str key, dcapi2_str value) {
	auto& I = impl(s);
	string name, text;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_set_str", st);
	if(auto st = I.readStr(value, 64 * 1024, text)) return I.note("cfg_set_str", st);
	lock_guard<mutex> lock(I.mtx);
	if(const auto* d = I.decl(name)) {
		if(Mock::Impl::kindOf(*d) != 's') return I.note("cfg_set_str", DCAPI2_E_TYPE);
		if(d->type == "choice" && std::find(d->choices.begin(), d->choices.end(), text) == d->choices.end()) return I.note("cfg_set_str", DCAPI2_E_ARG);
	}
	Entry e; e.kind = 's'; e.text = text;
	return I.note("cfg_set_str", I.cfgStore(name, e));
}
dcapi2_status h_cfg_set_i64(dcapi2_session* s, dcapi2_str key, int64_t value) {
	auto& I = impl(s);
	string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_set_i64", st);
	lock_guard<mutex> lock(I.mtx);
	if(const auto* d = I.decl(name)) {
		if(Mock::Impl::kindOf(*d) != 'i') return I.note("cfg_set_i64", DCAPI2_E_TYPE);
		if(d->hasRange && (value < d->min || value > d->max)) return I.note("cfg_set_i64", DCAPI2_E_ARG);
	}
	Entry e; e.kind = 'i'; e.number = value;
	return I.note("cfg_set_i64", I.cfgStore(name, e));
}
dcapi2_status h_cfg_set_bool(dcapi2_session* s, dcapi2_str key, int32_t value) {
	auto& I = impl(s);
	string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_set_bool", st);
	lock_guard<mutex> lock(I.mtx);
	if(const auto* d = I.decl(name)) if(Mock::Impl::kindOf(*d) != 'b') return I.note("cfg_set_bool", DCAPI2_E_TYPE);
	Entry e; e.kind = 'b'; e.number = value ? 1 : 0;
	return I.note("cfg_set_bool", I.cfgStore(name, e));
}
dcapi2_status h_cfg_remove(dcapi2_session* s, dcapi2_str key) {
	auto& I = impl(s);
	string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_remove", st);
	lock_guard<mutex> lock(I.mtx);
	return I.config.erase(name) ? DCAPI2_OK : DCAPI2_E_NOTFOUND;
}

// hubs and users
dcapi2_status h_hub_list(dcapi2_session* s, dcapi2_id* ids, size_t cap, size_t* count) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_READ)) return I.note("hub_list", st);
	if(!count || (cap && !ids)) return I.note("hub_list", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	size_t total = 0;
	for(const auto& h: I.hubs) { if(total < cap) ids[total] = h.first; ++total; }
	*count = total;
	return total > cap ? DCAPI2_E_BUFFER : DCAPI2_OK;
}
dcapi2_status h_hub_find(dcapi2_session* s, dcapi2_str url, dcapi2_id* hub) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_READ)) return I.note("hub_find", st);
	string wanted;
	if(!hub) return I.note("hub_find", DCAPI2_E_ARG);
	if(auto st = I.readStr(url, 512, wanted)) return I.note("hub_find", st);
	lock_guard<mutex> lock(I.mtx);
	for(const auto& h: I.hubs) if(lowered(h.second.url) == lowered(wanted)) { *hub = h.first; return DCAPI2_OK; }
	return DCAPI2_E_NOTFOUND;
}
dcapi2_status h_hub_info(dcapi2_session* s, dcapi2_id id, void* buf, size_t cap, size_t* needed) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_READ)) return I.note("hub_info", st);
	lock_guard<mutex> lock(I.mtx);
	auto it = I.hubs.find(id);
	if(it == I.hubs.end()) return I.note("hub_info", DCAPI2_E_STALE);
	const Hub& h = it->second;
	dcapi2_hub_info r {};
	r.size = sizeof(r); r.id = h.id; r.flags = h.flags; r.protocol = h.protocol; r.port = h.port; r.users = h.users;
	return I.fill(r, { { offsetof(dcapi2_hub_info, url), &h.url }, { offsetof(dcapi2_hub_info, ip), &h.ip },
		{ offsetof(dcapi2_hub_info, name), &h.name }, { offsetof(dcapi2_hub_info, nick), &h.nick } }, buf, cap, needed);
}
dcapi2_status h_hub_connect(dcapi2_session* s, dcapi2_str url, dcapi2_str nick, dcapi2_id* hub) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_CONTROL, false)) return I.note("hub_connect", st);
	string address, name;
	if(auto st = I.readStr(url, 512, address)) return I.note("hub_connect", st);
	if(auto st = I.readStr(nick, 128, name)) return I.note("hub_connect", st);
	bool ok = false;
	const auto l = lowered(address);
	for(const char* scheme: { "adc://", "adcs://", "dchub://", "nmdcs://", "nmdc://" }) if(l.compare(0, strlen(scheme), scheme) == 0 && l.size() > strlen(scheme)) ok = true;
	if(!ok || address.find_first_of(" \t\r\n") != string::npos) return I.note("hub_connect", DCAPI2_E_ARG);
	if(!I.opt.ui) return I.note("hub_connect", DCAPI2_E_UNSUPPORTED);
	if(!I.hubRate.allow(20, 10000)) return I.note("hub_connect", DCAPI2_E_LIMIT);
	if(hub) *hub = 0;
	lock_guard<mutex> lock(I.mtx);
	I.m.sent.push_back({ "connect", 0, address, 0, 0 });
	return DCAPI2_OK;
}
dcapi2_status h_hub_close(dcapi2_session* s, dcapi2_id id) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_CONTROL, false)) return I.note("hub_close", st);
	lock_guard<mutex> lock(I.mtx);
	if(!I.hubs.count(id)) return I.note("hub_close", DCAPI2_E_STALE);
	I.m.sent.push_back({ "close", id, "", 0, 0 });
	return DCAPI2_OK;
}
dcapi2_status h_hub_send_raw(dcapi2_session* s, dcapi2_id id, dcapi2_bytes line) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_CONTROL, false)) return I.note("hub_send_raw", st);
	string data;
	if(auto st = I.readBytes(line, 64 * 1024, data)) return I.note("hub_send_raw", st);
	lock_guard<mutex> lock(I.mtx);
	auto it = I.hubs.find(id);
	if(it == I.hubs.end()) return I.note("hub_send_raw", DCAPI2_E_STALE);
	if(data.find(it->second.protocol == DCAPI2_PROTO_ADC ? '\n' : '|') != string::npos) return I.note("hub_send_raw", DCAPI2_E_ARG);
	if(!(it->second.flags & DCAPI2_HUBF_CONNECTED)) return I.note("hub_send_raw", DCAPI2_E_STATE);
	if(!I.sendRate.allow(100, 1000)) return I.note("hub_send_raw", DCAPI2_E_LIMIT);
	I.m.sent.push_back({ "raw", id, data, 0, 0 });
	return DCAPI2_OK;
}
// As the host: the line is handled "on the hub's thread soon after"; observers see what comes of it (here: a chat line), and
// interceptors are not asked about it.
void deliverChatObservers(Mock::Impl& I, int32_t event, dcapi2_id hub, dcapi2_id user, const string& nick, const string& text);
dcapi2_status h_hub_emulate(dcapi2_session* s, dcapi2_id id, dcapi2_bytes line) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_CONTROL, false)) return I.note("hub_emulate", st);
	string data;
	if(auto st = I.readBytes(line, 64 * 1024, data)) return I.note("hub_emulate", st);
	if(data.empty()) return I.note("hub_emulate", DCAPI2_E_ARG);
	dcapi2_id from = 0;
	string nick, text;
	bool chat = false;
	{
		lock_guard<mutex> lock(I.mtx);
		auto it = I.hubs.find(id);
		if(it == I.hubs.end()) return I.note("hub_emulate", DCAPI2_E_STALE);
		const bool adc = it->second.protocol == DCAPI2_PROTO_ADC;
		if(data.find(adc ? '\n' : '|') != string::npos) return I.note("hub_emulate", DCAPI2_E_ARG);
		if(!(it->second.flags & DCAPI2_HUBF_CONNECTED)) return I.note("hub_emulate", DCAPI2_E_STATE);
		if(!I.sendRate.allow(100, 1000)) return I.note("hub_emulate", DCAPI2_E_LIMIT);
		I.m.sent.push_back({ "emulate", id, data, 0, 0 });
		if(adc && data.size() > 10 && data.compare(0, 5, "BMSG ") == 0 && data[9] == ' ') {
			uint32_t sid = 0;
			memcpy(&sid, data.data() + 5, 4);
			for(const auto& u: I.users) if(u.second.hub == id && u.second.sid == sid) { from = u.first; nick = u.second.nick; }
			text = adcUnescape(data.substr(10));
			chat = from != 0;
		} else if(!adc && data.size() > 3 && data[0] == '<') {
			const size_t close = data.find("> ");
			if(close != string::npos && close > 1) {
				nick = data.substr(1, close - 1);
				for(const auto& u: I.users) if(u.second.hub == id && u.second.nick == nick) from = u.first;
				text = nmdcUnescape(data.substr(close + 2));
				chat = true;
			}
		}
	}
	if(chat) deliverChatObservers(I, DCAPI2_EV_CHAT_IN, id, from, nick, text);
	return DCAPI2_OK;
}
void deliverChatObservers(Mock::Impl& I, int32_t event, dcapi2_id hub, dcapi2_id user, const string& nick, const string& text) {
	I.deliver(event, [&I, event, hub, user, nick, text](Sub& sub) {
		dcapi2_chat_event e {};
		e.size = sizeof(e); e.hub = hub; e.user = user; e.nick = { nick.c_str(), nick.size() }; e.text = { text.c_str(), text.size() };
		sub.observer(I.session(), sub.user, event, &e);
	});
}
dcapi2_status h_user_find(dcapi2_session* s, dcapi2_str cid, dcapi2_str hubUrl, dcapi2_id* user) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_READ)) return I.note("user_find", st);
	string c, h;
	if(!user) return I.note("user_find", DCAPI2_E_ARG);
	if(auto st = I.readStr(cid, 64, c)) return I.note("user_find", st);
	if(auto st = I.readStr(hubUrl, 512, h)) return I.note("user_find", st);
	if(!isBase32(c)) return I.note("user_find", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	for(const auto& u: I.users) {
		if(lowered(u.second.cid) != lowered(c)) continue;
		if(!h.empty() && lowered(u.second.hub_url) != lowered(h)) continue;
		*user = u.first;
		return DCAPI2_OK;
	}
	return DCAPI2_E_NOTFOUND;     // an expected answer: not logged as a problem
}
dcapi2_status h_user_info(dcapi2_session* s, dcapi2_id id, void* buf, size_t cap, size_t* needed) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_READ)) return I.note("user_info", st);
	lock_guard<mutex> lock(I.mtx);
	auto it = I.users.find(id);
	if(it == I.users.end()) return I.note("user_info", DCAPI2_E_STALE);
	const User& u = it->second;
	dcapi2_user_info r {};
	r.size = sizeof(r); r.id = u.id; r.hub = u.hub; r.flags = u.flags; r.protocol = u.protocol; r.sid = u.sid;
	return I.fill(r, { { offsetof(dcapi2_user_info, nick), &u.nick }, { offsetof(dcapi2_user_info, cid), &u.cid },
		{ offsetof(dcapi2_user_info, hub_url), &u.hub_url }, { offsetof(dcapi2_user_info, ip), &u.ip } }, buf, cap, needed);
}

// chat
dcapi2_status h_chat_send(dcapi2_session* s, dcapi2_id id, dcapi2_str text, uint32_t flags) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_CHAT_WRITE, false)) return I.note("chat_send", st);
	if((flags & ~DCAPI2_CHAT_FLAG_THIRD_PERSON) != 0) return I.note("chat_send", DCAPI2_E_ARG);
	string message;
	if(auto st = I.readStr(text, 64 * 1024, message)) return I.note("chat_send", st);
	if(message.empty()) return I.note("chat_send", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	auto it = I.hubs.find(id);
	if(it == I.hubs.end()) return I.note("chat_send", DCAPI2_E_STALE);
	if(!(it->second.flags & DCAPI2_HUBF_CONNECTED)) return I.note("chat_send", DCAPI2_E_STATE);
	if(!I.sendRate.allow(100, 1000)) return I.note("chat_send", DCAPI2_E_LIMIT);
	I.m.sent.push_back({ "chat", id, message, flags, 0 });
	return DCAPI2_OK;
}
dcapi2_status h_chat_local(dcapi2_session* s, dcapi2_id id, dcapi2_str text, int32_t kind) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_CHAT_WRITE, false)) return I.note("chat_local", st);
	string message;
	if(auto st = I.readStr(text, 64 * 1024, message)) return I.note("chat_local", st);
	if(kind != DCAPI2_LOCAL_CLIENT && kind != DCAPI2_LOCAL_STATUS && kind != DCAPI2_LOCAL_SYSTEM) return I.note("chat_local", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	if(!I.hubs.count(id)) return I.note("chat_local", DCAPI2_E_STALE);
	I.m.sent.push_back({ "local", id, message, 0, kind });
	return DCAPI2_OK;
}
dcapi2_status h_pm_send(dcapi2_session* s, dcapi2_id id, dcapi2_str text, uint32_t flags) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_CHAT_WRITE, false)) return I.note("pm_send", st);
	if((flags & ~DCAPI2_CHAT_FLAG_THIRD_PERSON) != 0) return I.note("pm_send", DCAPI2_E_ARG);
	string message;
	if(auto st = I.readStr(text, 64 * 1024, message)) return I.note("pm_send", st);
	if(message.empty()) return I.note("pm_send", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	if(!I.users.count(id)) return I.note("pm_send", DCAPI2_E_STALE);
	if(!I.sendRate.allow(100, 1000)) return I.note("pm_send", DCAPI2_E_LIMIT);
	I.m.sent.push_back({ "pm", id, message, flags, 0 });
	return DCAPI2_OK;
}

// peers (PluginHostApi::peerInfo, peerSend, peerClose) and UDP (udpSend)
dcapi2_status h_peer_info(dcapi2_session* s, dcapi2_id id, void* buf, size_t cap, size_t* needed) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_NET_TAP)) return I.note("peer_info", st);
	lock_guard<mutex> lock(I.mtx);
	auto it = I.peers.find(id);
	if(it == I.peers.end()) return I.note("peer_info", DCAPI2_E_STALE);
	const Peer& p = it->second;
	dcapi2_peer_info r {};
	r.size = sizeof(r); r.flags = p.flags; r.id = p.id; r.user = p.user; r.protocol = p.protocol; r.port = p.port;
	return I.fill(r, { { offsetof(dcapi2_peer_info, ip), &p.ip } }, buf, cap, needed);
}
// What AdcCommand's parser takes as a command: a type letter, three letters or digits, then a space or the end.
bool adcCommandForm(const string& line) {
	if(line.size() < 4 || string("BCDEFHIU").find(line[0]) == string::npos) return false;
	for(size_t i = 1; i < 4; ++i) if(!((line[i] >= 'A' && line[i] <= 'Z') || (line[i] >= '0' && line[i] <= '9'))) return false;
	return line.size() == 4 || line[4] == ' ';
}
dcapi2_status h_peer_send(dcapi2_session* s, dcapi2_id id, dcapi2_bytes line) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_NET_INTERCEPT, false)) return I.note("peer_send", st);
	string data;
	if(auto st = I.readBytes(line, 64 * 1024, data)) return I.note("peer_send", st);
	lock_guard<mutex> lock(I.mtx);
	auto it = I.peers.find(id);
	if(it == I.peers.end()) return I.note("peer_send", DCAPI2_E_STALE);
	const Peer& p = it->second;
	if(p.privateTransfer || data.compare(0, 4, "CPFT") == 0) return I.note("peer_send", DCAPI2_E_DENIED);
	const bool nmdc = p.protocol == DCAPI2_PROTO_NMDC;
	if(data.find(nmdc ? '|' : '\n') != string::npos) return I.note("peer_send", DCAPI2_E_ARG);
	if(!nmdc && !adcCommandForm(data)) return I.note("peer_send", DCAPI2_E_ARG);
	if(!I.sendRate.allow(100, 1000)) return I.note("peer_send", DCAPI2_E_LIMIT);
	if(!nmdc && p.refuseCommands) return DCAPI2_E_STATE;          // the connection's state: an answer for the plugin, not its mistake
	I.m.sent.push_back({ "peer", id, data, 0, 0 });
	return DCAPI2_OK;
}
dcapi2_status h_peer_close(dcapi2_session* s, dcapi2_id id, int32_t graceless) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_NET_INTERCEPT, false)) return I.note("peer_close", st);
	lock_guard<mutex> lock(I.mtx);
	if(!I.peers.erase(id)) return I.note("peer_close", DCAPI2_E_STALE);
	I.m.sent.push_back({ "peerclose", id, graceless ? "graceless" : "", 0, 0 });
	return DCAPI2_OK;
}
dcapi2_status h_udp_send(dcapi2_session* s, dcapi2_str ip, uint32_t port, dcapi2_bytes data) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_NET_UDP_SEND, false)) return I.note("udp_send", st);
	string address, payload;
	if(auto st = I.readStr(ip, 64, address)) return I.note("udp_send", st);
	if(auto st = I.readBytes(data, 64 * 1024, payload)) return I.note("udp_send", st);
	if(payload.empty() || port == 0 || port > 65535) return I.note("udp_send", DCAPI2_E_ARG);
	if(!publicAddress(address)) return I.note("udp_send", DCAPI2_E_ARG);
	if(!I.sendRate.allow(100, 1000)) return I.note("udp_send", DCAPI2_E_LIMIT);
	lock_guard<mutex> lock(I.mtx);
	I.m.sent.push_back({ "udp", 0, address + " " + to_string(port) + " " + payload, 0, 0 });
	return DCAPI2_OK;
}

// queue
string queueTarget(Mock::Impl& I, const string& target) {
	if(target.empty() || target.size() > 1024) return target;
	const bool absolute = target[0] == '/' || (target.size() > 1 && target[1] == ':') || target[0] == '\\';
	return absolute ? target : I.m.downloadDir + target;
}
dcapi2_status h_queue_info(dcapi2_session* s, dcapi2_str target, void* buf, size_t cap, size_t* needed) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_READ)) return I.note("queue_info", st);
	string path;
	if(auto st = I.readStr(target, 1024, path)) return I.note("queue_info", st);
	path = queueTarget(I, path);
	lock_guard<mutex> lock(I.mtx);
	auto it = I.queue.find(path);
	if(it == I.queue.end()) return DCAPI2_E_NOTFOUND;
	const QueueItem& q = it->second;
	dcapi2_queue_info r {};
	r.size = sizeof(r); r.flags = q.flags; r.file_size = q.size; r.downloaded = q.downloaded; r.priority = q.priority; r.sources = q.sources;
	return I.fill(r, { { offsetof(dcapi2_queue_info, target), &q.target }, { offsetof(dcapi2_queue_info, location), &q.location },
		{ offsetof(dcapi2_queue_info, tth), &q.tth }, { offsetof(dcapi2_queue_info, source), &q.source } }, buf, cap, needed);
}
dcapi2_status h_queue_add_file(dcapi2_session* s, dcapi2_str tth, uint64_t size, dcapi2_str target) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_WRITE, false)) return I.note("queue_add_file", st);
	string root, path;
	if(auto st = I.readStr(tth, 64, root)) return I.note("queue_add_file", st);
	if(auto st = I.readStr(target, 1024, path)) return I.note("queue_add_file", st);
	path = queueTarget(I, path);
	if(!isBase32(root) || size > static_cast<uint64_t>(INT64_MAX)) return I.note("queue_add_file", DCAPI2_E_ARG);
	if(path.compare(0, I.m.downloadDir.size(), I.m.downloadDir) != 0 || path.find("..") != string::npos) return I.note("queue_add_file", DCAPI2_E_ARG);
	if(!I.queueRate.allow(100, 10000)) return I.note("queue_add_file", DCAPI2_E_LIMIT);
	lock_guard<mutex> lock(I.mtx);
	I.m.queueOps.push_back("add " + path);
	return DCAPI2_OK;
}
dcapi2_status h_queue_add_list(dcapi2_session* s, dcapi2_id user, uint32_t flags) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_WRITE, false)) return I.note("queue_add_list", st);
	if(flags != 0) return I.note("queue_add_list", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	if(!I.users.count(user)) return I.note("queue_add_list", DCAPI2_E_STALE);
	if(!I.queueRate.allow(100, 10000)) return I.note("queue_add_list", DCAPI2_E_LIMIT);
	I.m.queueOps.push_back("list " + to_string(user));
	return DCAPI2_OK;
}
dcapi2_status h_queue_remove(dcapi2_session* s, dcapi2_str target) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_WRITE, false)) return I.note("queue_remove", st);
	string path;
	if(auto st = I.readStr(target, 1024, path)) return I.note("queue_remove", st);
	path = queueTarget(I, path);
	lock_guard<mutex> lock(I.mtx);
	if(!I.queue.erase(path)) return DCAPI2_E_NOTFOUND;
	I.m.queueOps.push_back("remove " + path);
	return DCAPI2_OK;
}
dcapi2_status h_queue_set_priority(dcapi2_session* s, dcapi2_str target, int32_t priority) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_WRITE, false)) return I.note("queue_set_priority", st);
	string path;
	if(auto st = I.readStr(target, 1024, path)) return I.note("queue_set_priority", st);
	path = queueTarget(I, path);
	if(priority < 0 || priority > 5) return I.note("queue_set_priority", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	auto it = I.queue.find(path);
	if(it == I.queue.end()) return DCAPI2_E_NOTFOUND;
	it->second.priority = priority;
	I.m.queueOps.push_back("priority " + path + " " + to_string(priority));
	return DCAPI2_OK;
}
dcapi2_status h_queue_pause(dcapi2_session* s, dcapi2_str target, int32_t* paused) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_WRITE, false)) return I.note("queue_pause", st);
	string path;
	if(auto st = I.readStr(target, 1024, path)) return I.note("queue_pause", st);
	path = queueTarget(I, path);
	if(!paused) return I.note("queue_pause", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	auto it = I.queue.find(path);
	if(it == I.queue.end()) return DCAPI2_E_NOTFOUND;
	if(*paused) it->second.priority = 0; else if(it->second.priority == 0) it->second.priority = 3;
	*paused = it->second.priority == 0 ? 1 : 0;
	I.m.queueOps.push_back("pause " + path + " " + to_string(*paused));
	return DCAPI2_OK;
}

dcapi2_status h_core_stats(dcapi2_session* s, dcapi2_core_stats* out) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_CORE_STATS)) return I.note("core_stats", st);
	if(!out || out->size < 8) return I.note("core_stats", DCAPI2_E_ARG);
	dcapi2_core_stats copy = I.m.stats.s;
	copy.size = static_cast<uint32_t>(std::min<size_t>(out->size, sizeof(copy)));
	memcpy(out, &copy, copy.size);
	return DCAPI2_OK;
}

dcapi2_status h_http_get(dcapi2_session* s, const dcapi2_http_request* request, dcapi2_id* id) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HTTP, false)) return I.note("http_get", st);
	if(!request || !id || request->size < offsetof(dcapi2_http_request, user) + sizeof(void*) || !request->done) return I.note("http_get", DCAPI2_E_ARG);
	string url, name;
	if(auto st = I.readStr(request->url, 2048, url, false)) return I.note("http_get", st);
	if(auto st = I.readStr(request->save_path, 128, name, false)) return I.note("http_get", st);
	if(!name.empty() && !validSaveName(name)) return I.note("http_get", DCAPI2_E_ARG);
	// PluginHttp::validUrl
	for(const char c: url) if(static_cast<unsigned char>(c) <= 0x20 || c == 0x7f || c == '#' || c == '\\') return I.note("http_get", DCAPI2_E_ARG);
	if(url.compare(0, 8, "https://") != 0) return I.note("http_get", DCAPI2_E_ARG);
	size_t hostEnd = url.find_first_of("/?", 8);
	string authority = url.substr(8, hostEnd == string::npos ? string::npos : hostEnd - 8);
	if(authority.empty() || authority.find('@') != string::npos || authority.find('[') != string::npos) return I.note("http_get", DCAPI2_E_ARG);
	string host = lowered(authority.substr(0, authority.find(':')));
	if(authority.find(':') != string::npos && authority.substr(authority.find(':') + 1) != "443") return I.note("http_get", DCAPI2_E_ARG);
	if(std::find(I.hosts.begin(), I.hosts.end(), host) == I.hosts.end()) return I.note("http_get", DCAPI2_E_DENIED);
	lock_guard<mutex> lock(I.mtx);
	size_t mine = 0;
	for(const auto& h: I.https) if(!h.done) ++mine;
	if(mine >= 20) return I.note("http_get", DCAPI2_E_LIMIT);
	HttpCall call;
	call.id = I.nextId++;
	call.url = url; call.savePath = name; call.maxBytes = request->max_bytes ? request->max_bytes : 16u * 1024 * 1024;
	call.done = request->done; call.user = request->user;
	I.https.push_back({ call, false });
	I.m.httpCalls.push_back(call);
	*id = call.id;
	return DCAPI2_OK;
}
dcapi2_status h_http_cancel(dcapi2_session* s, dcapi2_id id) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HTTP)) return I.note("http_cancel", st);
	HttpCall call;
	bool found = false;
	{
		lock_guard<mutex> lock(I.mtx);
		for(auto& h: I.https) if(h.call.id == id && !h.done) { h.done = true; call = h.call; found = true; }
	}
	if(!found) return I.note("http_cancel", DCAPI2_E_STALE);
	I.post([&I, call] {
		dcapi2_http_result r {};
		r.size = sizeof(r); r.error = DCAPI2_E_STATE;
		const string message = "The request was canceled";
		r.message = { message.data(), message.size() };
		if(I.m.state == Mock::Running) call.done(I.session(), call.user, call.id, &r);
	});
	return DCAPI2_OK;
}

// the ui extension
dcapi2_status h_menu_add(dcapi2_session* s, const dcapi2_menu_item* item, dcapi2_id* out) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_UI_MENU)) return I.note("menu_add", st);
	if(!I.opt.ui) return I.note("menu_add", DCAPI2_E_UNSUPPORTED);
	if(!item || !out || item->size < offsetof(dcapi2_menu_item, user) + sizeof(void*) || !item->fn) return I.note("menu_add", DCAPI2_E_ARG);
	if(item->menu < DCAPI2_MENU_PLUGINS || item->menu > DCAPI2_MENU_USER) return I.note("menu_add", DCAPI2_E_ARG);
	string label, icon;
	if(auto st = I.readStr(item->label, 64, label)) return I.note("menu_add", st);
	if(label.empty() || label.find_first_of("\r\n\t") != string::npos) return I.note("menu_add", DCAPI2_E_ARG);
	if(auto st = I.readStr(item->icon, 128, icon)) return I.note("menu_add", st);
	if(!icon.empty() && !validSaveName(icon)) return I.note("menu_add", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	if(I.menus.size() >= 32) return I.note("menu_add", DCAPI2_E_LIMIT);
	const auto id = I.nextId++;
	I.menus.push_back({ id, item->menu, label, item->fn, item->user });
	*out = id;
	return DCAPI2_OK;
}
dcapi2_status h_menu_remove(dcapi2_session* s, dcapi2_id id) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return I.note("menu_remove", st);
	lock_guard<mutex> lock(I.mtx);
	auto it = find_if(I.menus.begin(), I.menus.end(), [&](const auto& m) { return m.id == id; });
	if(it == I.menus.end()) return I.note("menu_remove", DCAPI2_E_STALE);
	I.menus.erase(it);
	return DCAPI2_OK;
}
dcapi2_status h_notify(dcapi2_session* s, dcapi2_str title, dcapi2_str text) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_UI_NOTIFY, false)) return I.note("notify", st);
	if(!I.opt.ui) return I.note("notify", DCAPI2_E_UNSUPPORTED);
	string heading, body;
	if(auto st = I.readStr(title, 128, heading)) return I.note("notify", st);
	if(auto st = I.readStr(text, 512, body)) return I.note("notify", st);
	lock_guard<mutex> lock(I.mtx);
	if(I.m.enforceNotifyLimit && !I.notifyRate.allow(5, 10000)) return I.note("notify", DCAPI2_E_LIMIT);
	I.m.notices.push_back({ heading, body });
	return DCAPI2_OK;
}
dcapi2_status h_play_sound(dcapi2_session* s, dcapi2_str file) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_UI_NOTIFY, false)) return I.note("play_sound", st);
	if(!I.opt.ui) return I.note("play_sound", DCAPI2_E_UNSUPPORTED);
	string name;
	if(auto st = I.readStr(file, 128, name)) return I.note("play_sound", st);
	if(!validSaveName(name)) return I.note("play_sound", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	if(I.m.enforceNotifyLimit && !I.notifyRate.allow(5, 10000)) return I.note("play_sound", DCAPI2_E_LIMIT);
	error_code ec;
	if(!fs::exists(fs::path(I.opt.installDir) / name, ec) && !fs::exists(fs::path(I.opt.dataDir) / name, ec)) return DCAPI2_E_NOTFOUND;
	I.m.sounds.push_back(name);
	return DCAPI2_OK;
}
dcapi2_status h_log_open(dcapi2_session* s, dcapi2_str title, dcapi2_id* view) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_UI_VIEW, false)) return I.note("log_open", st);
	if(!I.opt.ui) return I.note("log_open", DCAPI2_E_UNSUPPORTED);
	string name;
	if(!view) return I.note("log_open", DCAPI2_E_ARG);
	if(auto st = I.readStr(title, 64, name)) return I.note("log_open", st);
	if(name.empty()) return I.note("log_open", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	if(I.views.size() >= 8) return I.note("log_open", DCAPI2_E_LIMIT);
	const auto id = I.nextId++;
	I.views.push_back(id);
	I.m.logTitles[id] = name;
	I.m.logLines[id];
	*view = id;
	return DCAPI2_OK;
}
dcapi2_status h_log_append(dcapi2_session* s, dcapi2_id view, int32_t severity, dcapi2_str line) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_UI_VIEW, false)) return I.note("log_append", st);
	if(!I.opt.ui) return I.note("log_append", DCAPI2_E_UNSUPPORTED);
	string text;
	if(auto st = I.readStr(line, 4096, text)) return I.note("log_append", st);
	if(severity < DCAPI2_SEV_INFO || severity > DCAPI2_SEV_ERROR) return I.note("log_append", DCAPI2_E_ARG);
	lock_guard<mutex> lock(I.mtx);
	if(std::find(I.views.begin(), I.views.end(), view) == I.views.end()) return I.note("log_append", DCAPI2_E_STALE);
	if(!I.viewRate.allow(500, 1000)) return I.note("log_append", DCAPI2_E_LIMIT);
	const char* tag[] = { "", "Warning: ", "Error: " };
	I.m.logLines[view].push_back(string(tag[severity]) + text);
	return DCAPI2_OK;
}
dcapi2_status h_log_close(dcapi2_session* s, dcapi2_id view) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return I.note("log_close", st);
	lock_guard<mutex> lock(I.mtx);
	auto it = std::find(I.views.begin(), I.views.end(), view);
	if(it == I.views.end()) return I.note("log_close", DCAPI2_E_STALE);
	I.views.erase(it);
	return DCAPI2_OK;
}

const dcapi2_ui uiTable = { sizeof(dcapi2_ui), 1, h_menu_add, h_menu_remove, h_notify, h_play_sound, h_log_open, h_log_append, h_log_close };

// the dcapi2.ui.win32 extension (PluginHostApi::mainWindow, post)
void* w_main_window(dcapi2_session* s) {
	auto& I = impl(s);
	if(I.enter(DCAPI2_CAP_UI_NATIVE)) return nullptr;
	return I.opt.ui ? I.m.fakeMainWindow : nullptr;
}
dcapi2_status w_post(dcapi2_session* s, void (*fn)(void*), void* user) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_UI_NATIVE, false)) return I.note("post", st);
	if(!I.opt.ui) return I.note("post", DCAPI2_E_UNSUPPORTED);
	if(!fn) return I.note("post", DCAPI2_E_ARG);
	{
		lock_guard<mutex> lock(I.umutex);
		I.uiTasks.push_back([&I, fn, user] {
			// Counted first, then the state looked at: a stop that has begun waits for a call that saw the plugin running.
			I.inflight.fetch_add(1);
			if(I.accepting.load()) { ++I.m.postedRuns; fn(user); }
			else ++I.m.postedDropped;
			I.inflight.fetch_sub(1);
		});
	}
	I.ucv.notify_one();
	return DCAPI2_OK;
}
const dcapi2_ui_win32 win32Table = { sizeof(dcapi2_ui_win32), 1, w_main_window, w_post };

const dcapi2_host* hostTable() {
	static const dcapi2_host table = [] {
		dcapi2_host h {};
		h.size = sizeof(h); h.major = DCAPI2_MAJOR; h.minor = DCAPI2_MINOR;
		h.host_info = h_host_info; h.log = h_log; h.extension = h_extension; h.plugin_running = h_plugin_running;
		h.observe = h_observe; h.intercept = h_intercept; h.unsubscribe = h_unsubscribe;
		h.register_command = h_register_command; h.unregister_command = h_unregister_command;
		h.cfg_get_str = h_cfg_get_str; h.cfg_get_i64 = h_cfg_get_i64; h.cfg_get_bool = h_cfg_get_bool;
		h.cfg_set_str = h_cfg_set_str; h.cfg_set_i64 = h_cfg_set_i64; h.cfg_set_bool = h_cfg_set_bool; h.cfg_remove = h_cfg_remove;
		h.hub_list = h_hub_list; h.hub_find = h_hub_find; h.hub_info = h_hub_info; h.hub_connect = h_hub_connect; h.hub_close = h_hub_close;
		h.hub_send_raw = h_hub_send_raw; h.hub_emulate = h_hub_emulate; h.user_find = h_user_find; h.user_info = h_user_info;
		h.chat_send = h_chat_send; h.chat_local = h_chat_local; h.pm_send = h_pm_send;
		h.peer_info = h_peer_info; h.peer_send = h_peer_send; h.peer_close = h_peer_close; h.udp_send = h_udp_send;
		h.queue_info = h_queue_info; h.queue_add_file = h_queue_add_file; h.queue_add_list = h_queue_add_list;
		h.queue_remove = h_queue_remove; h.queue_set_priority = h_queue_set_priority; h.queue_pause = h_queue_pause;
		h.core_stats = h_core_stats; h.http_get = h_http_get; h.http_cancel = h_http_cancel;
		return h;
	}();
	return &table;
}

} // namespace

// ---- Mock -------------------------------------------------------------------------------------------------------

Mock::Mock(Options options) : pimpl(new Impl(*this, std::move(options))) {}
Mock::~Mock() {
	if(state == Running || state == Starting) stop();
	if(pimpl->dispatcher.joinable() || pimpl->uiThread.joinable()) pimpl->stopThreads();
	// Like the program: a library that does not say that nothing of it is left stays where it is.
	if(!pimpl->lib || !(desc.flags & DCAPI2_PLUGIN_UNLOAD_SAFE)) return;
#ifdef _WIN32
	FreeLibrary(pimpl->lib);
#else
	dlclose(pimpl->lib);
#endif
}

bool Mock::load(string& error) {
	auto& I = *pimpl;
	// manifest
	ifstream in(I.opt.manifest, ios::binary);
	if(!in) { error = "cannot read the manifest " + I.opt.manifest; return false; }
	stringstream buffer; buffer << in.rdbuf();
	const string xml = buffer.str();
	smatch match;
	if(regex_search(xml, match, regex("<UUID>([^<]+)</UUID>"))) manifestUuid = match[1];
	if(regex_search(xml, match, regex("<Version>([^<]+)</Version>"))) manifestVersion = match[1];
	const regex capabilityRe("<Capability>([^<]+)</Capability>"), hostRe("<Host>([^<]+)</Host>"), choiceRe("<Choice\\s[^>]*Value=\"([^\"]*)\"");
	for(sregex_iterator it(xml.begin(), xml.end(), capabilityRe), end; it != end; ++it) {
		const auto bit = capabilityBit((*it)[1]);
		if(!bit) { error = "unknown capability " + (*it)[1].str(); return false; }
		declaredCaps |= bit;
		g_listedCaps |= bit;
	}
	for(sregex_iterator it(xml.begin(), xml.end(), hostRe), end; it != end; ++it) I.hosts.push_back(lowered((*it)[1]));
	{
		const regex settingRe("<Setting\\s([^>]*?)(/?)>");
		for(sregex_iterator it(xml.begin(), xml.end(), settingRe), end; it != end; ++it) {
			Decl d;
			const string tag = (*it)[1];
			bool f;
			d.key = attribute(tag, "Key", f);
			d.type = attribute(tag, "Type", f);
			d.def = unescapeXml(attribute(tag, "Default", d.hasDef));
			const auto lo = attribute(tag, "Min", d.hasRange);
			const auto hi = attribute(tag, "Max", f);
			if(d.hasRange) { d.min = strtoll(lo.c_str(), nullptr, 10); d.max = strtoll(hi.c_str(), nullptr, 10); }
			if((*it)[2].str() != "/") {          // Choice children until </Setting>
				const size_t from = it->position() + it->length();
				const size_t to = xml.find("</Setting>", from);
				const string inner = xml.substr(from, to - from);
				for(sregex_iterator c(inner.begin(), inner.end(), choiceRe), cend; c != cend; ++c) d.choices.push_back(unescapeXml((*c)[1]));
			}
			I.decls.push_back(d);
		}
	}
	grantedCaps = 0;
	for(const char* name: { "chat.read", "chat.write", "chat.intercept", "net.tap", "net.tap.credentials", "net.intercept", "net.udp.send", "hub.read",
		"hub.control", "queue.read", "queue.write", "http", "core.stats", "ui.menu", "ui.view", "ui.notify", "ui.native" }) {
		const auto bit = capabilityBit(name);
		if((declaredCaps & bit) && !I.opt.deny.count(name)) grantedCaps |= bit;
	}
	// library
#ifdef _WIN32
	I.lib = LoadLibraryA(I.opt.library.c_str());
	if(!I.lib) { error = "LoadLibrary failed (" + to_string(GetLastError()) + ") for " + I.opt.library; return false; }
	I.fnDescribe = reinterpret_cast<dcapi2_plugin_describe_fn>(reinterpret_cast<void*>(GetProcAddress(I.lib, "dcapi2_plugin_describe")));
	I.fnStart = reinterpret_cast<dcapi2_plugin_start_fn>(reinterpret_cast<void*>(GetProcAddress(I.lib, "dcapi2_plugin_start")));
	I.fnStop = reinterpret_cast<dcapi2_plugin_stop_fn>(reinterpret_cast<void*>(GetProcAddress(I.lib, "dcapi2_plugin_stop")));
#else
	I.lib = dlopen(I.opt.library.c_str(), RTLD_NOW | RTLD_LOCAL);
	if(!I.lib) { error = string("dlopen failed: ") + dlerror(); return false; }
	I.fnDescribe = reinterpret_cast<dcapi2_plugin_describe_fn>(dlsym(I.lib, "dcapi2_plugin_describe"));
	I.fnStart = reinterpret_cast<dcapi2_plugin_start_fn>(dlsym(I.lib, "dcapi2_plugin_start"));
	I.fnStop = reinterpret_cast<dcapi2_plugin_stop_fn>(dlsym(I.lib, "dcapi2_plugin_stop"));
#endif
	if(!I.fnDescribe || !I.fnStart || !I.fnStop) { error = "the library does not export the three functions"; return false; }
	// describe, and the checks the host makes
	desc = {};
	desc.size = sizeof(desc);
	if(I.fnDescribe(&desc) != DCAPI2_OK) { error = "describe failed"; return false; }
	describedUuid = desc.uuid ? desc.uuid : "";
	describedName = desc.name ? desc.name : "";
	describedVersion = desc.version ? desc.version : "";
	if(desc.api_major != DCAPI2_MAJOR || desc.api_minor > DCAPI2_MINOR) { error = "wrong API version"; return false; }
	if(lowered(describedUuid) != lowered(manifestUuid)) { error = "the UUID of the library (" + describedUuid + ") is not the manifest's (" + manifestUuid + ")"; return false; }
	if(describedVersion != manifestVersion) { error = "the version of the library (" + describedVersion + ") is not the manifest's (" + manifestVersion + ")"; return false; }
	if((desc.capabilities & ~declaredCaps) != 0) { error = "the library asks for more than the manifest lists"; return false; }
	if(desc.capabilities != declaredCaps) { error = "the manifest lists a capability the library does not ask for (mask " + to_string(desc.capabilities) + " vs " + to_string(declaredCaps) + ")"; return false; }
	return true;
}

dcapi2_status Mock::start() {
	auto& I = *pimpl;
	I.startThreads();
	state = Starting;
	const auto status = I.fnStart(I.session(), hostTable());
	if(status != DCAPI2_OK) {
		state = Stopped;
		I.stopThreads();
		lock_guard<mutex> lock(I.mtx);
		I.subs.clear(); I.commands.clear(); I.menus.clear(); I.views.clear();
		return status;
	}
	bool replay = false;
	vector<shared_ptr<Sub>> late;
	{
		lock_guard<mutex> lock(I.mtx);
		state = Running;
		I.accepting = true;
		for(auto& s: I.subs) {
			if(s->published) continue;
			s->published = true;
			if(!s->interceptor && s->event == DCAPI2_EV_UI_READY && I.uiReady) late.push_back(s);
		}
		replay = !late.empty();
	}
	if(replay) {
		for(auto& s: late) {
			const uint32_t flags = I.uiFlags;
			I.post([&I, s, flags] {
				if(!enterSub(*s)) return;
				dcapi2_ui_event ev {}; ev.size = sizeof(ev); ev.flags = flags;
				s->observer(I.session(), s->user, DCAPI2_EV_UI_READY, &ev); --s->running;
			});
		}
	}
	return DCAPI2_OK;
}

void Mock::stop() {
	auto& I = *pimpl;
	if(state != Running && state != Starting) return;
	vector<shared_ptr<Sub>> subs;
	{
		lock_guard<mutex> lock(I.mtx);
		state = Stopping;                          // from here every call of the plugin answers DCAPI2_E_STATE, and no callback starts
		I.accepting = false;
		subs = I.subs;
		for(auto& s: subs) s->removed = true;
		I.commands.clear(); I.menus.clear();
		for(auto& h: I.https) h.done = true;       // requests are canceled without a call
	}
	// wait for callbacks that are running
	const auto until = chrono::steady_clock::now() + chrono::seconds(5);
	for(;;) {
		bool busy = I.inflight.load() > 0;
		for(auto& s: subs) if(s->running.load() > 0) busy = true;
		if(!busy || chrono::steady_clock::now() > until) break;
		this_thread::sleep_for(chrono::milliseconds(1));
	}
	I.sync();
	I.fnStop(I.session());
	{
		lock_guard<mutex> lock(I.mtx);
		I.subs.clear(); I.views.clear();
	}
	state = Stopped;
	I.stopThreads();
}

void Mock::sync() { pimpl->sync(); }

Hub& Mock::addHub(const string& url, const string& name, const string& nick) {
	lock_guard<mutex> lock(pimpl->mtx);
	Hub h;
	h.id = pimpl->nextId++; h.url = url; h.name = name; h.nick = nick;
	return pimpl->hubs[h.id] = h;
}
User& Mock::addUser(dcapi2_id hub, const string& nick, const string& cid, uint32_t flags) {
	lock_guard<mutex> lock(pimpl->mtx);
	User u;
	u.id = pimpl->nextId++; u.hub = hub; u.nick = nick; u.cid = cid; u.flags = flags;
	auto it = pimpl->hubs.find(hub);
	if(it != pimpl->hubs.end()) u.hub_url = it->second.url;
	return pimpl->users[u.id] = u;
}
void Mock::removeUser(dcapi2_id user) { lock_guard<mutex> lock(pimpl->mtx); pimpl->users.erase(user); }
QueueItem& Mock::addQueueItem(const QueueItem& item) { lock_guard<mutex> lock(pimpl->mtx); return pimpl->queue[item.target] = item; }
void Mock::removeQueueItem(const string& target) { lock_guard<mutex> lock(pimpl->mtx); pimpl->queue.erase(target); }
Peer& Mock::addPeer(dcapi2_id user, int32_t protocol) {
	lock_guard<mutex> lock(pimpl->mtx);
	Peer p;
	p.id = pimpl->nextId++; p.user = user; p.protocol = protocol;
	return pimpl->peers[p.id] = p;
}
void Mock::identifyPeer(dcapi2_id peer, dcapi2_id user) {
	lock_guard<mutex> lock(pimpl->mtx);
	auto it = pimpl->peers.find(peer);
	if(it != pimpl->peers.end()) it->second.user = user;
}
const Peer* Mock::peer(dcapi2_id id) const {
	lock_guard<mutex> lock(pimpl->mtx);
	auto it = pimpl->peers.find(id);
	return it == pimpl->peers.end() ? nullptr : &it->second;
}
void Mock::setHubFlags(dcapi2_id hub, uint32_t flags) {
	lock_guard<mutex> lock(pimpl->mtx);
	auto it = pimpl->hubs.find(hub);
	if(it != pimpl->hubs.end()) it->second.flags = flags;
}
vector<Sent> Mock::sentOf(const string& kind) const {
	lock_guard<mutex> lock(pimpl->mtx);
	vector<Sent> out;
	for(const auto& s: sent) if(s.kind == kind) out.push_back(s);
	return out;
}
void Mock::drainUi() { if(pimpl->uiThread.joinable()) pimpl->onUi([] {}); }      // (once stopped there is no UI thread, and nothing left on it)
const Hub* Mock::hub(dcapi2_id id) const { auto it = pimpl->hubs.find(id); return it == pimpl->hubs.end() ? nullptr : &it->second; }
const User* Mock::user(dcapi2_id id) const { auto it = pimpl->users.find(id); return it == pimpl->users.end() ? nullptr : &it->second; }

void Mock::emitUserOnline(const User& u) {
	pimpl->deliver(DCAPI2_EV_USER_ONLINE, [this, u](Sub& s) {
		dcapi2_user_info r {};
		r.size = sizeof(r); r.id = u.id; r.hub = u.hub; r.flags = u.flags; r.protocol = u.protocol; r.sid = u.sid;
		r.nick = { u.nick.c_str(), u.nick.size() }; r.cid = { u.cid.c_str(), u.cid.size() };
		r.hub_url = { u.hub_url.c_str(), u.hub_url.size() }; r.ip = { u.ip.c_str(), u.ip.size() };
		s.observer(pimpl->session(), s.user, DCAPI2_EV_USER_ONLINE, &r);
	});
}
void Mock::emitUserOffline(const User& u) {
	pimpl->deliver(DCAPI2_EV_USER_OFFLINE, [this, u](Sub& s) {
		dcapi2_user_info r {};
		r.size = sizeof(r); r.id = u.id; r.hub = u.hub; r.flags = u.flags;
		r.nick = { u.nick.c_str(), u.nick.size() }; r.cid = { u.cid.c_str(), u.cid.size() }; r.hub_url = { u.hub_url.c_str(), u.hub_url.size() };
		s.observer(pimpl->session(), s.user, DCAPI2_EV_USER_OFFLINE, &r);
	});
}
static void hubRecord(const Hub& h, dcapi2_hub_info& r) {
	r.size = sizeof(r); r.id = h.id; r.flags = h.flags; r.protocol = h.protocol; r.port = h.port; r.users = h.users;
	r.url = { h.url.c_str(), h.url.size() }; r.ip = { h.ip.c_str(), h.ip.size() }; r.name = { h.name.c_str(), h.name.size() }; r.nick = { h.nick.c_str(), h.nick.size() };
}
void Mock::emitHubOnline(const Hub& h) {
	pimpl->deliver(DCAPI2_EV_HUB_ONLINE, [this, h](Sub& s) { dcapi2_hub_info r {}; hubRecord(h, r); s.observer(pimpl->session(), s.user, DCAPI2_EV_HUB_ONLINE, &r); });
}
void Mock::emitHubOffline(const Hub& h) {
	pimpl->deliver(DCAPI2_EV_HUB_OFFLINE, [this, h](Sub& s) { dcapi2_hub_info r {}; hubRecord(h, r); s.observer(pimpl->session(), s.user, DCAPI2_EV_HUB_OFFLINE, &r); });
}
void Mock::emitQueue(int32_t event, const QueueItem& q) {
	pimpl->deliver(event, [this, event, q](Sub& s) {
		dcapi2_queue_info r {};
		r.size = sizeof(r); r.flags = q.flags; r.file_size = q.size; r.downloaded = q.downloaded; r.priority = q.priority; r.sources = q.sources;
		r.target = { q.target.c_str(), q.target.size() }; r.location = { q.location.c_str(), q.location.size() };
		r.tth = { q.tth.c_str(), q.tth.size() }; r.source = { q.source.c_str(), q.source.size() };
		s.observer(pimpl->session(), s.user, event, &r);
	});
}
void Mock::emitTimerSecond(uint64_t utc, uint64_t tick) {
	pimpl->deliver(DCAPI2_EV_TIMER_SECOND, [this, utc, tick](Sub& s) { dcapi2_timer_event r {}; r.size = sizeof(r); r.utc = utc; r.tick = tick; s.observer(pimpl->session(), s.user, DCAPI2_EV_TIMER_SECOND, &r); });
}
void Mock::emitTimerMinute(uint64_t utc, uint64_t tick) {
	pimpl->deliver(DCAPI2_EV_TIMER_MINUTE, [this, utc, tick](Sub& s) { dcapi2_timer_event r {}; r.size = sizeof(r); r.utc = utc; r.tick = tick; s.observer(pimpl->session(), s.user, DCAPI2_EV_TIMER_MINUTE, &r); });
}
void Mock::emitUiReady(uint32_t flags) {
	{ lock_guard<mutex> lock(pimpl->mtx); pimpl->uiReady = true; pimpl->uiFlags = flags; }
	pimpl->deliver(DCAPI2_EV_UI_READY, [this, flags](Sub& s) { dcapi2_ui_event r {}; r.size = sizeof(r); r.flags = flags; s.observer(pimpl->session(), s.user, DCAPI2_EV_UI_READY, &r); });
	// In the program nobody can click a menu before the interface is ready, and the plugin has been told by then: so is the plugin here.
	if(state == Running) pimpl->sync();
}
void Mock::emitConfigChanged(const string& key) {
	pimpl->deliver(DCAPI2_EV_CONFIG_CHANGED, [this, key](Sub& s) { dcapi2_config_event r {}; r.size = sizeof(r); r.key = { key.c_str(), key.size() }; s.observer(pimpl->session(), s.user, DCAPI2_EV_CONFIG_CHANGED, &r); });
}
void Mock::emitDropped(int32_t forEvent, uint64_t dropped) {
	pimpl->deliver(forEvent, [this, dropped](Sub& s) { dcapi2_dropped_event r {}; r.size = sizeof(r); r.dropped = dropped; r.total = dropped; s.observer(pimpl->session(), s.user, DCAPI2_EV_DROPPED, &r); });
}

static void noteIntercept(Mock& m) { lock_guard<mutex> lock(m.threadMutex); m.interceptThreads.insert(this_thread::get_id()); }

Verdict Mock::chat(int32_t event, dcapi2_id hub, dcapi2_id user, const string& nick, const string& text, uint32_t flags) {
	Verdict v;
	pimpl->deliver(event, [this, event, hub, user, nick, text, flags](Sub& s) {
		dcapi2_chat_event e {};
		e.size = sizeof(e); e.flags = flags; e.hub = hub; e.user = user; e.nick = { nick.c_str(), nick.size() }; e.text = { text.c_str(), text.size() };
		s.observer(pimpl->session(), s.user, event, &e);
	});
	string current = text;
	bool consumed = false;
	for(const auto& sub: pimpl->interceptors(event)) {
		if(consumed) break;
		Impl::Ctx ctx(Impl::Ctx::Kind::Chat);
		dcapi2_chat_event e {};
		e.size = sizeof(e); e.flags = flags; e.hub = hub; e.user = user; e.nick = { nick.c_str(), nick.size() }; e.text = { current.c_str(), current.size() };
		noteIntercept(*this);
		if(!enterSub(*sub)) continue;
		int32_t answer;
		{ InterceptScope scope(*sub); answer = sub->intercept(pimpl->session(), sub->user, event, &e, &ctx); }
		if(answer == DCAPI2_CONSUME) consumed = true;
		else if(answer == DCAPI2_REPLACE && ctx.hasText) { current = ctx.text; v.hasText = true; v.text = current; }
	}
	v.answer = consumed ? DCAPI2_CONSUME : (v.hasText ? DCAPI2_REPLACE : DCAPI2_PASS);
	return v;
}

Verdict Mock::decorate(dcapi2_id hub, dcapi2_id user, const string& nick, const string& text, uint32_t flags) {
	Verdict v;
	if(text.empty()) return v;
	dcapi2_decorate_event e {};
	e.size = sizeof(e); e.flags = flags; e.hub = hub; e.user = user; e.nick = { nick.c_str(), nick.size() }; e.text = { text.c_str(), text.size() };
	for(const auto& sub: pimpl->interceptors(DCAPI2_EV_CHAT_DECORATE)) {
		Impl::Ctx ctx(Impl::Ctx::Kind::Decorate, &text, &v.ops);
		noteIntercept(*this);
		if(!enterSub(*sub)) continue;
		InterceptScope scope(*sub);
		sub->intercept(pimpl->session(), sub->user, DCAPI2_EV_CHAT_DECORATE, &e, &ctx);       // the answer is ignored, as in the host
	}
	return v;
}

Verdict Mock::net(const NetMsg& n) {
	Verdict v;
	const bool nmdc = n.protocol == DCAPI2_PROTO_NMDC;
	string redacted;
	const bool sensitive = redactNetLine(nmdc, n.payload.data(), n.payload.size(), redacted);
	// observers
	vector<shared_ptr<Sub>> targets;
	{
		lock_guard<mutex> lock(pimpl->mtx);
		for(const auto& s: pimpl->subs) if(s->published && !s->interceptor && s->event == n.event && !s->removed) targets.push_back(s);
	}
	for(const auto& sub: targets) {
		const uint32_t cap = sub->maxPayload ? sub->maxPayload : 64 * 1024;
		const bool raw = !sensitive || (grantedCaps & DCAPI2_CAP_NET_TAP_CREDENTIALS);
		const string source = raw ? n.payload : redacted;
		const size_t take = std::min<size_t>(source.size(), cap);
		const string payload = source.substr(0, take);
		uint32_t flags = n.flags;
		if(!raw) flags |= DCAPI2_NETF_REDACTED;
		if(take < source.size()) flags |= DCAPI2_NETF_TRUNCATED;
		const uint64_t original = source.size();
		pimpl->post([this, sub, n, payload, flags, original] {
			if(state != Running || !enterSub(*sub)) return;
			dcapi2_net_event e {};
			e.size = sizeof(e); e.flags = flags; e.channel = n.channel; e.protocol = n.protocol; e.hub = n.hub; e.peer = n.peer; e.port = n.port;
			e.original_len = original; e.ip = { n.ip.c_str(), n.ip.size() }; e.encoding = { n.encoding.c_str(), n.encoding.size() };
			e.payload = { reinterpret_cast<const uint8_t*>(payload.data()), payload.size() };
			sub->observer(pimpl->session(), sub->user, n.event, &e);
			--sub->running;
		});
	}
	// interceptors
	string current = n.payload;
	bool consumed = false;
	for(const auto& sub: pimpl->interceptors(n.event)) {
		if(consumed) break;
		if(sensitive && !(grantedCaps & DCAPI2_CAP_NET_TAP_CREDENTIALS)) continue;
		Impl::Ctx ctx(Impl::Ctx::Kind::Net);
		dcapi2_net_event e {};
		e.size = sizeof(e); e.flags = n.flags; e.channel = n.channel; e.protocol = n.protocol; e.hub = n.hub; e.peer = n.peer; e.port = n.port;
		e.original_len = current.size(); e.ip = { n.ip.c_str(), n.ip.size() }; e.encoding = { n.encoding.c_str(), n.encoding.size() };
		e.payload = { reinterpret_cast<const uint8_t*>(current.data()), current.size() };
		noteIntercept(*this);
		if(!enterSub(*sub)) continue;
		int32_t answer;
		{ InterceptScope scope(*sub); answer = sub->intercept(pimpl->session(), sub->user, n.event, &e, &ctx); }
		if(answer == DCAPI2_CONSUME) consumed = true;
		else if(answer == DCAPI2_REPLACE && ctx.hasBytes) { current = ctx.bytes; v.hasBytes = true; v.bytes = current; }
	}
	v.answer = consumed ? DCAPI2_CONSUME : (v.hasBytes ? DCAPI2_REPLACE : DCAPI2_PASS);
	return v;
}

string Mock::render(const string& text, const vector<DecorateOp>& ops) {
	struct Mark { size_t pos; int order; string text; };   // order: 0 closes, 1 opens
	vector<Mark> marks;
	vector<const DecorateOp*> replaces;
	for(const auto& op: ops) {
		string open, close;
		switch(op.type) {
		case DecorateOp::Link: open = "<a href=\"" + op.text + "\">"; close = "</a>"; break;
		case DecorateOp::Replace: replaces.push_back(&op); continue;
		case DecorateOp::Style:
			switch(op.style) {
			case DCAPI2_STYLE_BOLD: open = "<b>"; close = "</b>"; break;
			case DCAPI2_STYLE_ITALIC: open = "<i>"; close = "</i>"; break;
			case DCAPI2_STYLE_STRIKE: open = "<s>"; close = "</s>"; break;
			case DCAPI2_STYLE_CODE: open = "<code>"; close = "</code>"; break;
			case DCAPI2_STYLE_COLOR: { char b[32]; snprintf(b, sizeof(b), "<c:%06x>", op.arg); open = b; close = "</c>"; break; }
			case DCAPI2_STYLE_BACKGROUND: { char b[32]; snprintf(b, sizeof(b), "<bg:%06x>", op.arg); open = b; close = "</bg>"; break; }
			}
			break;
		}
		marks.push_back({ op.start, 1, open });
		marks.push_back({ op.end, 0, close });
	}
	stable_sort(marks.begin(), marks.end(), [](const Mark& a, const Mark& b) { return a.pos != b.pos ? a.pos < b.pos : a.order < b.order; });
	string out;
	size_t mi = 0;
	for(size_t i = 0; i <= text.size(); ++i) {
		while(mi < marks.size() && marks[mi].pos == i) out += marks[mi++].text;
		if(i == text.size()) break;
		const DecorateOp* inside = nullptr;
		for(const auto* r: replaces) if(i >= r->start && i < r->end) inside = r;
		if(inside) { if(i == inside->start) out += inside->text; continue; }
		out += text[i];
	}
	return out;
}

bool Mock::runCommand(const string& line, dcapi2_id hub, dcapi2_id user) {
	if(line.size() < 2 || line[0] != '/') return false;
	size_t end = 1;
	while(end < line.size() && line[end] != ' ' && line[end] != '\t') ++end;
	const string name = lowered(line.substr(1, end - 1));
	size_t begin = end;
	while(begin < line.size() && (line[begin] == ' ' || line[begin] == '\t')) ++begin;
	size_t last = line.size();
	while(last > begin && (line[last - 1] == ' ' || line[last - 1] == '\t' || line[last - 1] == '\r' || line[last - 1] == '\n')) --last;
	const string args = line.substr(begin, last - begin);
	CommandRec rec;
	{
		lock_guard<mutex> lock(pimpl->mtx);
		auto it = find_if(pimpl->commands.begin(), pimpl->commands.end(), [&](const auto& c) { return c.name == name; });
		if(it == pimpl->commands.end()) return false;
		rec = *it;
	}
	pimpl->onUi([&] {
		dcapi2_command_ctx ctx {};
		ctx.size = sizeof(ctx); ctx.hub = hub; ctx.user = user; ctx.name = { name.c_str(), name.size() }; ctx.args = { args.c_str(), args.size() };
		rec.fn(pimpl->session(), rec.user, &ctx);
	});
	return true;
}

bool Mock::clickMenu(int32_t menu, const string& label, dcapi2_id hub, dcapi2_id user) {
	MenuRec rec;
	{
		lock_guard<mutex> lock(pimpl->mtx);
		auto it = find_if(pimpl->menus.begin(), pimpl->menus.end(), [&](const auto& m) { return m.menu == menu && m.label == label; });
		if(it == pimpl->menus.end()) return false;
		rec = *it;
	}
	pimpl->onUi([&] {
		dcapi2_menu_ctx ctx {};
		ctx.size = sizeof(ctx); ctx.item = rec.id; ctx.hub = hub; ctx.user = user;
		rec.fn(pimpl->session(), rec.user, &ctx);
	});
	return true;
}

dcapi2_status Mock::userSetting(const string& key, const string& text) {
	auto& I = *pimpl;
	{
		lock_guard<mutex> lock(I.mtx);
		const auto* d = I.decl(key);
		if(!d) return DCAPI2_E_NOTFOUND;
		Entry e;
		e.kind = Impl::kindOf(*d);
		if(e.kind == 'b') { if(text == "1" || text == "true") e.number = 1; else if(text == "0" || text == "false") e.number = 0; else return DCAPI2_E_ARG; }
		else if(e.kind == 'i') { if(!Impl::parseInt(text, e.number)) return DCAPI2_E_ARG; if(d->hasRange && (e.number < d->min || e.number > d->max)) return DCAPI2_E_ARG; }
		else {
			if(!validText(text.data(), text.size())) return DCAPI2_E_ARG;
			if(d->type == "choice" && std::find(d->choices.begin(), d->choices.end(), text) == d->choices.end()) return DCAPI2_E_ARG;
			e.text = text;
		}
		I.config[key] = e;
	}
	emitConfigChanged(key);
	return DCAPI2_OK;
}

void Mock::runOnUi(function<void()> fn) { pimpl->onUi(std::move(fn)); }

vector<string> Mock::menuLabels(int32_t menu) const {
	lock_guard<mutex> lock(pimpl->mtx);
	vector<string> out;
	for(const auto& m: pimpl->menus) if(m.menu == menu) out.push_back(m.label);
	return out;
}
vector<string> Mock::commandNames() const {
	lock_guard<mutex> lock(pimpl->mtx);
	vector<string> out;
	for(const auto& c: pimpl->commands) out.push_back(c.name);
	return out;
}
vector<string> Mock::logLinesOf(const string& title) const {
	lock_guard<mutex> lock(pimpl->mtx);
	for(const auto& t: logTitles) if(t.second == title) { auto it = logLines.find(t.first); return it == logLines.end() ? vector<string>() : it->second; }
	return {};
}
size_t Mock::countStatus(dcapi2_status status) const {
	lock_guard<mutex> lock(pimpl->smutex);
	size_t n = 0;
	for(const auto& c: statusLog) if(c.status == status) ++n;
	return n;
}
void Mock::clearOutput() {
	lock_guard<mutex> lock(pimpl->mtx);                        // the ledger first, then the status log: the order note() takes them in
	lock_guard<mutex> status_lock(pimpl->smutex);
	sent.clear(); notices.clear(); sounds.clear(); systemLog.clear(); httpCalls.clear(); queueOps.clear(); statusLog.clear(); stoppingLog.clear();
	for(auto& l: logLines) l.second.clear();
}
void Mock::completeHttp(dcapi2_id id, int32_t status, dcapi2_status error, const string& message, const string& body) {
	HttpCall call;
	bool found = false;
	{
		lock_guard<mutex> lock(pimpl->mtx);
		for(auto& h: pimpl->https) if(h.call.id == id && !h.done) { h.done = true; call = h.call; found = true; }
	}
	if(!found) return;
	pimpl->post([this, call, status, error, message, body] {
		if(state != Running) return;
		dcapi2_http_result r {};
		r.size = sizeof(r); r.status = status; r.error = error; r.total = body.size();
		r.message = { message.c_str(), message.size() };
		r.body = { reinterpret_cast<const uint8_t*>(body.data()), body.size() };
		call.done(pimpl->session(), call.user, call.id, &r);
	});
}
bool Mock::httpPending(dcapi2_id id) const {
	lock_guard<mutex> lock(pimpl->mtx);
	for(const auto& h: pimpl->https) if(h.call.id == id && !h.done) return true;
	return false;
}
bool Mock::hasConfig(const string& key) const { lock_guard<mutex> lock(pimpl->mtx); return pimpl->config.count(key) != 0; }
string Mock::configText(const string& key) const {
	lock_guard<mutex> lock(pimpl->mtx);
	auto it = pimpl->config.find(key);
	if(it == pimpl->config.end()) return {};
	return it->second.kind == 's' ? it->second.text : to_string(it->second.number);
}
void Mock::setConfigRaw(const string& key, const string& text, char type) {
	lock_guard<mutex> lock(pimpl->mtx);
	Entry e; e.kind = type;
	if(type == 's') e.text = text; else e.number = strtoll(text.c_str(), nullptr, 10);
	pimpl->config[key] = e;
}
size_t Mock::subscriptions() const { lock_guard<mutex> lock(pimpl->mtx); return pimpl->subs.size(); }
size_t Mock::registeredCommands() const { lock_guard<mutex> lock(pimpl->mtx); return pimpl->commands.size(); }
size_t Mock::registeredMenus() const { lock_guard<mutex> lock(pimpl->mtx); return pimpl->menus.size(); }
size_t Mock::openLogs() const { lock_guard<mutex> lock(pimpl->mtx); return pimpl->views.size(); }

} // namespace mock

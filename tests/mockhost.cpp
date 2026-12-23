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

namespace fs = std::filesystem;

namespace mock {

static std::atomic<uint64_t> g_usedCaps { 0 }, g_listedCaps { 0 };        // across every Mock of the process: for the audit of what a plugin asks for
uint64_t usedCapabilities() { return g_usedCaps; }
uint64_t listedCapabilities() { return g_listedCaps; }
std::string capabilityNames(uint64_t mask) {
	static const std::pair<const char*, uint64_t> names[] = {
		{ "chat.read", DCAPI2_CAP_CHAT_READ }, { "chat.write", DCAPI2_CAP_CHAT_WRITE }, { "chat.intercept", DCAPI2_CAP_CHAT_INTERCEPT },
		{ "net.tap", DCAPI2_CAP_NET_TAP }, { "net.tap.credentials", DCAPI2_CAP_NET_TAP_CREDENTIALS }, { "net.intercept", DCAPI2_CAP_NET_INTERCEPT },
		{ "net.udp.send", DCAPI2_CAP_NET_UDP_SEND }, { "hub.read", DCAPI2_CAP_HUB_READ }, { "hub.control", DCAPI2_CAP_HUB_CONTROL },
		{ "queue.read", DCAPI2_CAP_QUEUE_READ }, { "queue.write", DCAPI2_CAP_QUEUE_WRITE }, { "http", DCAPI2_CAP_HTTP },
		{ "core.stats", DCAPI2_CAP_CORE_STATS }, { "ui.menu", DCAPI2_CAP_UI_MENU }, { "ui.view", DCAPI2_CAP_UI_VIEW },
		{ "ui.notify", DCAPI2_CAP_UI_NOTIFY }, { "ui.native", DCAPI2_CAP_UI_NATIVE },
	};
	std::string out;
	for(const auto& n: names) if(mask & n.second) out += (out.empty() ? "" : " ") + std::string(n.first);
	return out.empty() ? std::string("(none)") : out;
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

bool validSaveName(const std::string& name) {
	if(name.empty() || name.size() > 128 || name[0] == '.') return false;
	for(const auto c: name) {
		const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ' ';
		if(!ok) return false;
	}
	if(name.back() == '.' || name.back() == ' ') return false;
	std::string stem = name.substr(0, name.find('.'));
	for(auto& c: stem) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
	while(!stem.empty() && stem.back() == ' ') stem.pop_back();
	static const char* const reserved[] = { "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
		"lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9" };
	for(const auto r: reserved) if(stem == r) return false;
	return true;
}

bool isBase32(const std::string& s) {
	if(s.size() != 39) return false;
	for(const char c: s) if(!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7'))) return false;
	return true;
}

std::string lowered(std::string s) {
	for(auto& c: s) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
	return s;
}

// The credentials the host removes from what a plugin without net.tap.credentials may see.
bool redactNetLine(bool nmdc, const char* data, size_t length, std::string& out) {
	if(nmdc) {
		static const char prefix[] = "$MyPass ";
		if(length >= sizeof(prefix) - 1 && memcmp(data, prefix, sizeof(prefix) - 1) == 0) { out = "$MyPass *"; return true; }
		return false;
	}
	const bool password = length >= 5 && memcmp(data, "HPAS ", 5) == 0;
	bool changed = false;
	std::string result;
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
	std::mutex lock;
	std::deque<std::chrono::steady_clock::time_point> hits;
	bool allow(size_t count, int64_t windowMs) {
		std::lock_guard<std::mutex> guard(lock);
		const auto now = std::chrono::steady_clock::now();
		while(!hits.empty() && now - hits.front() > std::chrono::milliseconds(windowMs)) hits.pop_front();
		if(hits.size() >= count) return false;
		hits.push_back(now);
		return true;
	}
};

uint64_t capabilityBit(const std::string& name) {
	static const std::map<std::string, uint64_t> bits = {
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
	std::string key, type, def;
	bool hasDef = false, hasRange = false;
	int64_t min = 0, max = 0;
	std::vector<std::string> choices;
};
struct Entry { char kind = 's'; std::string text; int64_t number = 0; };

std::string attribute(const std::string& tag, const std::string& name, bool& found) {
	const std::regex re("\\b" + name + "=\"([^\"]*)\"");
	std::smatch m;
	found = std::regex_search(tag, m, re);
	return found ? m[1].str() : std::string();
}

std::string unescapeXml(std::string s) {
	const std::pair<const char*, const char*> table[] = { { "&lt;", "<" }, { "&gt;", ">" }, { "&quot;", "\"" }, { "&apos;", "'" }, { "&amp;", "&" } };
	for(const auto& t: table) {
		for(size_t pos = 0; (pos = s.find(t.first, pos)) != std::string::npos; ) { s.replace(pos, strlen(t.first), t.second); pos += strlen(t.second); }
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
	std::atomic<bool> removed { false };
	std::atomic<int> running { 0 };
};
struct CommandRec { dcapi2_id id; std::string name, help; dcapi2_command_fn fn; void* user; };
struct MenuRec { dcapi2_id id; int32_t menu; std::string label; dcapi2_menu_fn fn; void* user; };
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
	std::vector<Decl> decls;
	std::vector<std::string> hosts;

	std::mutex mutex;                                  // the ledger
	std::atomic<dcapi2_id> nextId { 1 };
	std::vector<std::shared_ptr<Sub>> subs;
	std::vector<CommandRec> commands;
	std::vector<MenuRec> menus;
	std::vector<dcapi2_id> views;
	std::map<std::string, Entry> config;
	std::map<dcapi2_id, Hub> hubs;
	std::map<dcapi2_id, User> users;
	std::map<std::string, QueueItem> queue;
	std::vector<PendingHttp> https;
	bool uiReady = false;
	uint32_t uiFlags = 0;
	Window sendRate, queueRate, hubRate, notifyRate, viewRate, logRate;

	// dispatcher thread
	std::mutex qmutex;
	std::condition_variable qcv, idlecv;
	std::deque<std::function<void()>> tasks;
	bool busy = false, quitDispatcher = false;
	std::thread dispatcher;
	size_t queued = 0, droppedTotal = 0;

	// UI thread
	std::mutex umutex;
	std::condition_variable ucv;
	std::deque<std::function<void()>> uiTasks;
	bool quitUi = false;
	std::thread uiThread;

	dcapi2_session* session() { return reinterpret_cast<dcapi2_session*>(&m); }
	static Mock* from(dcapi2_session* s) { return reinterpret_cast<Mock*>(s); }

	bool granted(uint64_t cap) const { g_usedCaps |= cap; return cap == 0 || (m.granted_ & cap) != 0; }

	std::mutex smutex;                                 // the status log alone: note() is called with the ledger locked
	dcapi2_status note(const char* fn, dcapi2_status status) {
		if(status != DCAPI2_OK) {
			std::lock_guard<std::mutex> lock(smutex);
			// Once stop has begun the host has revoked everything, so the plugin giving its handles back is answered E_STATE:
			// that is how it is meant to go and is kept apart, for a test that wants to see what the plugin did while stopping.
			if(status == DCAPI2_E_STATE && m.state_ == Mock::Stopping) m.stoppingLog.push_back({ fn, status });
			else m.statusLog.push_back({ fn, status });
		}
		return status;
	}

	// enter(): the state and the capability, as the host checks them.
	dcapi2_status enter(uint64_t cap, bool allowStarting = true) {
		const auto st = m.state_;
		if(st != Mock::Running && !(allowStarting && st == Mock::Starting)) return DCAPI2_E_STATE;
		if(!granted(cap)) return DCAPI2_E_DENIED;
		return DCAPI2_OK;
	}

	dcapi2_status readStr(const dcapi2_str& in, size_t max, std::string& out, bool text = true) {
		if(in.len && !in.data) return DCAPI2_E_ARG;
		if(in.len > max) return DCAPI2_E_LIMIT;
		if(text && in.len && !validText(in.data, in.len)) return DCAPI2_E_ARG;
		out.assign(in.data ? in.data : "", in.len);
		return DCAPI2_OK;
	}
	dcapi2_status readBytes(const dcapi2_bytes& in, size_t max, std::string& out) {
		if(in.len && !in.data) return DCAPI2_E_ARG;
		if(in.len > max) return DCAPI2_E_LIMIT;
		out.assign(reinterpret_cast<const char*>(in.data), in.len);
		return DCAPI2_OK;
	}

	// packed records
	struct Field { size_t offset; const std::string* text; };
	template<class T> dcapi2_status fill(const T& base, std::initializer_list<Field> fields, void* buf, size_t cap, size_t* needed) {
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
		dispatcher = std::thread([this] {
			for(;;) {
				std::function<void()> task;
				{
					std::unique_lock<std::mutex> lock(qmutex);
					busy = false;
					idlecv.notify_all();
					qcv.wait(lock, [&] { return quitDispatcher || !tasks.empty(); });
					if(tasks.empty() && quitDispatcher) return;
					task = std::move(tasks.front());
					tasks.pop_front();
					busy = true;
				}
				{ std::lock_guard<std::mutex> lock(m.threadMutex); m.observerThreads.insert(std::this_thread::get_id()); }
				task();
			}
		});
		uiThread = std::thread([this] {
			for(;;) {
				std::function<void()> task;
				{
					std::unique_lock<std::mutex> lock(umutex);
					ucv.wait(lock, [&] { return quitUi || !uiTasks.empty(); });
					if(uiTasks.empty() && quitUi) return;
					task = std::move(uiTasks.front());
					uiTasks.pop_front();
				}
				{ std::lock_guard<std::mutex> lock(m.threadMutex); m.uiThreads.insert(std::this_thread::get_id()); }
				task();
			}
		});
	}
	void stopThreads() {
		{ std::lock_guard<std::mutex> lock(qmutex); quitDispatcher = true; }
		qcv.notify_all();
		if(dispatcher.joinable()) dispatcher.join();
		{ std::lock_guard<std::mutex> lock(umutex); quitUi = true; }
		ucv.notify_all();
		if(uiThread.joinable()) uiThread.join();
	}
	void post(std::function<void()> task) {
		std::lock_guard<std::mutex> lock(qmutex);
		if(tasks.size() >= 20000) { ++droppedTotal; return; }
		tasks.push_back(std::move(task));
		qcv.notify_one();
	}
	void sync() {
		std::unique_lock<std::mutex> lock(qmutex);
		idlecv.wait(lock, [&] { return tasks.empty() && !busy; });
	}
	void onUi(std::function<void()> fn) {
		auto done = std::make_shared<std::promise<void>>();
		auto future = done->get_future();
		{
			std::lock_guard<std::mutex> lock(umutex);
			uiTasks.push_back([fn = std::move(fn), done] { fn(); done->set_value(); });
		}
		ucv.notify_one();
		future.get();
	}

	// Queue one observer callback.
	void deliver(int32_t event, const std::function<void(Sub&)>& call) {
		std::vector<std::shared_ptr<Sub>> targets;
		{
			std::lock_guard<std::mutex> lock(mutex);
			for(const auto& s: subs) if(s->published && !s->interceptor && s->event == event && !s->removed) targets.push_back(s);
		}
		for(const auto& s: targets) {
			post([this, s, call] {
				if(s->removed || m.state_ != Mock::Running) return;
				++s->running;
				call(*s);
				--s->running;
			});
		}
	}
	std::vector<std::shared_ptr<Sub>> interceptors(int32_t event) {
		std::vector<std::shared_ptr<Sub>> out;
		std::lock_guard<std::mutex> lock(mutex);
		for(const auto& s: subs) if(s->published && s->interceptor && s->event == event && !s->removed) out.push_back(s);
		return out;
	}

	// ---- the interceptor context (as in the host)
	struct Ctx : dcapi2_intercept_ctx {
		enum class Kind { Chat, Net, Decorate };
		Kind kind;
		const std::string* original;
		std::vector<DecorateOp>* ops;
		std::string text, bytes;
		bool hasText = false, hasBytes = false;
		Ctx(Kind k, const std::string* o = nullptr, std::vector<DecorateOp>* p = nullptr) : kind(k), original(o), ops(p) {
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
		static bool boundary(const std::string& t, uint32_t p) { return p == 0 || p >= t.size() || (static_cast<unsigned char>(t[p]) & 0xC0) != 0x80; }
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
			x->ops->push_back({ DecorateOp::Style, s, e, st, arg, std::string() });
			return DCAPI2_OK;
		}
		static bool allowedLink(const std::string& url) {
			if(url.empty() || url.size() > 2048 || !validText(url.data(), url.size())) return false;
			for(const auto ch: url) if(ch == ' ' || ch == '"' || ch == '\'' || ch == '<' || ch == '>' || ch == '\\' || ch == '\t' || ch == '\r' || ch == '\n') return false;
			const auto colon = url.find(':');
			if(colon == std::string::npos || colon == 0 || colon > 8) return false;
			const auto scheme = lowered(url.substr(0, colon));
			for(const char* a: { "http", "https", "magnet", "dchub", "nmdcs", "adc", "adcs" }) if(scheme == a) return true;
			return false;
		}
		static dcapi2_status setLink(dcapi2_intercept_ctx* c, uint32_t s, uint32_t e, dcapi2_str url) {
			auto* x = self(c);
			if(auto r = x->checkRange(s, e)) return r;
			if(url.len && !url.data) return DCAPI2_E_ARG;
			std::string target(url.data ? url.data : "", url.len);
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
			x->ops->push_back({ DecorateOp::Replace, s, e, 0, 0, std::string(v.data ? v.data : "", v.len) });
			return DCAPI2_OK;
		}
	};

	// ---- config
	const Decl* decl(const std::string& key) const { for(const auto& d: decls) if(d.key == key) return &d; return nullptr; }
	static bool parseInt(const std::string& s, int64_t& out) {
		if(s.empty()) return false;
		char* end = nullptr;
		errno = 0;
		const long long v = strtoll(s.c_str(), &end, 10);
		if(errno || end != s.c_str() + s.size()) return false;
		out = v;
		return true;
	}
	bool find(const std::string& key, Entry& out) {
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
	static bool validKey(const std::string& k) {
		if(k.empty() || k.size() > 64) return false;
		for(const char c: k) if(!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-')) return false;
		return true;
	}
	dcapi2_status cfgPrologue(dcapi2_str key, std::string& name) {
		if(auto st = enter(0)) return st;
		if(auto st = readStr(key, 64, name)) return st;
		if(!validKey(name)) return DCAPI2_E_ARG;
		return DCAPI2_OK;
	}
	dcapi2_status cfgStore(const std::string& key, Entry e) {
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
	static const std::string name = "NoxDC++ (mock)", version = "0.0", platform = "pe-x64", locale = "en";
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
	std::string line;
	if(I.readStr(text, 4096, line)) { I.note("log", DCAPI2_E_ARG); return; }
	std::lock_guard<std::mutex> lock(I.mutex);
	I.m.systemLog.push_back(line);
}

extern const dcapi2_ui uiTable;

const void* h_extension(dcapi2_session* s, const char* name, uint32_t minVersion) {
	auto& I = impl(s);
	if(I.enter(0) || !name) return nullptr;
	const std::string wanted(name);
	if(wanted == DCAPI2_EXT_UI) {
		if(!I.opt.ui || minVersion > 1) return nullptr;
		if((I.m.granted_ & (DCAPI2_CAP_UI_MENU | DCAPI2_CAP_UI_VIEW | DCAPI2_CAP_UI_NOTIFY)) == 0) return nullptr;
		return &uiTable;
	}
	return nullptr;
}

dcapi2_status h_plugin_running(dcapi2_session* s, dcapi2_str, int32_t* running) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return st;
	if(!running) return DCAPI2_E_ARG;
	*running = 0;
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
	auto sub = std::make_shared<Sub>();
	sub->id = I.nextId++;
	sub->event = event; sub->interceptor = interceptor; sub->observer = observer; sub->intercept = fn; sub->user = user;
	if(!interceptor && opts && DCAPI2_HAS(opts, dcapi2_observe_opts, max_payload)) sub->maxPayload = std::min<uint32_t>(opts->max_payload, 1u << 20);
	bool replay = false;
	{
		std::lock_guard<std::mutex> lock(I.mutex);
		if(I.m.state_ != Mock::Running && I.m.state_ != Mock::Starting) return I.note(name, DCAPI2_E_STATE);
		if(I.subs.size() >= 128) return I.note(name, DCAPI2_E_LIMIT);
		if(interceptor) {
			size_t count = 0;
			for(const auto& other: I.subs) if(other->interceptor && other->event == event) ++count;
			if(count >= 16) return I.note(name, DCAPI2_E_LIMIT);
		}
		sub->published = I.m.state_ == Mock::Running;
		I.subs.push_back(sub);
		replay = sub->published && !interceptor && event == DCAPI2_EV_UI_READY && I.uiReady;
	}
	if(replay) {
		const uint32_t flags = I.uiFlags;
		I.post([sub, &I, flags] {
			if(sub->removed) return;
			dcapi2_ui_event ev {}; ev.size = sizeof(ev); ev.flags = flags;
			++sub->running; sub->observer(I.session(), sub->user, DCAPI2_EV_UI_READY, &ev); --sub->running;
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
	std::shared_ptr<Sub> found;
	{
		std::lock_guard<std::mutex> lock(I.mutex);
		auto it = std::find_if(I.subs.begin(), I.subs.end(), [&](const auto& x) { return x->id == id; });
		if(it == I.subs.end()) return I.note("unsubscribe", DCAPI2_E_STALE);
		found = *it;
		I.subs.erase(it);
	}
	found->removed = true;
	return DCAPI2_OK;
}

dcapi2_status h_register_command(dcapi2_session* s, dcapi2_str name, dcapi2_str help, dcapi2_command_fn fn, void* user, dcapi2_id* out) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return I.note("register_command", st);
	if(!fn || !out) return I.note("register_command", DCAPI2_E_ARG);
	std::string n, h;
	if(auto st = I.readStr(name, 32, n)) return I.note("register_command", st);
	if(auto st = I.readStr(help, 256, h)) return I.note("register_command", st);
	n = lowered(n);
	if(n.empty()) return I.note("register_command", DCAPI2_E_ARG);
	for(const char c: n) if(!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return I.note("register_command", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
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
	std::lock_guard<std::mutex> lock(I.mutex);
	auto it = std::find_if(I.commands.begin(), I.commands.end(), [&](const auto& c) { return c.id == id; });
	if(it == I.commands.end()) return I.note("unregister_command", DCAPI2_E_STALE);
	I.commands.erase(it);
	return DCAPI2_OK;
}

dcapi2_status h_cfg_get_str(dcapi2_session* s, dcapi2_str key, char* buf, size_t cap, size_t* needed) {
	auto& I = impl(s);
	std::string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_get_str", st);
	std::lock_guard<std::mutex> lock(I.mutex);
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
	std::string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_get_i64", st);
	if(!out) return I.note("cfg_get_i64", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	Entry e;
	if(!I.find(name, e)) return I.note("cfg_get_i64", DCAPI2_E_NOTFOUND);
	if(e.kind != 'i') return I.note("cfg_get_i64", DCAPI2_E_TYPE);
	*out = e.number;
	return DCAPI2_OK;
}
dcapi2_status h_cfg_get_bool(dcapi2_session* s, dcapi2_str key, int32_t* out) {
	auto& I = impl(s);
	std::string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_get_bool", st);
	if(!out) return I.note("cfg_get_bool", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	Entry e;
	if(!I.find(name, e)) return I.note("cfg_get_bool", DCAPI2_E_NOTFOUND);
	if(e.kind != 'b') return I.note("cfg_get_bool", DCAPI2_E_TYPE);
	*out = e.number ? 1 : 0;
	return DCAPI2_OK;
}
dcapi2_status h_cfg_set_str(dcapi2_session* s, dcapi2_str key, dcapi2_str value) {
	auto& I = impl(s);
	std::string name, text;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_set_str", st);
	if(auto st = I.readStr(value, 64 * 1024, text)) return I.note("cfg_set_str", st);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(const auto* d = I.decl(name)) {
		if(Mock::Impl::kindOf(*d) != 's') return I.note("cfg_set_str", DCAPI2_E_TYPE);
		if(d->type == "choice" && std::find(d->choices.begin(), d->choices.end(), text) == d->choices.end()) return I.note("cfg_set_str", DCAPI2_E_ARG);
	}
	Entry e; e.kind = 's'; e.text = text;
	return I.note("cfg_set_str", I.cfgStore(name, e));
}
dcapi2_status h_cfg_set_i64(dcapi2_session* s, dcapi2_str key, int64_t value) {
	auto& I = impl(s);
	std::string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_set_i64", st);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(const auto* d = I.decl(name)) {
		if(Mock::Impl::kindOf(*d) != 'i') return I.note("cfg_set_i64", DCAPI2_E_TYPE);
		if(d->hasRange && (value < d->min || value > d->max)) return I.note("cfg_set_i64", DCAPI2_E_ARG);
	}
	Entry e; e.kind = 'i'; e.number = value;
	return I.note("cfg_set_i64", I.cfgStore(name, e));
}
dcapi2_status h_cfg_set_bool(dcapi2_session* s, dcapi2_str key, int32_t value) {
	auto& I = impl(s);
	std::string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_set_bool", st);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(const auto* d = I.decl(name)) if(Mock::Impl::kindOf(*d) != 'b') return I.note("cfg_set_bool", DCAPI2_E_TYPE);
	Entry e; e.kind = 'b'; e.number = value ? 1 : 0;
	return I.note("cfg_set_bool", I.cfgStore(name, e));
}
dcapi2_status h_cfg_remove(dcapi2_session* s, dcapi2_str key) {
	auto& I = impl(s);
	std::string name;
	if(auto st = I.cfgPrologue(key, name)) return I.note("cfg_remove", st);
	std::lock_guard<std::mutex> lock(I.mutex);
	return I.config.erase(name) ? DCAPI2_OK : DCAPI2_E_NOTFOUND;
}

// hubs and users
dcapi2_status h_hub_list(dcapi2_session* s, dcapi2_id* ids, size_t cap, size_t* count) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_READ)) return I.note("hub_list", st);
	if(!count || (cap && !ids)) return I.note("hub_list", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	size_t total = 0;
	for(const auto& h: I.hubs) { if(total < cap) ids[total] = h.first; ++total; }
	*count = total;
	return total > cap ? DCAPI2_E_BUFFER : DCAPI2_OK;
}
dcapi2_status h_hub_find(dcapi2_session* s, dcapi2_str url, dcapi2_id* hub) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_READ)) return I.note("hub_find", st);
	std::string wanted;
	if(!hub) return I.note("hub_find", DCAPI2_E_ARG);
	if(auto st = I.readStr(url, 512, wanted)) return I.note("hub_find", st);
	std::lock_guard<std::mutex> lock(I.mutex);
	for(const auto& h: I.hubs) if(lowered(h.second.url) == lowered(wanted)) { *hub = h.first; return DCAPI2_OK; }
	return DCAPI2_E_NOTFOUND;
}
dcapi2_status h_hub_info(dcapi2_session* s, dcapi2_id id, void* buf, size_t cap, size_t* needed) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_READ)) return I.note("hub_info", st);
	std::lock_guard<std::mutex> lock(I.mutex);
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
	std::string address, name;
	if(auto st = I.readStr(url, 512, address)) return I.note("hub_connect", st);
	if(auto st = I.readStr(nick, 128, name)) return I.note("hub_connect", st);
	bool ok = false;
	const auto l = lowered(address);
	for(const char* scheme: { "adc://", "adcs://", "dchub://", "nmdcs://", "nmdc://" }) if(l.compare(0, strlen(scheme), scheme) == 0 && l.size() > strlen(scheme)) ok = true;
	if(!ok || address.find_first_of(" \t\r\n") != std::string::npos) return I.note("hub_connect", DCAPI2_E_ARG);
	if(!I.opt.ui) return I.note("hub_connect", DCAPI2_E_UNSUPPORTED);
	if(!I.hubRate.allow(20, 10000)) return I.note("hub_connect", DCAPI2_E_LIMIT);
	if(hub) *hub = 0;
	std::lock_guard<std::mutex> lock(I.mutex);
	I.m.sent.push_back({ "connect", 0, address, 0, 0 });
	return DCAPI2_OK;
}
dcapi2_status h_hub_close(dcapi2_session* s, dcapi2_id id) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_CONTROL, false)) return I.note("hub_close", st);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(!I.hubs.count(id)) return I.note("hub_close", DCAPI2_E_STALE);
	I.m.sent.push_back({ "close", id, "", 0, 0 });
	return DCAPI2_OK;
}
dcapi2_status h_hub_send_raw(dcapi2_session* s, dcapi2_id id, dcapi2_bytes line) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_CONTROL, false)) return I.note("hub_send_raw", st);
	std::string data;
	if(auto st = I.readBytes(line, 64 * 1024, data)) return I.note("hub_send_raw", st);
	std::lock_guard<std::mutex> lock(I.mutex);
	auto it = I.hubs.find(id);
	if(it == I.hubs.end()) return I.note("hub_send_raw", DCAPI2_E_STALE);
	if(data.find(it->second.protocol == DCAPI2_PROTO_ADC ? '\n' : '|') != std::string::npos) return I.note("hub_send_raw", DCAPI2_E_ARG);
	if(!(it->second.flags & DCAPI2_HUBF_CONNECTED)) return I.note("hub_send_raw", DCAPI2_E_STATE);
	if(!I.sendRate.allow(100, 1000)) return I.note("hub_send_raw", DCAPI2_E_LIMIT);
	I.m.sent.push_back({ "raw", id, data, 0, 0 });
	return DCAPI2_OK;
}
dcapi2_status h_hub_emulate(dcapi2_session* s, dcapi2_id, dcapi2_bytes) { return impl(s).note("hub_emulate", DCAPI2_E_UNSUPPORTED); }
dcapi2_status h_user_find(dcapi2_session* s, dcapi2_str cid, dcapi2_str hubUrl, dcapi2_id* user) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_HUB_READ)) return I.note("user_find", st);
	std::string c, h;
	if(!user) return I.note("user_find", DCAPI2_E_ARG);
	if(auto st = I.readStr(cid, 64, c)) return I.note("user_find", st);
	if(auto st = I.readStr(hubUrl, 512, h)) return I.note("user_find", st);
	if(!isBase32(c)) return I.note("user_find", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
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
	std::lock_guard<std::mutex> lock(I.mutex);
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
	std::string message;
	if(auto st = I.readStr(text, 64 * 1024, message)) return I.note("chat_send", st);
	if(message.empty()) return I.note("chat_send", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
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
	std::string message;
	if(auto st = I.readStr(text, 64 * 1024, message)) return I.note("chat_local", st);
	if(kind != DCAPI2_LOCAL_CLIENT && kind != DCAPI2_LOCAL_STATUS && kind != DCAPI2_LOCAL_SYSTEM) return I.note("chat_local", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(!I.hubs.count(id)) return I.note("chat_local", DCAPI2_E_STALE);
	I.m.sent.push_back({ "local", id, message, 0, kind });
	return DCAPI2_OK;
}
dcapi2_status h_pm_send(dcapi2_session* s, dcapi2_id id, dcapi2_str text, uint32_t flags) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_CHAT_WRITE, false)) return I.note("pm_send", st);
	if((flags & ~DCAPI2_CHAT_FLAG_THIRD_PERSON) != 0) return I.note("pm_send", DCAPI2_E_ARG);
	std::string message;
	if(auto st = I.readStr(text, 64 * 1024, message)) return I.note("pm_send", st);
	if(message.empty()) return I.note("pm_send", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(!I.users.count(id)) return I.note("pm_send", DCAPI2_E_STALE);
	if(!I.sendRate.allow(100, 1000)) return I.note("pm_send", DCAPI2_E_LIMIT);
	I.m.sent.push_back({ "pm", id, message, flags, 0 });
	return DCAPI2_OK;
}

// peers: a plugin that watches does not need them in these tests
dcapi2_status h_peer_info(dcapi2_session* s, dcapi2_id, void*, size_t, size_t*) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_NET_TAP)) return I.note("peer_info", st);
	return DCAPI2_E_STALE;
}
dcapi2_status h_peer_send(dcapi2_session* s, dcapi2_id, dcapi2_bytes) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_NET_INTERCEPT, false)) return I.note("peer_send", st);
	return I.note("peer_send", DCAPI2_E_STALE);
}
dcapi2_status h_peer_close(dcapi2_session* s, dcapi2_id, int32_t) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_NET_INTERCEPT, false)) return I.note("peer_close", st);
	return I.note("peer_close", DCAPI2_E_STALE);
}
dcapi2_status h_udp_send(dcapi2_session* s, dcapi2_str, uint32_t, dcapi2_bytes) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_NET_UDP_SEND, false)) return I.note("udp_send", st);
	return I.note("udp_send", DCAPI2_E_ARG);
}

// queue
std::string queueTarget(Mock::Impl& I, const std::string& target) {
	if(target.empty() || target.size() > 1024) return target;
	const bool absolute = target[0] == '/' || (target.size() > 1 && target[1] == ':') || target[0] == '\\';
	return absolute ? target : I.m.downloadDir + target;
}
dcapi2_status h_queue_info(dcapi2_session* s, dcapi2_str target, void* buf, size_t cap, size_t* needed) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_READ)) return I.note("queue_info", st);
	std::string path;
	if(auto st = I.readStr(target, 1024, path)) return I.note("queue_info", st);
	path = queueTarget(I, path);
	std::lock_guard<std::mutex> lock(I.mutex);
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
	std::string root, path;
	if(auto st = I.readStr(tth, 64, root)) return I.note("queue_add_file", st);
	if(auto st = I.readStr(target, 1024, path)) return I.note("queue_add_file", st);
	path = queueTarget(I, path);
	if(!isBase32(root) || size > static_cast<uint64_t>(INT64_MAX)) return I.note("queue_add_file", DCAPI2_E_ARG);
	if(path.compare(0, I.m.downloadDir.size(), I.m.downloadDir) != 0 || path.find("..") != std::string::npos) return I.note("queue_add_file", DCAPI2_E_ARG);
	if(!I.queueRate.allow(100, 10000)) return I.note("queue_add_file", DCAPI2_E_LIMIT);
	std::lock_guard<std::mutex> lock(I.mutex);
	I.m.queueOps.push_back("add " + path);
	return DCAPI2_OK;
}
dcapi2_status h_queue_add_list(dcapi2_session* s, dcapi2_id user, uint32_t flags) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_WRITE, false)) return I.note("queue_add_list", st);
	if(flags != 0) return I.note("queue_add_list", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(!I.users.count(user)) return I.note("queue_add_list", DCAPI2_E_STALE);
	if(!I.queueRate.allow(100, 10000)) return I.note("queue_add_list", DCAPI2_E_LIMIT);
	I.m.queueOps.push_back("list " + std::to_string(user));
	return DCAPI2_OK;
}
dcapi2_status h_queue_remove(dcapi2_session* s, dcapi2_str target) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_WRITE, false)) return I.note("queue_remove", st);
	std::string path;
	if(auto st = I.readStr(target, 1024, path)) return I.note("queue_remove", st);
	path = queueTarget(I, path);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(!I.queue.erase(path)) return DCAPI2_E_NOTFOUND;
	I.m.queueOps.push_back("remove " + path);
	return DCAPI2_OK;
}
dcapi2_status h_queue_set_priority(dcapi2_session* s, dcapi2_str target, int32_t priority) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_WRITE, false)) return I.note("queue_set_priority", st);
	std::string path;
	if(auto st = I.readStr(target, 1024, path)) return I.note("queue_set_priority", st);
	path = queueTarget(I, path);
	if(priority < 0 || priority > 5) return I.note("queue_set_priority", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	auto it = I.queue.find(path);
	if(it == I.queue.end()) return DCAPI2_E_NOTFOUND;
	it->second.priority = priority;
	I.m.queueOps.push_back("priority " + path + " " + std::to_string(priority));
	return DCAPI2_OK;
}
dcapi2_status h_queue_pause(dcapi2_session* s, dcapi2_str target, int32_t* paused) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_QUEUE_WRITE, false)) return I.note("queue_pause", st);
	std::string path;
	if(auto st = I.readStr(target, 1024, path)) return I.note("queue_pause", st);
	path = queueTarget(I, path);
	if(!paused) return I.note("queue_pause", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	auto it = I.queue.find(path);
	if(it == I.queue.end()) return DCAPI2_E_NOTFOUND;
	if(*paused) it->second.priority = 0; else if(it->second.priority == 0) it->second.priority = 3;
	*paused = it->second.priority == 0 ? 1 : 0;
	I.m.queueOps.push_back("pause " + path + " " + std::to_string(*paused));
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
	std::string url, name;
	if(auto st = I.readStr(request->url, 2048, url, false)) return I.note("http_get", st);
	if(auto st = I.readStr(request->save_path, 128, name, false)) return I.note("http_get", st);
	if(!name.empty() && !validSaveName(name)) return I.note("http_get", DCAPI2_E_ARG);
	// PluginHttp::validUrl
	for(const char c: url) if(static_cast<unsigned char>(c) <= 0x20 || c == 0x7f || c == '#' || c == '\\') return I.note("http_get", DCAPI2_E_ARG);
	if(url.compare(0, 8, "https://") != 0) return I.note("http_get", DCAPI2_E_ARG);
	size_t hostEnd = url.find_first_of("/?", 8);
	std::string authority = url.substr(8, hostEnd == std::string::npos ? std::string::npos : hostEnd - 8);
	if(authority.empty() || authority.find('@') != std::string::npos || authority.find('[') != std::string::npos) return I.note("http_get", DCAPI2_E_ARG);
	std::string host = lowered(authority.substr(0, authority.find(':')));
	if(authority.find(':') != std::string::npos && authority.substr(authority.find(':') + 1) != "443") return I.note("http_get", DCAPI2_E_ARG);
	if(std::find(I.hosts.begin(), I.hosts.end(), host) == I.hosts.end()) return I.note("http_get", DCAPI2_E_DENIED);
	std::lock_guard<std::mutex> lock(I.mutex);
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
		std::lock_guard<std::mutex> lock(I.mutex);
		for(auto& h: I.https) if(h.call.id == id && !h.done) { h.done = true; call = h.call; found = true; }
	}
	if(!found) return I.note("http_cancel", DCAPI2_E_STALE);
	I.post([&I, call] {
		dcapi2_http_result r {};
		r.size = sizeof(r); r.error = DCAPI2_E_STATE;
		const std::string message = "The request was canceled";
		r.message = { message.data(), message.size() };
		if(I.m.state_ == Mock::Running) call.done(I.session(), call.user, call.id, &r);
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
	std::string label, icon;
	if(auto st = I.readStr(item->label, 64, label)) return I.note("menu_add", st);
	if(label.empty() || label.find_first_of("\r\n\t") != std::string::npos) return I.note("menu_add", DCAPI2_E_ARG);
	if(auto st = I.readStr(item->icon, 128, icon)) return I.note("menu_add", st);
	if(!icon.empty() && !validSaveName(icon)) return I.note("menu_add", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(I.menus.size() >= 32) return I.note("menu_add", DCAPI2_E_LIMIT);
	const auto id = I.nextId++;
	I.menus.push_back({ id, item->menu, label, item->fn, item->user });
	*out = id;
	return DCAPI2_OK;
}
dcapi2_status h_menu_remove(dcapi2_session* s, dcapi2_id id) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return I.note("menu_remove", st);
	std::lock_guard<std::mutex> lock(I.mutex);
	auto it = std::find_if(I.menus.begin(), I.menus.end(), [&](const auto& m) { return m.id == id; });
	if(it == I.menus.end()) return I.note("menu_remove", DCAPI2_E_STALE);
	I.menus.erase(it);
	return DCAPI2_OK;
}
dcapi2_status h_notify(dcapi2_session* s, dcapi2_str title, dcapi2_str text) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_UI_NOTIFY, false)) return I.note("notify", st);
	if(!I.opt.ui) return I.note("notify", DCAPI2_E_UNSUPPORTED);
	std::string heading, body;
	if(auto st = I.readStr(title, 128, heading)) return I.note("notify", st);
	if(auto st = I.readStr(text, 512, body)) return I.note("notify", st);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(I.m.enforceNotifyLimit && !I.notifyRate.allow(5, 10000)) return I.note("notify", DCAPI2_E_LIMIT);
	I.m.notices.push_back({ heading, body });
	return DCAPI2_OK;
}
dcapi2_status h_play_sound(dcapi2_session* s, dcapi2_str file) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_UI_NOTIFY, false)) return I.note("play_sound", st);
	if(!I.opt.ui) return I.note("play_sound", DCAPI2_E_UNSUPPORTED);
	std::string name;
	if(auto st = I.readStr(file, 128, name)) return I.note("play_sound", st);
	if(!validSaveName(name)) return I.note("play_sound", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(I.m.enforceNotifyLimit && !I.notifyRate.allow(5, 10000)) return I.note("play_sound", DCAPI2_E_LIMIT);
	std::error_code ec;
	if(!fs::exists(fs::path(I.opt.installDir) / name, ec) && !fs::exists(fs::path(I.opt.dataDir) / name, ec)) return DCAPI2_E_NOTFOUND;
	I.m.sounds.push_back(name);
	return DCAPI2_OK;
}
dcapi2_status h_log_open(dcapi2_session* s, dcapi2_str title, dcapi2_id* view) {
	auto& I = impl(s);
	if(auto st = I.enter(DCAPI2_CAP_UI_VIEW, false)) return I.note("log_open", st);
	if(!I.opt.ui) return I.note("log_open", DCAPI2_E_UNSUPPORTED);
	std::string name;
	if(!view) return I.note("log_open", DCAPI2_E_ARG);
	if(auto st = I.readStr(title, 64, name)) return I.note("log_open", st);
	if(name.empty()) return I.note("log_open", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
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
	std::string text;
	if(auto st = I.readStr(line, 4096, text)) return I.note("log_append", st);
	if(severity < DCAPI2_SEV_INFO || severity > DCAPI2_SEV_ERROR) return I.note("log_append", DCAPI2_E_ARG);
	std::lock_guard<std::mutex> lock(I.mutex);
	if(std::find(I.views.begin(), I.views.end(), view) == I.views.end()) return I.note("log_append", DCAPI2_E_STALE);
	if(!I.viewRate.allow(500, 1000)) return I.note("log_append", DCAPI2_E_LIMIT);
	const char* tag[] = { "", "Warning: ", "Error: " };
	I.m.logLines[view].push_back(std::string(tag[severity]) + text);
	return DCAPI2_OK;
}
dcapi2_status h_log_close(dcapi2_session* s, dcapi2_id view) {
	auto& I = impl(s);
	if(auto st = I.enter(0)) return I.note("log_close", st);
	std::lock_guard<std::mutex> lock(I.mutex);
	auto it = std::find(I.views.begin(), I.views.end(), view);
	if(it == I.views.end()) return I.note("log_close", DCAPI2_E_STALE);
	I.views.erase(it);
	return DCAPI2_OK;
}

const dcapi2_ui uiTable = { sizeof(dcapi2_ui), 1, h_menu_add, h_menu_remove, h_notify, h_play_sound, h_log_open, h_log_append, h_log_close };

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

Mock::Mock(Options options) : impl_(new Impl(*this, std::move(options))) {}
Mock::~Mock() {
	if(state_ == Running || state_ == Starting) stop();
	if(impl_->dispatcher.joinable() || impl_->uiThread.joinable()) impl_->stopThreads();
#ifdef _WIN32
	if(impl_->lib) FreeLibrary(impl_->lib);
#else
	if(impl_->lib) dlclose(impl_->lib);
#endif
}

bool Mock::load(std::string& error) {
	auto& I = *impl_;
	// manifest
	std::ifstream in(I.opt.manifest, std::ios::binary);
	if(!in) { error = "cannot read the manifest " + I.opt.manifest; return false; }
	std::stringstream buffer; buffer << in.rdbuf();
	const std::string xml = buffer.str();
	std::smatch match;
	if(std::regex_search(xml, match, std::regex("<UUID>([^<]+)</UUID>"))) manifestUuid = match[1];
	if(std::regex_search(xml, match, std::regex("<Version>([^<]+)</Version>"))) manifestVersion = match[1];
	const std::regex capabilityRe("<Capability>([^<]+)</Capability>"), hostRe("<Host>([^<]+)</Host>"), choiceRe("<Choice\\s[^>]*Value=\"([^\"]*)\"");
	for(std::sregex_iterator it(xml.begin(), xml.end(), capabilityRe), end; it != end; ++it) {
		const auto bit = capabilityBit((*it)[1]);
		if(!bit) { error = "unknown capability " + (*it)[1].str(); return false; }
		manifestCaps_ |= bit;
		g_listedCaps |= bit;
	}
	for(std::sregex_iterator it(xml.begin(), xml.end(), hostRe), end; it != end; ++it) I.hosts.push_back(lowered((*it)[1]));
	{
		const std::regex settingRe("<Setting\\s([^>]*?)(/?)>");
		for(std::sregex_iterator it(xml.begin(), xml.end(), settingRe), end; it != end; ++it) {
			Decl d;
			const std::string tag = (*it)[1];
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
				const std::string inner = xml.substr(from, to - from);
				for(std::sregex_iterator c(inner.begin(), inner.end(), choiceRe), cend; c != cend; ++c) d.choices.push_back(unescapeXml((*c)[1]));
			}
			I.decls.push_back(d);
		}
	}
	granted_ = 0;
	for(const char* name: { "chat.read", "chat.write", "chat.intercept", "net.tap", "net.tap.credentials", "net.intercept", "net.udp.send", "hub.read",
		"hub.control", "queue.read", "queue.write", "http", "core.stats", "ui.menu", "ui.view", "ui.notify", "ui.native" }) {
		const auto bit = capabilityBit(name);
		if((manifestCaps_ & bit) && !I.opt.deny.count(name)) granted_ |= bit;
	}
	// library
#ifdef _WIN32
	I.lib = LoadLibraryA(I.opt.library.c_str());
	if(!I.lib) { error = "LoadLibrary failed (" + std::to_string(GetLastError()) + ") for " + I.opt.library; return false; }
	I.fnDescribe = reinterpret_cast<dcapi2_plugin_describe_fn>(reinterpret_cast<void*>(GetProcAddress(I.lib, "dcapi2_plugin_describe")));
	I.fnStart = reinterpret_cast<dcapi2_plugin_start_fn>(reinterpret_cast<void*>(GetProcAddress(I.lib, "dcapi2_plugin_start")));
	I.fnStop = reinterpret_cast<dcapi2_plugin_stop_fn>(reinterpret_cast<void*>(GetProcAddress(I.lib, "dcapi2_plugin_stop")));
#else
	I.lib = dlopen(I.opt.library.c_str(), RTLD_NOW | RTLD_LOCAL);
	if(!I.lib) { error = std::string("dlopen failed: ") + dlerror(); return false; }
	I.fnDescribe = reinterpret_cast<dcapi2_plugin_describe_fn>(dlsym(I.lib, "dcapi2_plugin_describe"));
	I.fnStart = reinterpret_cast<dcapi2_plugin_start_fn>(dlsym(I.lib, "dcapi2_plugin_start"));
	I.fnStop = reinterpret_cast<dcapi2_plugin_stop_fn>(dlsym(I.lib, "dcapi2_plugin_stop"));
#endif
	if(!I.fnDescribe || !I.fnStart || !I.fnStop) { error = "the library does not export the three functions"; return false; }
	// describe, and the checks the host makes
	desc_ = {};
	desc_.size = sizeof(desc_);
	if(I.fnDescribe(&desc_) != DCAPI2_OK) { error = "describe failed"; return false; }
	describedUuid = desc_.uuid ? desc_.uuid : "";
	describedName = desc_.name ? desc_.name : "";
	describedVersion = desc_.version ? desc_.version : "";
	if(desc_.api_major != DCAPI2_MAJOR || desc_.api_minor > DCAPI2_MINOR) { error = "wrong API version"; return false; }
	if(lowered(describedUuid) != lowered(manifestUuid)) { error = "the UUID of the library (" + describedUuid + ") is not the manifest's (" + manifestUuid + ")"; return false; }
	if(describedVersion != manifestVersion) { error = "the version of the library (" + describedVersion + ") is not the manifest's (" + manifestVersion + ")"; return false; }
	if((desc_.capabilities & ~manifestCaps_) != 0) { error = "the library asks for more than the manifest lists"; return false; }
	if(desc_.capabilities != manifestCaps_) { error = "the manifest lists a capability the library does not ask for (mask " + std::to_string(desc_.capabilities) + " vs " + std::to_string(manifestCaps_) + ")"; return false; }
	return true;
}

dcapi2_status Mock::start() {
	auto& I = *impl_;
	I.startThreads();
	state_ = Starting;
	const auto status = I.fnStart(I.session(), hostTable());
	if(status != DCAPI2_OK) {
		state_ = Stopped;
		I.stopThreads();
		std::lock_guard<std::mutex> lock(I.mutex);
		I.subs.clear(); I.commands.clear(); I.menus.clear(); I.views.clear();
		return status;
	}
	bool replay = false;
	std::vector<std::shared_ptr<Sub>> late;
	{
		std::lock_guard<std::mutex> lock(I.mutex);
		state_ = Running;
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
				if(s->removed) return;
				dcapi2_ui_event ev {}; ev.size = sizeof(ev); ev.flags = flags;
				++s->running; s->observer(I.session(), s->user, DCAPI2_EV_UI_READY, &ev); --s->running;
			});
		}
	}
	return DCAPI2_OK;
}

void Mock::stop() {
	auto& I = *impl_;
	if(state_ != Running && state_ != Starting) return;
	std::vector<std::shared_ptr<Sub>> subs;
	{
		std::lock_guard<std::mutex> lock(I.mutex);
		state_ = Stopping;            // from here every call of the plugin answers DCAPI2_E_STATE, and no callback starts
		subs = I.subs;
		for(auto& s: subs) s->removed = true;
		I.commands.clear(); I.menus.clear();
		for(auto& h: I.https) h.done = true;       // requests are canceled without a call
	}
	// wait for callbacks that are running
	const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
	for(;;) {
		bool busy = false;
		for(auto& s: subs) if(s->running.load() > 0) busy = true;
		if(!busy || std::chrono::steady_clock::now() > until) break;
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	I.sync();
	I.fnStop(I.session());
	{
		std::lock_guard<std::mutex> lock(I.mutex);
		I.subs.clear(); I.views.clear();
	}
	state_ = Stopped;
	I.stopThreads();
}

void Mock::sync() { impl_->sync(); }

Hub& Mock::addHub(const std::string& url, const std::string& name, const std::string& nick) {
	std::lock_guard<std::mutex> lock(impl_->mutex);
	Hub h;
	h.id = impl_->nextId++; h.url = url; h.name = name; h.nick = nick;
	return impl_->hubs[h.id] = h;
}
User& Mock::addUser(dcapi2_id hub, const std::string& nick, const std::string& cid, uint32_t flags) {
	std::lock_guard<std::mutex> lock(impl_->mutex);
	User u;
	u.id = impl_->nextId++; u.hub = hub; u.nick = nick; u.cid = cid; u.flags = flags;
	auto it = impl_->hubs.find(hub);
	if(it != impl_->hubs.end()) u.hub_url = it->second.url;
	return impl_->users[u.id] = u;
}
void Mock::removeUser(dcapi2_id user) { std::lock_guard<std::mutex> lock(impl_->mutex); impl_->users.erase(user); }
QueueItem& Mock::addQueueItem(const QueueItem& item) { std::lock_guard<std::mutex> lock(impl_->mutex); return impl_->queue[item.target] = item; }
void Mock::removeQueueItem(const std::string& target) { std::lock_guard<std::mutex> lock(impl_->mutex); impl_->queue.erase(target); }
const Hub* Mock::hub(dcapi2_id id) const { auto it = impl_->hubs.find(id); return it == impl_->hubs.end() ? nullptr : &it->second; }
const User* Mock::user(dcapi2_id id) const { auto it = impl_->users.find(id); return it == impl_->users.end() ? nullptr : &it->second; }

void Mock::emitUserOnline(const User& u) {
	impl_->deliver(DCAPI2_EV_USER_ONLINE, [this, u](Sub& s) {
		dcapi2_user_info r {};
		r.size = sizeof(r); r.id = u.id; r.hub = u.hub; r.flags = u.flags; r.protocol = u.protocol; r.sid = u.sid;
		r.nick = { u.nick.c_str(), u.nick.size() }; r.cid = { u.cid.c_str(), u.cid.size() };
		r.hub_url = { u.hub_url.c_str(), u.hub_url.size() }; r.ip = { u.ip.c_str(), u.ip.size() };
		s.observer(impl_->session(), s.user, DCAPI2_EV_USER_ONLINE, &r);
	});
}
void Mock::emitUserOffline(const User& u) {
	impl_->deliver(DCAPI2_EV_USER_OFFLINE, [this, u](Sub& s) {
		dcapi2_user_info r {};
		r.size = sizeof(r); r.id = u.id; r.hub = u.hub; r.flags = u.flags;
		r.nick = { u.nick.c_str(), u.nick.size() }; r.cid = { u.cid.c_str(), u.cid.size() }; r.hub_url = { u.hub_url.c_str(), u.hub_url.size() };
		s.observer(impl_->session(), s.user, DCAPI2_EV_USER_OFFLINE, &r);
	});
}
static void hubRecord(const Hub& h, dcapi2_hub_info& r) {
	r.size = sizeof(r); r.id = h.id; r.flags = h.flags; r.protocol = h.protocol; r.port = h.port; r.users = h.users;
	r.url = { h.url.c_str(), h.url.size() }; r.ip = { h.ip.c_str(), h.ip.size() }; r.name = { h.name.c_str(), h.name.size() }; r.nick = { h.nick.c_str(), h.nick.size() };
}
void Mock::emitHubOnline(const Hub& h) {
	impl_->deliver(DCAPI2_EV_HUB_ONLINE, [this, h](Sub& s) { dcapi2_hub_info r {}; hubRecord(h, r); s.observer(impl_->session(), s.user, DCAPI2_EV_HUB_ONLINE, &r); });
}
void Mock::emitHubOffline(const Hub& h) {
	impl_->deliver(DCAPI2_EV_HUB_OFFLINE, [this, h](Sub& s) { dcapi2_hub_info r {}; hubRecord(h, r); s.observer(impl_->session(), s.user, DCAPI2_EV_HUB_OFFLINE, &r); });
}
void Mock::emitQueue(int32_t event, const QueueItem& q) {
	impl_->deliver(event, [this, event, q](Sub& s) {
		dcapi2_queue_info r {};
		r.size = sizeof(r); r.flags = q.flags; r.file_size = q.size; r.downloaded = q.downloaded; r.priority = q.priority; r.sources = q.sources;
		r.target = { q.target.c_str(), q.target.size() }; r.location = { q.location.c_str(), q.location.size() };
		r.tth = { q.tth.c_str(), q.tth.size() }; r.source = { q.source.c_str(), q.source.size() };
		s.observer(impl_->session(), s.user, event, &r);
	});
}
void Mock::emitTimerSecond(uint64_t utc, uint64_t tick) {
	impl_->deliver(DCAPI2_EV_TIMER_SECOND, [this, utc, tick](Sub& s) { dcapi2_timer_event r {}; r.size = sizeof(r); r.utc = utc; r.tick = tick; s.observer(impl_->session(), s.user, DCAPI2_EV_TIMER_SECOND, &r); });
}
void Mock::emitTimerMinute(uint64_t utc, uint64_t tick) {
	impl_->deliver(DCAPI2_EV_TIMER_MINUTE, [this, utc, tick](Sub& s) { dcapi2_timer_event r {}; r.size = sizeof(r); r.utc = utc; r.tick = tick; s.observer(impl_->session(), s.user, DCAPI2_EV_TIMER_MINUTE, &r); });
}
void Mock::emitUiReady(uint32_t flags) {
	{ std::lock_guard<std::mutex> lock(impl_->mutex); impl_->uiReady = true; impl_->uiFlags = flags; }
	impl_->deliver(DCAPI2_EV_UI_READY, [this, flags](Sub& s) { dcapi2_ui_event r {}; r.size = sizeof(r); r.flags = flags; s.observer(impl_->session(), s.user, DCAPI2_EV_UI_READY, &r); });
	// In the program nobody can click a menu before the interface is ready, and the plugin has been told by then: so is the plugin here.
	if(state_ == Running) impl_->sync();
}
void Mock::emitConfigChanged(const std::string& key) {
	impl_->deliver(DCAPI2_EV_CONFIG_CHANGED, [this, key](Sub& s) { dcapi2_config_event r {}; r.size = sizeof(r); r.key = { key.c_str(), key.size() }; s.observer(impl_->session(), s.user, DCAPI2_EV_CONFIG_CHANGED, &r); });
}
void Mock::emitDropped(int32_t forEvent, uint64_t dropped) {
	impl_->deliver(forEvent, [this, dropped](Sub& s) { dcapi2_dropped_event r {}; r.size = sizeof(r); r.dropped = dropped; r.total = dropped; s.observer(impl_->session(), s.user, DCAPI2_EV_DROPPED, &r); });
}

static void noteIntercept(Mock& m) { std::lock_guard<std::mutex> lock(m.threadMutex); m.interceptThreads.insert(std::this_thread::get_id()); }

Verdict Mock::chat(int32_t event, dcapi2_id hub, dcapi2_id user, const std::string& nick, const std::string& text, uint32_t flags) {
	Verdict v;
	impl_->deliver(event, [this, event, hub, user, nick, text, flags](Sub& s) {
		dcapi2_chat_event e {};
		e.size = sizeof(e); e.flags = flags; e.hub = hub; e.user = user; e.nick = { nick.c_str(), nick.size() }; e.text = { text.c_str(), text.size() };
		s.observer(impl_->session(), s.user, event, &e);
	});
	std::string current = text;
	bool consumed = false;
	for(const auto& sub: impl_->interceptors(event)) {
		if(consumed) break;
		Impl::Ctx ctx(Impl::Ctx::Kind::Chat);
		dcapi2_chat_event e {};
		e.size = sizeof(e); e.flags = flags; e.hub = hub; e.user = user; e.nick = { nick.c_str(), nick.size() }; e.text = { current.c_str(), current.size() };
		noteIntercept(*this);
		++sub->running;
		const auto answer = sub->intercept(impl_->session(), sub->user, event, &e, &ctx);
		--sub->running;
		if(answer == DCAPI2_CONSUME) consumed = true;
		else if(answer == DCAPI2_REPLACE && ctx.hasText) { current = ctx.text; v.hasText = true; v.text = current; }
	}
	v.answer = consumed ? DCAPI2_CONSUME : (v.hasText ? DCAPI2_REPLACE : DCAPI2_PASS);
	return v;
}

Verdict Mock::decorate(dcapi2_id hub, dcapi2_id user, const std::string& nick, const std::string& text, uint32_t flags) {
	Verdict v;
	if(text.empty()) return v;
	dcapi2_decorate_event e {};
	e.size = sizeof(e); e.flags = flags; e.hub = hub; e.user = user; e.nick = { nick.c_str(), nick.size() }; e.text = { text.c_str(), text.size() };
	for(const auto& sub: impl_->interceptors(DCAPI2_EV_CHAT_DECORATE)) {
		Impl::Ctx ctx(Impl::Ctx::Kind::Decorate, &text, &v.ops);
		noteIntercept(*this);
		++sub->running;
		sub->intercept(impl_->session(), sub->user, DCAPI2_EV_CHAT_DECORATE, &e, &ctx);       // the answer is ignored, as in the host
		--sub->running;
	}
	return v;
}

Verdict Mock::net(const NetMsg& n) {
	Verdict v;
	const bool nmdc = n.protocol == DCAPI2_PROTO_NMDC;
	std::string redacted;
	const bool sensitive = redactNetLine(nmdc, n.payload.data(), n.payload.size(), redacted);
	// observers
	std::vector<std::shared_ptr<Sub>> targets;
	{
		std::lock_guard<std::mutex> lock(impl_->mutex);
		for(const auto& s: impl_->subs) if(s->published && !s->interceptor && s->event == n.event && !s->removed) targets.push_back(s);
	}
	for(const auto& sub: targets) {
		const uint32_t cap = sub->maxPayload ? sub->maxPayload : 64 * 1024;
		const bool raw = !sensitive || (granted_ & DCAPI2_CAP_NET_TAP_CREDENTIALS);
		const std::string source = raw ? n.payload : redacted;
		const size_t take = std::min<size_t>(source.size(), cap);
		const std::string payload = source.substr(0, take);
		uint32_t flags = n.flags;
		if(!raw) flags |= DCAPI2_NETF_REDACTED;
		if(take < source.size()) flags |= DCAPI2_NETF_TRUNCATED;
		const uint64_t original = source.size();
		impl_->post([this, sub, n, payload, flags, original] {
			if(sub->removed || state_ != Running) return;
			dcapi2_net_event e {};
			e.size = sizeof(e); e.flags = flags; e.channel = n.channel; e.protocol = n.protocol; e.hub = n.hub; e.peer = n.peer; e.port = n.port;
			e.original_len = original; e.ip = { n.ip.c_str(), n.ip.size() }; e.encoding = { n.encoding.c_str(), n.encoding.size() };
			e.payload = { reinterpret_cast<const uint8_t*>(payload.data()), payload.size() };
			++sub->running;
			sub->observer(impl_->session(), sub->user, n.event, &e);
			--sub->running;
		});
	}
	// interceptors
	std::string current = n.payload;
	bool consumed = false;
	for(const auto& sub: impl_->interceptors(n.event)) {
		if(consumed) break;
		if(sensitive && !(granted_ & DCAPI2_CAP_NET_TAP_CREDENTIALS)) continue;
		Impl::Ctx ctx(Impl::Ctx::Kind::Net);
		dcapi2_net_event e {};
		e.size = sizeof(e); e.flags = n.flags; e.channel = n.channel; e.protocol = n.protocol; e.hub = n.hub; e.peer = n.peer; e.port = n.port;
		e.original_len = current.size(); e.ip = { n.ip.c_str(), n.ip.size() }; e.encoding = { n.encoding.c_str(), n.encoding.size() };
		e.payload = { reinterpret_cast<const uint8_t*>(current.data()), current.size() };
		noteIntercept(*this);
		++sub->running;
		const auto answer = sub->intercept(impl_->session(), sub->user, n.event, &e, &ctx);
		--sub->running;
		if(answer == DCAPI2_CONSUME) consumed = true;
		else if(answer == DCAPI2_REPLACE && ctx.hasBytes) { current = ctx.bytes; v.hasBytes = true; v.bytes = current; }
	}
	v.answer = consumed ? DCAPI2_CONSUME : (v.hasBytes ? DCAPI2_REPLACE : DCAPI2_PASS);
	return v;
}

std::string Mock::render(const std::string& text, const std::vector<DecorateOp>& ops) {
	struct Mark { size_t pos; int order; std::string text; };   // order: 0 closes, 1 opens
	std::vector<Mark> marks;
	std::vector<const DecorateOp*> replaces;
	for(const auto& op: ops) {
		std::string open, close;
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
	std::stable_sort(marks.begin(), marks.end(), [](const Mark& a, const Mark& b) { return a.pos != b.pos ? a.pos < b.pos : a.order < b.order; });
	std::string out;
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

bool Mock::runCommand(const std::string& line, dcapi2_id hub, dcapi2_id user) {
	if(line.size() < 2 || line[0] != '/') return false;
	size_t end = 1;
	while(end < line.size() && line[end] != ' ' && line[end] != '\t') ++end;
	const std::string name = lowered(line.substr(1, end - 1));
	size_t begin = end;
	while(begin < line.size() && (line[begin] == ' ' || line[begin] == '\t')) ++begin;
	size_t last = line.size();
	while(last > begin && (line[last - 1] == ' ' || line[last - 1] == '\t' || line[last - 1] == '\r' || line[last - 1] == '\n')) --last;
	const std::string args = line.substr(begin, last - begin);
	CommandRec rec;
	{
		std::lock_guard<std::mutex> lock(impl_->mutex);
		auto it = std::find_if(impl_->commands.begin(), impl_->commands.end(), [&](const auto& c) { return c.name == name; });
		if(it == impl_->commands.end()) return false;
		rec = *it;
	}
	impl_->onUi([&] {
		dcapi2_command_ctx ctx {};
		ctx.size = sizeof(ctx); ctx.hub = hub; ctx.user = user; ctx.name = { name.c_str(), name.size() }; ctx.args = { args.c_str(), args.size() };
		rec.fn(impl_->session(), rec.user, &ctx);
	});
	return true;
}

bool Mock::clickMenu(int32_t menu, const std::string& label, dcapi2_id hub, dcapi2_id user) {
	MenuRec rec;
	{
		std::lock_guard<std::mutex> lock(impl_->mutex);
		auto it = std::find_if(impl_->menus.begin(), impl_->menus.end(), [&](const auto& m) { return m.menu == menu && m.label == label; });
		if(it == impl_->menus.end()) return false;
		rec = *it;
	}
	impl_->onUi([&] {
		dcapi2_menu_ctx ctx {};
		ctx.size = sizeof(ctx); ctx.item = rec.id; ctx.hub = hub; ctx.user = user;
		rec.fn(impl_->session(), rec.user, &ctx);
	});
	return true;
}

dcapi2_status Mock::userSetting(const std::string& key, const std::string& text) {
	auto& I = *impl_;
	{
		std::lock_guard<std::mutex> lock(I.mutex);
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

void Mock::runOnUi(std::function<void()> fn) { impl_->onUi(std::move(fn)); }

std::vector<std::string> Mock::menuLabels(int32_t menu) const {
	std::lock_guard<std::mutex> lock(impl_->mutex);
	std::vector<std::string> out;
	for(const auto& m: impl_->menus) if(m.menu == menu) out.push_back(m.label);
	return out;
}
std::vector<std::string> Mock::commandNames() const {
	std::lock_guard<std::mutex> lock(impl_->mutex);
	std::vector<std::string> out;
	for(const auto& c: impl_->commands) out.push_back(c.name);
	return out;
}
std::vector<std::string> Mock::logLinesOf(const std::string& title) const {
	std::lock_guard<std::mutex> lock(impl_->mutex);
	for(const auto& t: logTitles) if(t.second == title) { auto it = logLines.find(t.first); return it == logLines.end() ? std::vector<std::string>() : it->second; }
	return {};
}
size_t Mock::countStatus(dcapi2_status status) const {
	std::lock_guard<std::mutex> lock(impl_->smutex);
	size_t n = 0;
	for(const auto& c: statusLog) if(c.status == status) ++n;
	return n;
}
void Mock::clearOutput() {
	std::lock_guard<std::mutex> lock(impl_->mutex);                        // the ledger first, then the status log: the order note() takes them in
	std::lock_guard<std::mutex> status_lock(impl_->smutex);
	sent.clear(); notices.clear(); sounds.clear(); systemLog.clear(); httpCalls.clear(); queueOps.clear(); statusLog.clear(); stoppingLog.clear();
	for(auto& l: logLines) l.second.clear();
}
void Mock::completeHttp(dcapi2_id id, int32_t status, dcapi2_status error, const std::string& message, const std::string& body) {
	HttpCall call;
	bool found = false;
	{
		std::lock_guard<std::mutex> lock(impl_->mutex);
		for(auto& h: impl_->https) if(h.call.id == id && !h.done) { h.done = true; call = h.call; found = true; }
	}
	if(!found) return;
	impl_->post([this, call, status, error, message, body] {
		if(state_ != Running) return;
		dcapi2_http_result r {};
		r.size = sizeof(r); r.status = status; r.error = error; r.total = body.size();
		r.message = { message.c_str(), message.size() };
		r.body = { reinterpret_cast<const uint8_t*>(body.data()), body.size() };
		call.done(impl_->session(), call.user, call.id, &r);
	});
}
bool Mock::httpPending(dcapi2_id id) const {
	std::lock_guard<std::mutex> lock(impl_->mutex);
	for(const auto& h: impl_->https) if(h.call.id == id && !h.done) return true;
	return false;
}
bool Mock::hasConfig(const std::string& key) const { std::lock_guard<std::mutex> lock(impl_->mutex); return impl_->config.count(key) != 0; }
std::string Mock::configText(const std::string& key) const {
	std::lock_guard<std::mutex> lock(impl_->mutex);
	auto it = impl_->config.find(key);
	if(it == impl_->config.end()) return {};
	return it->second.kind == 's' ? it->second.text : std::to_string(it->second.number);
}
void Mock::setConfigRaw(const std::string& key, const std::string& text, char type) {
	std::lock_guard<std::mutex> lock(impl_->mutex);
	Entry e; e.kind = type;
	if(type == 's') e.text = text; else e.number = strtoll(text.c_str(), nullptr, 10);
	impl_->config[key] = e;
}
size_t Mock::subscriptions() const { std::lock_guard<std::mutex> lock(impl_->mutex); return impl_->subs.size(); }
size_t Mock::registeredCommands() const { std::lock_guard<std::mutex> lock(impl_->mutex); return impl_->commands.size(); }
size_t Mock::registeredMenus() const { std::lock_guard<std::mutex> lock(impl_->mutex); return impl_->menus.size(); }
size_t Mock::openLogs() const { std::lock_guard<std::mutex> lock(impl_->mutex); return impl_->views.size(); }

} // namespace mock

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
 * dcapi2.hpp: C++17 helpers for writing a DCAPI2 plugin (the header-only layer over dcapi2.h).
 *
 *     #include <dcapi2.hpp>
 *
 *     class Hello : public dcapi2::Plugin {
 *         dcapi2_status start(dcapi2::Host& host) override {
 *             command = host.command("hello", "says hello", [&host](const dcapi2_command_ctx& ctx) {
 *                 host.chat_local(ctx.hub, "Hello!");
 *             });
 *             return DCAPI2_OK;
 *         }
 *         dcapi2::Command command;
 *     };
 *     DCAPI2_PLUGIN(Hello, "{c2a4d1c6-4f4b-4a0a-9a3c-5c27d2c3e1a1}", "Hello", "1.0.0", DCAPI2_CAP_CHAT_WRITE, 0)
 *
 * What it does for you:
 *  - the three exported functions, and one object of your class that lives from start to stop;
 *  - subscriptions, commands and menu items as RAII objects that take themselves away when destroyed;
 *  - callbacks as std::function (a lambda may capture state), with exceptions kept from crossing into the host;
 *  - owning copies of the packed hub, user, peer and queue records, and std::string / std::string_view
 *    instead of pointer and length pairs.
 *
 * It adds no state of its own beyond what a plugin object holds, and every call stays one call of the host table.
 * Anything it does not wrap is reachable through Host::table() and Host::session().
 */

#ifndef DCAPI2_HPP
#define DCAPI2_HPP

#include "dcapi2.h"

#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dcapi2 {

// ---- text and bytes ------------------------------------------------------------------------------------

inline dcapi2_str str(std::string_view text) noexcept { return dcapi2_str{ text.data(), text.size() }; }
inline std::string_view view(dcapi2_str text) noexcept {
	return text.data ? std::string_view(text.data, text.len) : std::string_view();
}
inline std::string_view view(dcapi2_bytes data) noexcept {
	return data.data ? std::string_view(reinterpret_cast<const char*>(data.data), data.len) : std::string_view();
}
inline dcapi2_bytes bytes(std::string_view data) noexcept {
	return dcapi2_bytes{ reinterpret_cast<const uint8_t*>(data.data()), data.size() };
}

/** The name of a status code, for a log line. */
inline const char* status_name(dcapi2_status status) noexcept {
	switch(status) {
	case DCAPI2_OK: return "ok";
	case DCAPI2_E_FAIL: return "failed";
	case DCAPI2_E_ARG: return "invalid argument";
	case DCAPI2_E_DENIED: return "denied (capability missing)";
	case DCAPI2_E_STALE: return "stale id";
	case DCAPI2_E_BUFFER: return "buffer too small";
	case DCAPI2_E_LIMIT: return "limit reached";
	case DCAPI2_E_NOTFOUND: return "not found";
	case DCAPI2_E_UNSUPPORTED: return "unsupported";
	case DCAPI2_E_STATE: return "wrong state";
	case DCAPI2_E_EXISTS: return "exists";
	case DCAPI2_E_TYPE: return "wrong type";
	default: return "unknown status";
	}
}

// ---- owning copies of the packed records ---------------------------------------------------------------

struct HubInfo {
	uint32_t flags = 0;
	dcapi2_id id = 0;
	int32_t protocol = DCAPI2_PROTO_UNKNOWN;
	uint32_t port = 0, users = 0;
	std::string url, ip, name, nick;
};

struct UserInfo {
	uint32_t flags = 0;
	dcapi2_id id = 0, hub = 0;
	int32_t protocol = DCAPI2_PROTO_UNKNOWN;
	uint32_t sid = 0;
	std::string nick, cid, hub_url, ip;
};

struct PeerInfo {
	uint32_t flags = 0;
	dcapi2_id id = 0, user = 0;
	int32_t protocol = DCAPI2_PROTO_UNKNOWN;
	uint32_t port = 0;
	std::string ip;
};

struct QueueInfo {
	uint32_t flags = 0;
	uint64_t file_size = 0, downloaded = 0;
	int32_t priority = 0;
	uint32_t sources = 0;
	std::string target, location, tth, source;
};

struct HostInfo {
	uint32_t flags = 0, api_major = 0, api_minor = 0;
	std::string host_name, host_version, platform, locale, install_dir, data_dir;
};

/** Copy a record the host packed (a record handed to an observer is valid only while the callback runs). */
inline HubInfo own(const dcapi2_hub_info& r) {
	HubInfo o;
	o.flags = r.flags; o.id = r.id; o.protocol = r.protocol; o.port = r.port; o.users = r.users;
	o.url = view(r.url); o.ip = view(r.ip); o.name = view(r.name); o.nick = view(r.nick);
	return o;
}
inline UserInfo own(const dcapi2_user_info& r) {
	UserInfo o;
	o.flags = r.flags; o.id = r.id; o.hub = r.hub; o.protocol = r.protocol; o.sid = r.sid;
	o.nick = view(r.nick); o.cid = view(r.cid); o.hub_url = view(r.hub_url); o.ip = view(r.ip);
	return o;
}
inline PeerInfo own(const dcapi2_peer_info& r) {
	PeerInfo o;
	o.flags = r.flags; o.id = r.id; o.user = r.user; o.protocol = r.protocol; o.port = r.port; o.ip = view(r.ip);
	return o;
}
inline QueueInfo own(const dcapi2_queue_info& r) {
	QueueInfo o;
	o.flags = r.flags; o.file_size = r.file_size; o.downloaded = r.downloaded; o.priority = r.priority; o.sources = r.sources;
	o.target = view(r.target); o.location = view(r.location); o.tth = view(r.tth); o.source = view(r.source);
	return o;
}

// ---- callbacks that can be taken away --------------------------------------------------------------------

namespace detail {

struct Box { virtual ~Box() = default; };

template<class F> struct FnBox : Box {
	explicit FnBox(F f) : fn(std::move(f)) {}
	F fn;
};

using ObserveFn = std::function<void (int32_t event, const void* payload)>;
using InterceptFn = std::function<int32_t (int32_t event, const void* payload, dcapi2_intercept_ctx* ctx)>;
using CommandFn = std::function<void (const dcapi2_command_ctx&)>;
using MenuFn = std::function<void (const dcapi2_menu_ctx&)>;
using HttpFn = std::function<void (dcapi2_id request, const dcapi2_http_result&)>;

// Nothing may be thrown into the host.
inline void observe_trampoline(dcapi2_session*, void* user, int32_t event, const void* payload) {
	try { static_cast<FnBox<ObserveFn>*>(user)->fn(event, payload); } catch(...) { }
}
inline int32_t intercept_trampoline(dcapi2_session*, void* user, int32_t event, const void* payload, dcapi2_intercept_ctx* ctx) {
	try { return static_cast<FnBox<InterceptFn>*>(user)->fn(event, payload, ctx); } catch(...) { return DCAPI2_PASS; }
}
inline void command_trampoline(dcapi2_session*, void* user, const dcapi2_command_ctx* ctx) {
	try { static_cast<FnBox<CommandFn>*>(user)->fn(*ctx); } catch(...) { }
}
inline void menu_trampoline(dcapi2_session*, void* user, const dcapi2_menu_ctx* ctx) {
	try { static_cast<FnBox<MenuFn>*>(user)->fn(*ctx); } catch(...) { }
}
/** A request's callback runs once; its box is deleted there. */
inline void http_trampoline(dcapi2_session*, void* user, dcapi2_id request, const dcapi2_http_result* result) {
	std::unique_ptr<FnBox<HttpFn>> box(static_cast<FnBox<HttpFn>*>(user));
	try { box->fn(request, *result); } catch(...) { }
}

} // namespace detail

/** What a handle of the host that must be given back when it is no longer wanted does when it is destroyed. */
class Handle {
public:
	Handle() = default;
	Handle(const Handle&) = delete;
	Handle& operator=(const Handle&) = delete;
	Handle(Handle&& other) noexcept { swap(other); }
	Handle& operator=(Handle&& other) noexcept {
		if(this != &other) { reset(); swap(other); }
		return *this;
	}
	~Handle() { reset(); }

	explicit operator bool() const noexcept { return id_ != 0; }
	dcapi2_id id() const noexcept { return id_; }
	/** Give it back to the host now (the callback is never called after this returns). */
	void reset() noexcept {
		if(id_ && release_) release_(session_, host_, id_);
		id_ = 0;
		box_.reset();     // the host no longer calls it
	}
	/** Give up the handle without telling the host: the host removes it when the plugin stops. */
	void forget() noexcept { id_ = 0; box_.reset(); }

private:
	friend class Host;
	using Release = void (*)(dcapi2_session*, const dcapi2_host*, dcapi2_id);
	Handle(dcapi2_session* s, const dcapi2_host* h, dcapi2_id id, std::unique_ptr<detail::Box> box, Release release) :
		session_(s), host_(h), id_(id), box_(std::move(box)), release_(release) { }
	void swap(Handle& other) noexcept {
		std::swap(session_, other.session_); std::swap(host_, other.host_); std::swap(id_, other.id_);
		std::swap(box_, other.box_); std::swap(release_, other.release_);
	}

	dcapi2_session* session_ = nullptr;
	const dcapi2_host* host_ = nullptr;
	dcapi2_id id_ = 0;
	std::unique_ptr<detail::Box> box_;
	Release release_ = nullptr;
};

using Subscription = Handle;   // observe() and intercept()
using Command = Handle;        // command()
using MenuItem = Handle;       // Ui::menu_add()
using LogView = Handle;        // Ui::log_open()

// ---- the host ---------------------------------------------------------------------------------------------

class Ui;

class Host {
public:
	Host() = default;
	Host(dcapi2_session* session, const dcapi2_host* table) noexcept : session_(session), table_(table) { }

	dcapi2_session* session() const noexcept { return session_; }
	const dcapi2_host* table() const noexcept { return table_; }

	// -- general

	std::optional<HostInfo> info() const {
		dcapi2_host_info raw {};
		raw.size = sizeof(raw);
		if(table_->host_info(session_, &raw) != DCAPI2_OK) return std::nullopt;
		HostInfo o;
		o.flags = raw.flags; o.api_major = raw.api_major; o.api_minor = raw.api_minor;
		o.host_name = view(raw.host_name); o.host_version = view(raw.host_version); o.platform = view(raw.platform);
		o.locale = view(raw.locale); o.install_dir = view(raw.install_dir); o.data_dir = view(raw.data_dir);
		return o;
	}

	void log(int32_t level, std::string_view text) const { table_->log(session_, level, str(text)); }
	void debug(std::string_view text) const { log(DCAPI2_LOG_DEBUG, text); }
	void info(std::string_view text) const { log(DCAPI2_LOG_INFO, text); }
	void warning(std::string_view text) const { log(DCAPI2_LOG_WARNING, text); }
	void error(std::string_view text) const { log(DCAPI2_LOG_ERROR, text); }

	/** Another plugin by UUID: whether it runs. */
	bool plugin_running(std::string_view uuid) const {
		int32_t running = 0;
		return table_->plugin_running(session_, str(uuid), &running) == DCAPI2_OK && running != 0;
	}

	/** An optional feature's table, or nullptr (the host does not offer it, or the capability is missing). */
	template<class T> const T* extension(const char* name, uint32_t min_version = 1) const {
		return static_cast<const T*>(table_->extension(session_, name, min_version));
	}

	// -- events

	/** Watch an event. The callback runs on the plugin's own dispatcher thread, one call at a time, in order. */
	Subscription observe(int32_t event, detail::ObserveFn fn, const dcapi2_observe_opts* opts = nullptr,
		dcapi2_status* status = nullptr) const
	{
		auto box = std::make_unique<detail::FnBox<detail::ObserveFn>>(std::move(fn));
		dcapi2_id id = 0;
		const auto result = table_->observe(session_, event, opts, &detail::observe_trampoline, box.get(), &id);
		if(status) *status = result;
		if(result != DCAPI2_OK) return Subscription();
		return Subscription(session_, table_, id, std::move(box), &release_subscription);
	}

	/** Watch an event whose payload is E (the struct the event comes with), as in observe<dcapi2_chat_event>(DCAPI2_EV_CHAT_IN, ...).
	The callback is given events of that kind only. The report that events were lost (DCAPI2_EV_DROPPED, a dcapi2_dropped_event)
	is delivered to the callback of an observer too, and is not an E: this form leaves it out; the untyped observe() sees it. */
	template<class E, class F> Subscription observe(int32_t event, F fn, const dcapi2_observe_opts* opts = nullptr,
		dcapi2_status* status = nullptr) const
	{
		return observe(event, [event, fn = std::move(fn)](int32_t received, const void* payload) {
			if(received == event) fn(*static_cast<const E*>(payload));
		}, opts, status);
	}

	/** Be asked about an event before it happens: return DCAPI2_PASS, DCAPI2_CONSUME or DCAPI2_REPLACE. Runs on the
	thread that produced the event: keep it quick. */
	Subscription intercept(int32_t event, detail::InterceptFn fn, dcapi2_status* status = nullptr) const {
		auto box = std::make_unique<detail::FnBox<detail::InterceptFn>>(std::move(fn));
		dcapi2_id id = 0;
		const auto result = table_->intercept(session_, event, &detail::intercept_trampoline, box.get(), &id);
		if(status) *status = result;
		if(result != DCAPI2_OK) return Subscription();
		return Subscription(session_, table_, id, std::move(box), &release_subscription);
	}

	template<class E, class F> Subscription intercept(int32_t event, F fn, dcapi2_status* status = nullptr) const {
		return intercept(event, [fn = std::move(fn)](int32_t, const void* payload, dcapi2_intercept_ctx* ctx) -> int32_t {
			return fn(*static_cast<const E*>(payload), *ctx);
		}, status);
	}

	// -- commands typed in chat as /name args

	Command command(std::string_view name, std::string_view help, detail::CommandFn fn, dcapi2_status* status = nullptr) const {
		auto box = std::make_unique<detail::FnBox<detail::CommandFn>>(std::move(fn));
		dcapi2_id id = 0;
		const auto result = table_->register_command(session_, str(name), str(help), &detail::command_trampoline, box.get(), &id);
		if(status) *status = result;
		if(result != DCAPI2_OK) return Command();
		return Command(session_, table_, id, std::move(box), &release_command);
	}

	// -- the plugin's settings (those declared in the manifest are shown to the user by the host)

	std::optional<std::string> get_string(std::string_view key) const {
		// The host counts the terminating NUL in what it reports as needed; the value may grow between two calls.
		size_t needed = 0;
		char small[256];
		auto status = table_->cfg_get_str(session_, str(key), small, sizeof(small), &needed);
		if(status == DCAPI2_OK) return std::string(small, needed ? needed - 1 : 0);
		for(int attempt = 0; attempt < 3 && status == DCAPI2_E_BUFFER; ++attempt) {
			std::string big(needed, '\0');
			status = table_->cfg_get_str(session_, str(key), big.data(), big.size(), &needed);
			if(status == DCAPI2_OK) {
				big.resize(needed ? needed - 1 : 0);
				return big;
			}
		}
		return std::nullopt;
	}
	std::optional<int64_t> get_int(std::string_view key) const {
		int64_t value = 0;
		if(table_->cfg_get_i64(session_, str(key), &value) != DCAPI2_OK) return std::nullopt;
		return value;
	}
	std::optional<bool> get_bool(std::string_view key) const {
		int32_t value = 0;
		if(table_->cfg_get_bool(session_, str(key), &value) != DCAPI2_OK) return std::nullopt;
		return value != 0;
	}
	// (three names rather than one overloaded set(): a string literal would convert to bool before it converts to a string_view)
	dcapi2_status set_string(std::string_view key, std::string_view value) const { return table_->cfg_set_str(session_, str(key), str(value)); }
	dcapi2_status set_int(std::string_view key, int64_t value) const { return table_->cfg_set_i64(session_, str(key), value); }
	dcapi2_status set_bool(std::string_view key, bool value) const { return table_->cfg_set_bool(session_, str(key), value ? 1 : 0); }
	dcapi2_status remove(std::string_view key) const { return table_->cfg_remove(session_, str(key)); }

	// -- hubs and users

	std::vector<dcapi2_id> hubs() const {
		size_t count = 0;
		std::vector<dcapi2_id> ids(64);
		auto status = table_->hub_list(session_, ids.data(), ids.size(), &count);
		if(status == DCAPI2_E_BUFFER) {
			ids.resize(count);
			status = table_->hub_list(session_, ids.data(), ids.size(), &count);
		}
		if(status != DCAPI2_OK) return {};
		ids.resize(count);
		return ids;
	}
	std::optional<dcapi2_id> find_hub(std::string_view url) const {
		dcapi2_id id = 0;
		if(table_->hub_find(session_, str(url), &id) != DCAPI2_OK) return std::nullopt;
		return id;
	}
	std::optional<HubInfo> hub(dcapi2_id id) const { return fetch<HubInfo, dcapi2_hub_info>(id, table_->hub_info); }
	std::optional<dcapi2_id> find_user(std::string_view cid, std::string_view hub_url = {}) const {
		dcapi2_id id = 0;
		if(table_->user_find(session_, str(cid), str(hub_url), &id) != DCAPI2_OK) return std::nullopt;
		return id;
	}
	std::optional<UserInfo> user(dcapi2_id id) const { return fetch<UserInfo, dcapi2_user_info>(id, table_->user_info); }
	/** hub.control: open a hub window (it appears with the hub.online event), close one, send a protocol line. */
	dcapi2_status hub_connect(std::string_view url, std::string_view nick = {}) const {
		dcapi2_id ignored = 0;
		return table_->hub_connect(session_, str(url), str(nick), &ignored);
	}
	dcapi2_status hub_close(dcapi2_id hub) const { return table_->hub_close(session_, hub); }
	dcapi2_status hub_send_raw(dcapi2_id hub, std::string_view line) const { return table_->hub_send_raw(session_, hub, bytes(line)); }
	dcapi2_status hub_emulate(dcapi2_id hub, std::string_view line) const { return table_->hub_emulate(session_, hub, bytes(line)); }

	// -- chat (chat.write)

	dcapi2_status chat_send(dcapi2_id hub, std::string_view text, bool third_person = false) const {
		return table_->chat_send(session_, hub, str(text), third_person ? DCAPI2_CHAT_FLAG_THIRD_PERSON : 0u);
	}
	dcapi2_status chat_local(dcapi2_id hub, std::string_view text, int32_t kind = DCAPI2_LOCAL_CLIENT) const {
		return table_->chat_local(session_, hub, str(text), kind);
	}
	dcapi2_status pm_send(dcapi2_id user, std::string_view text, bool third_person = false) const {
		return table_->pm_send(session_, user, str(text), third_person ? DCAPI2_CHAT_FLAG_THIRD_PERSON : 0u);
	}

	// -- peers and UDP

	std::optional<PeerInfo> peer(dcapi2_id id) const { return fetch<PeerInfo, dcapi2_peer_info>(id, table_->peer_info); }
	dcapi2_status peer_send(dcapi2_id peer, std::string_view line) const { return table_->peer_send(session_, peer, bytes(line)); }
	dcapi2_status peer_close(dcapi2_id peer, bool graceless = false) const { return table_->peer_close(session_, peer, graceless ? 1 : 0); }
	dcapi2_status udp_send(std::string_view ip, uint32_t port, std::string_view data) const {
		return table_->udp_send(session_, str(ip), port, bytes(data));
	}

	// -- the download queue (items are named by target path)

	std::optional<QueueInfo> queue_item(std::string_view target) const {
		size_t needed = 0;
		auto status = table_->queue_info(session_, str(target), nullptr, 0, &needed);
		if(status != DCAPI2_E_BUFFER) return std::nullopt;
		std::vector<uint64_t> buffer((needed + 7) / 8);
		status = table_->queue_info(session_, str(target), buffer.data(), buffer.size() * 8, &needed);
		if(status != DCAPI2_OK) return std::nullopt;
		return own(*reinterpret_cast<const dcapi2_queue_info*>(buffer.data()));
	}
	dcapi2_status queue_add_file(std::string_view tth, uint64_t size, std::string_view target) const {
		return table_->queue_add_file(session_, str(tth), size, str(target));
	}
	dcapi2_status queue_add_list(dcapi2_id user, uint32_t flags = 0) const { return table_->queue_add_list(session_, user, flags); }
	dcapi2_status queue_remove(std::string_view target) const { return table_->queue_remove(session_, str(target)); }
	dcapi2_status queue_set_priority(std::string_view target, int32_t priority) const {
		return table_->queue_set_priority(session_, str(target), priority);
	}
	/** Pause (true) or let run again (false). Returns the status; `paused_now` is whether the item is paused afterwards. */
	dcapi2_status queue_pause(std::string_view target, bool pause, bool* paused_now = nullptr) const {
		int32_t paused = pause ? 1 : 0;
		const auto status = table_->queue_pause(session_, str(target), &paused);
		if(paused_now) *paused_now = paused != 0;
		return status;
	}

	// -- statistics and the web

	std::optional<dcapi2_core_stats> stats() const {
		dcapi2_core_stats raw {};
		raw.size = sizeof(raw);
		if(table_->core_stats(session_, &raw) != DCAPI2_OK) return std::nullopt;
		return raw;
	}

	/** Download from one of the manifest's HttpHosts. `done` runs once, on the dispatcher thread, unless the plugin stops first (a plugin
	that stops cancels its requests without a call, and what `done` captured is then not released). Returns the request's ID, 0 on failure. */
	dcapi2_id http_get(std::string_view url, detail::HttpFn done, std::string_view save_path = {}, uint64_t max_bytes = 0,
		dcapi2_status* status = nullptr) const
	{
		auto box = std::make_unique<detail::FnBox<detail::HttpFn>>(std::move(done));
		dcapi2_http_request request {};
		request.size = sizeof(request);
		request.url = str(url);
		request.save_path = str(save_path);
		request.max_bytes = max_bytes;
		request.done = &detail::http_trampoline;
		request.user = box.get();
		dcapi2_id id = 0;
		const auto result = table_->http_get(session_, &request, &id);
		if(status) *status = result;
		if(result != DCAPI2_OK) return 0;
		box.release();      // the trampoline deletes it when the request finishes
		return id;
	}
	dcapi2_status http_cancel(dcapi2_id request) const { return table_->http_cancel(session_, request); }

	// -- the user interface extension (nullptr in a host without one)

	const dcapi2_ui* ui() const { return extension<dcapi2_ui>(DCAPI2_EXT_UI); }
	/** Add a menu item (DCAPI2_MENU_*) that calls fn on the interface thread. */
	MenuItem menu_add(int32_t menu, std::string_view label, detail::MenuFn fn, std::string_view icon = {},
		dcapi2_status* status = nullptr) const
	{
		const auto* table = ui();
		if(!table) {
			if(status) *status = DCAPI2_E_UNSUPPORTED;
			return MenuItem();
		}
		auto box = std::make_unique<detail::FnBox<detail::MenuFn>>(std::move(fn));
		dcapi2_menu_item item {};
		item.size = sizeof(item);
		item.menu = menu;
		item.label = str(label);
		item.icon = str(icon);
		item.fn = &detail::menu_trampoline;
		item.user = box.get();
		dcapi2_id id = 0;
		const auto result = table->menu_add(session_, &item, &id);
		if(status) *status = result;
		if(result != DCAPI2_OK) return MenuItem();
		return MenuItem(session_, table_, id, std::move(box), &release_menu);
	}
	/** Open a read-only log tab. */
	LogView log_open(std::string_view title, dcapi2_status* status = nullptr) const {
		const auto* table = ui();
		if(!table) {
			if(status) *status = DCAPI2_E_UNSUPPORTED;
			return LogView();
		}
		dcapi2_id id = 0;
		const auto result = table->log_open(session_, str(title), &id);
		if(status) *status = result;
		if(result != DCAPI2_OK) return LogView();
		return LogView(session_, table_, id, nullptr, &release_log);
	}
	dcapi2_status log_append(const LogView& view, int32_t severity, std::string_view line) const {
		const auto* table = ui();
		return table ? table->log_append(session_, view.id(), severity, str(line)) : DCAPI2_E_UNSUPPORTED;
	}
	dcapi2_status notify(std::string_view title, std::string_view text) const {
		const auto* table = ui();
		return table ? table->notify(session_, str(title), str(text)) : DCAPI2_E_UNSUPPORTED;
	}
	dcapi2_status play_sound(std::string_view file) const {
		const auto* table = ui();
		return table ? table->play_sound(session_, str(file)) : DCAPI2_E_UNSUPPORTED;
	}

private:
	template<class Owned, class Raw, class Fn>
	std::optional<Owned> fetch(dcapi2_id id, Fn fn) const {
		size_t needed = 0;
		auto status = fn(session_, id, nullptr, 0, &needed);
		if(status != DCAPI2_E_BUFFER) return std::nullopt;
		std::vector<uint64_t> buffer((needed + 7) / 8);     // the host wants an 8-byte aligned buffer
		status = fn(session_, id, buffer.data(), buffer.size() * 8, &needed);
		if(status != DCAPI2_OK) return std::nullopt;
		return own(*reinterpret_cast<const Raw*>(buffer.data()));
	}

	static void release_subscription(dcapi2_session* s, const dcapi2_host* h, dcapi2_id id) { h->unsubscribe(s, id); }
	static void release_command(dcapi2_session* s, const dcapi2_host* h, dcapi2_id id) { h->unregister_command(s, id); }
	static void release_menu(dcapi2_session* s, const dcapi2_host* h, dcapi2_id id) {
		if(const auto* ui = static_cast<const dcapi2_ui*>(h->extension(s, DCAPI2_EXT_UI, 1))) ui->menu_remove(s, id);
	}
	static void release_log(dcapi2_session* s, const dcapi2_host* h, dcapi2_id id) {
		if(const auto* ui = static_cast<const dcapi2_ui*>(h->extension(s, DCAPI2_EXT_UI, 1))) ui->log_close(s, id);
	}

	dcapi2_session* session_ = nullptr;
	const dcapi2_host* table_ = nullptr;
};

// ---- a plugin as a class -----------------------------------------------------------------------------------

/** Derive from this and name the class in DCAPI2_PLUGIN. One object lives from start() to stop(). The host takes
subscriptions, commands, menu items and logs away when the plugin stops, whether or not the object does. */
class Plugin {
public:
	virtual ~Plugin() = default;
	/** Subscribe and register. Return DCAPI2_OK to run; anything else cancels the start (the object is destroyed). */
	virtual dcapi2_status start(Host& host) = 0;
	/** The plugin is stopping: release what is not an RAII member. The destructor runs right after. */
	virtual void stop() { }
};

namespace detail {
template<class T> struct Instance {
	static std::unique_ptr<T>& get() { static std::unique_ptr<T> instance; return instance; }
	static Host& host() { static Host h; return h; }
};
}

} // namespace dcapi2

/** The three exports of a plugin made from a class derived from dcapi2::Plugin.
 uuid, name and version are string literals ("{...}", "Name", "1.2.3"); capabilities is a mask of DCAPI2_CAP_*
 (at most what info.xml asks for); flags is 0 or DCAPI2_PLUGIN_UNLOAD_SAFE (only when stop() leaves no thread,
 hook or callback behind). */
#define DCAPI2_PLUGIN(Type, uuid_literal, name_literal, version_literal, capabilities_mask, flags_mask) \
	extern "C" { \
	DCAPI2_EXPORT dcapi2_status dcapi2_plugin_describe(dcapi2_plugin_desc* out) { \
		if(!out || out->size < sizeof(dcapi2_plugin_desc)) return DCAPI2_E_ARG; \
		out->flags = (flags_mask); \
		out->api_major = DCAPI2_MAJOR; \
		out->api_minor = DCAPI2_MINOR; \
		out->capabilities = (capabilities_mask); \
		out->uuid = uuid_literal; \
		out->name = name_literal; \
		out->version = version_literal; \
		return DCAPI2_OK; \
	} \
	DCAPI2_EXPORT dcapi2_status dcapi2_plugin_start(dcapi2_session* session, const dcapi2_host* host) { \
		if(!session || !host) return DCAPI2_E_ARG; \
		auto& instance = ::dcapi2::detail::Instance<Type>::get(); \
		if(instance) return DCAPI2_E_STATE; \
		auto& handle = ::dcapi2::detail::Instance<Type>::host(); \
		handle = ::dcapi2::Host(session, host); \
		try { \
			instance.reset(new Type()); \
			const auto status = instance->start(handle); \
			if(status != DCAPI2_OK) instance.reset(); \
			return status; \
		} catch(...) { \
			instance.reset(); \
			return DCAPI2_E_FAIL; \
		} \
	} \
	DCAPI2_EXPORT void dcapi2_plugin_stop(dcapi2_session*) { \
		auto& instance = ::dcapi2::detail::Instance<Type>::get(); \
		if(!instance) return; \
		try { instance->stop(); } catch(...) { } \
		try { instance.reset(); } catch(...) { } \
	} \
	}

#endif // DCAPI2_HPP

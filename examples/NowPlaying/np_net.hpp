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
 * Players and services that answer over a socket, on both platforms:
 *
 *  - VLC's web interface (Tools > Preferences > Show all > Interfaces > Main interfaces > Web, and a password under Lua) at
 *    127.0.0.1:8080, which says what plays, how far, and the tags;
 *  - MPD, the music server of Linux and home servers, which speaks a line protocol at 127.0.0.1:6600;
 *  - the answers of ListenBrainz and Last.fm, which the plugin gets from the host's http_get (not from a socket of its own), and
 *    which are read here.
 *
 * What the socket code promises: it connects to 127.0.0.1 and to nothing else (there is no host name or address a setting can change,
 * so the plugin cannot be made to reach into a network), every wait has a deadline, what is read is bounded, and the password (VLC's
 * and MPD's) is sent only to that loopback port and is never written to a log. The parsers read what a player sent and do not trust it:
 * a number is range-checked, text is cleaned (np_track.hpp), JSON goes through the strict reader of examples/common.
 */

#ifndef NP_NET_HPP
#define NP_NET_HPP

#include "np_track.hpp"

#include "mini_json.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace np { namespace net {

using std::string, std::string_view, std::to_string;
using std::clamp, std::min;
namespace chrono = std::chrono;

using Clock = chrono::steady_clock;

// ---- a socket to this computer ----------------------------------------------------------------------------

class Loopback {
public:
	Loopback() {
#ifdef _WIN32
		WSADATA data;
		started = WSAStartup(MAKEWORD(2, 2), &data) == 0;
#endif
	}
	Loopback(const Loopback&) = delete;
	Loopback& operator=(const Loopback&) = delete;
	~Loopback() {
		close();
#ifdef _WIN32
		if(started) WSACleanup();
#endif
	}

	/** Connect to 127.0.0.1:port. */
	bool connect_to(uint16_t port, Clock::time_point deadline) {
		close();
#ifdef _WIN32
		if(!started) return false;
		sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if(sock == INVALID_SOCKET) return false;
		u_long nonblocking = 1;
		if(::ioctlsocket(sock, FIONBIO, &nonblocking) != 0) { close(); return false; }
#else
		sock = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
		if(sock < 0) return false;
#endif
		sockaddr_in address {};
		address.sin_family = AF_INET;
		address.sin_port = htons(port);
		address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		const int r = ::connect(sock, reinterpret_cast<sockaddr*>(&address), sizeof(address));
		if(r == 0) return true;
		if(!in_progress()) { close(); return false; }
		if(!wait(true, deadline)) { close(); return false; }        // a connection that is made (or has failed) is "writable"
		int error = 0;
#ifdef _WIN32
		int size = sizeof(error);
		const bool got = ::getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size) == 0;
#else
		socklen_t size = sizeof(error);
		const bool got = ::getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &size) == 0;
#endif
		if(!got || error != 0) { close(); return false; }
		return true;
	}

	bool write(string_view data, Clock::time_point deadline) {
		size_t sent = 0;
		while(sent < data.size()) {
#ifdef _WIN32
			const int n = ::send(sock, data.data() + sent, static_cast<int>(min<size_t>(data.size() - sent, 65536)), 0);
#else
			const ssize_t n = ::send(sock, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
#endif
			if(n > 0) { sent += static_cast<size_t>(n); continue; }
			if(n < 0 && would_block()) { if(!wait(true, deadline)) return false; continue; }
			if(n < 0 && interrupted()) continue;
			return false;
		}
		return true;
	}

	enum class End { Done, Closed, Limit, Timeout, Error };

	/** Read into `out` until `done(out)` says the answer is complete, the peer closes, `max_bytes` are held, or the deadline passes. */
	template<class Done> End read(string& out, size_t max_bytes, Clock::time_point deadline, Done done) {
		char chunk[4096];
		for(;;) {
			if(done(out)) return End::Done;
			if(out.size() >= max_bytes) return End::Limit;
			if(!wait(false, deadline)) return Clock::now() >= deadline ? End::Timeout : End::Error;
#ifdef _WIN32
			const int n = ::recv(sock, chunk, static_cast<int>(min(sizeof(chunk), max_bytes - out.size())), 0);
#else
			const ssize_t n = ::recv(sock, chunk, min(sizeof(chunk), max_bytes - out.size()), 0);
#endif
			if(n > 0) { out.append(chunk, static_cast<size_t>(n)); continue; }
			if(n == 0) return End::Closed;
			if(would_block() || interrupted()) continue;
			return End::Error;
		}
	}

	void close() {
#ifdef _WIN32
		if(sock != INVALID_SOCKET) ::closesocket(sock);
		sock = INVALID_SOCKET;
#else
		if(sock >= 0) ::close(sock);
		sock = -1;
#endif
	}

private:
	// poll(), not select(): in a large program a descriptor can be numbered past what select can hold, and select would then write
	// outside its set.
	bool wait(bool for_write, Clock::time_point deadline) {
		for(;;) {
			const auto left = chrono::duration_cast<chrono::milliseconds>(deadline - Clock::now()).count();
			const int ms = left <= 0 ? 0 : static_cast<int>(min<long long>(left, 2000));
#ifdef _WIN32
			WSAPOLLFD p {};
			p.fd = sock;
			p.events = for_write ? POLLWRNORM : POLLRDNORM;
			const int r = ::WSAPoll(&p, 1, ms);
			if(r > 0) return true;
			if(r < 0) return false;
#else
			pollfd p {};
			p.fd = sock;
			p.events = for_write ? POLLOUT : POLLIN;
			const int r = ::poll(&p, 1, ms);
			if(r > 0) return true;
			if(r < 0 && errno != EINTR) return false;
#endif
			if(Clock::now() >= deadline) return false;
		}
	}

#ifdef _WIN32
	static bool would_block() { return WSAGetLastError() == WSAEWOULDBLOCK; }
	static bool in_progress() { const int e = WSAGetLastError(); return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS; }
	static bool interrupted() { return WSAGetLastError() == WSAEINTR; }
	SOCKET sock = INVALID_SOCKET;
	bool started = false;
#else
	static bool would_block() { return errno == EAGAIN || errno == EWOULDBLOCK; }
	static bool in_progress() { return errno == EINPROGRESS; }
	static bool interrupted() { return errno == EINTR; }
	int sock = -1;
#endif
};

// ---- small things -----------------------------------------------------------------------------------------

inline string base64(string_view in) {
	static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	string out;
	for(size_t i = 0; i < in.size(); i += 3) {
		const uint32_t a = static_cast<unsigned char>(in[i]);
		const uint32_t b = i + 1 < in.size() ? static_cast<unsigned char>(in[i + 1]) : 0;
		const uint32_t c = i + 2 < in.size() ? static_cast<unsigned char>(in[i + 2]) : 0;
		const uint32_t v = a << 16 | b << 8 | c;
		out += table[v >> 18 & 63];
		out += table[v >> 12 & 63];
		out += i + 1 < in.size() ? table[v >> 6 & 63] : '=';
		out += i + 2 < in.size() ? table[v & 63] : '=';
	}
	return out;
}

/** Text for a place in a URL: everything but letters, digits and -._~ becomes %XX. */
inline string url_encode(string_view in) {
	static const char hex[] = "0123456789ABCDEF";
	string out;
	for(const char c: in) {
		const unsigned char u = static_cast<unsigned char>(c);
		if((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '-' || u == '.' || u == '_' || u == '~') out += c;
		else { out += '%'; out += hex[u >> 4]; out += hex[u & 15]; }
	}
	return out;
}

/** True when `text` has no control character, so that it can sit in a header or a line of a protocol. */
inline bool plain_line(string_view text) {
	for(const char c: text) if(static_cast<unsigned char>(c) < 0x20 || c == 0x7F) return false;
	return true;
}

inline bool ends_with(const string& s, string_view tail) { return s.size() >= tail.size() && s.compare(s.size() - tail.size(), tail.size(), tail) == 0; }

// ---- HTTP to this computer (VLC) --------------------------------------------------------------------------

struct HttpResult {
	int status = 0;
	string body;
	string error;
};

/** The body of a "Transfer-Encoding: chunked" answer; false if it is not well formed. */
inline bool dechunk(string_view in, string& out) {
	out.clear();
	size_t at = 0;
	for(;;) {
		const size_t eol = in.find("\r\n", at);
		if(eol == string_view::npos || eol - at > 16) return false;
		uint64_t size = 0;
		const string_view digits = in.substr(at, eol - at).substr(0, in.substr(at, eol - at).find(';'));
		if(digits.empty()) return false;
		for(const char c: digits) {
			const int d = c >= '0' && c <= '9' ? c - '0' : (c >= 'a' && c <= 'f' ? c - 'a' + 10 : (c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1));
			if(d < 0) return false;
			size = size * 16 + static_cast<uint64_t>(d);
			if(size > (1u << 24)) return false;
		}
		at = eol + 2;
		if(size == 0) return true;
		if(in.size() - at < size + 2) return false;
		out.append(in.substr(at, static_cast<size_t>(size)));
		at += static_cast<size_t>(size);
		if(in.compare(at, 2, "\r\n") != 0) return false;
		at += 2;
	}
}

/** Pull the status and body out of a whole answer ("HTTP/1.x 200 OK", headers, a blank line, the body). */
inline bool parse_http_answer(const string& raw, HttpResult& r) {
	if(raw.compare(0, 7, "HTTP/1.") != 0 || raw.size() < 12) { r.error = "not an HTTP answer"; return false; }
	const size_t status_at = raw.find(' ');
	int status = 0;
	if(status_at == string::npos || raw.size() < status_at + 4) { r.error = "no status"; return false; }
	for(size_t k = 1; k <= 3; ++k) {
		const char c = raw[status_at + k];
		if(c < '0' || c > '9') { r.error = "no status"; return false; }
		status = status * 10 + (c - '0');
	}
	const size_t head_end = raw.find("\r\n\r\n");
	if(head_end == string::npos) { r.error = "the answer ended inside its headers"; return false; }
	r.status = status;
	const string head = dcx::to_lower(string_view(raw).substr(0, head_end));
	const string_view body = string_view(raw).substr(head_end + 4);
	if(head.find("transfer-encoding: chunked") != string::npos) {
		if(!dechunk(body, r.body)) { r.error = "bad chunked body"; return false; }
		return true;
	}
	r.body.assign(body);
	return true;
}

/**
 * GET `path` from 127.0.0.1:port with Basic authentication (an empty user name and `password`, which is what VLC wants), as
 * HTTP/1.0 so that the answer is not chunked and ends when the connection does. `password` may be empty (no header is sent).
 */
inline bool http_get_local(uint16_t port, string_view path, string_view password, HttpResult& r, int timeout_ms) {
	r = HttpResult();
	if(port == 0 || path.empty() || path.front() != '/' || !plain_line(path) || path.find(' ') != string_view::npos || !plain_line(password)) {
		r.error = "bad settings";
		return false;
	}
	const auto deadline = Clock::now() + chrono::milliseconds(timeout_ms);
	Loopback socket;
	if(!socket.connect_to(port, deadline)) { r.error = "nothing listens on port " + to_string(port); return false; }
	string request = "GET " + string(path) + " HTTP/1.0\r\nHost: 127.0.0.1:" + to_string(port) +
		"\r\nUser-Agent: DCAPI2-NowPlaying\r\nAccept: application/json\r\nConnection: close\r\n";
	if(!password.empty()) request += "Authorization: Basic " + base64(":" + string(password)) + "\r\n";
	request += "\r\n";
	if(!socket.write(request, deadline)) { r.error = "could not send the request"; return false; }
	string raw;
	const auto end = socket.read(raw, 256 * 1024, deadline, [](const string&) { return false; });
	if(end == Loopback::End::Timeout) { r.error = "no answer in time"; return false; }
	if(end == Loopback::End::Limit) { r.error = "the answer is too large"; return false; }
	if(end == Loopback::End::Error) { r.error = "the connection failed"; return false; }
	return parse_http_answer(raw, r);
}

// ---- VLC ------------------------------------------------------------------------------------------------

inline string file_stem(string_view name) {
	const size_t slash = name.find_last_of("/\\");
	if(slash != string_view::npos) name.remove_prefix(slash + 1);
	const size_t dot = name.rfind('.');
	if(dot != string_view::npos && dot > 0 && name.size() - dot <= 6) name = name.substr(0, dot);
	return string(name);
}

/** The answer of VLC's /requests/status.json as a track (its keys are documented in share/lua/intf/modules/httprequests.lua of VLC). */
inline bool parse_vlc_status(string_view body, Track& t) {
	dcx::json::Value root;
	dcx::json::Limits limits;
	limits.max_depth = 12;
	limits.max_nodes = 5000;
	if(!dcx::json::parse(body, root, nullptr, limits) || !root.is_object()) return false;
	const string state = root.string_or("state");
	t.source = "vlc";
	t.app = "vlc";
	t.player = "VLC media player";
	t.state = state == "playing" ? State::Playing : (state == "paused" ? State::Paused : State::Stopped);
	auto number = [&root](const char* key, double& out) {
		const auto* v = root.get(key);
		if(!v || v->type != dcx::json::Value::Type::Number || !(v->number >= 0 && v->number < 1e9)) return false;
		out = v->number;
		return true;
	};
	double n = 0;
	if(number("length", n) && n > 0) t.length_s = static_cast<int64_t>(n);
	if(number("time", n)) t.position_s = static_cast<int64_t>(n);
	const auto* info = root.get("information");
	const auto* category = info ? info->get("category") : nullptr;
	const auto* meta = category ? category->get("meta") : nullptr;
	if(meta && meta->is_object()) {
		t.artist = meta->string_or("artist");
		t.title = meta->string_or("title");
		t.album = meta->string_or("album");
		t.genre = meta->string_or("genre");
		t.year = meta->string_or("date");
		int64_t no = 0;
		dcx::parse_i64(meta->string_or("track_number"), no);
		t.track_no = static_cast<int>(clamp<int64_t>(no, 0, 9999));
		if(t.title.empty()) {
			const string now = meta->string_or("now_playing");        // a radio stream says "Artist - Title" here
			if(!now.empty()) split_track(now, t.artist, t.title);
			else t.title = file_stem(meta->string_or("filename"));
		}
	}
	return true;
}

// ---- MPD ------------------------------------------------------------------------------------------------

/** The text of MPD's answer ("key: value" lines of `status` and `currentsong`) as a track. */
inline bool parse_mpd(string_view text, Track& t) {
	t.source = "mpd";
	t.app = "mpd";
	t.player = "MPD";
	string file;
	bool saw_state = false;
	for(const auto line: dcx::split(text, '\n')) {
		const size_t colon = line.find(": ");
		if(colon == string_view::npos) continue;
		const string_view key = line.substr(0, colon), value = line.substr(colon + 2);
		int64_t n = 0;
		if(key == "state") { saw_state = true; t.state = value == "play" ? State::Playing : (value == "pause" ? State::Paused : State::Stopped); }
		else if(key == "elapsed") { if(dcx::parse_i64(value.substr(0, value.find('.')), n)) t.position_s = n; }
		else if(key == "duration") { if(dcx::parse_i64(value.substr(0, value.find('.')), n)) t.length_s = n; }
		else if(key == "bitrate") { if(dcx::parse_i64(value, n)) t.bitrate = static_cast<int>(clamp<int64_t>(n, 0, 9999)); }
		else if(key == "Title") t.title = string(value);
		else if(key == "Artist") t.artist = string(value);
		else if(key == "Album") t.album = string(value);
		else if(key == "Genre") t.genre = string(value);
		else if(key == "Date") t.year = string(value);
		else if(key == "Track") { if(dcx::parse_i64(value.substr(0, value.find('/')), n)) t.track_no = static_cast<int>(clamp<int64_t>(n, 0, 9999)); }
		else if(key == "file") file = string(value);
	}
	if(!saw_state) return false;
	if(t.title.empty() && !file.empty() && file.find("://") == string::npos) t.title = file_stem(file);       // (not the address of a stream)
	return true;
}

/** Ask MPD at 127.0.0.1:port what plays. `reply` is the text of its answer; `error` says what went wrong. */
inline bool mpd_ask(uint16_t port, string_view password, string& reply, string& error, int timeout_ms) {
	reply.clear();
	if(port == 0 || !plain_line(password) || password.find('"') != string_view::npos || password.find('\\') != string_view::npos) {
		error = "bad settings";
		return false;
	}
	const auto deadline = Clock::now() + chrono::milliseconds(timeout_ms);
	Loopback socket;
	if(!socket.connect_to(port, deadline)) { error = "nothing listens on port " + to_string(port); return false; }
	string greeting;
	const auto first = socket.read(greeting, 256, deadline, [](const string& s) { return s.find('\n') != string::npos; });
	if(first != Loopback::End::Done || greeting.compare(0, 7, "OK MPD ") != 0) { error = "that is not MPD"; return false; }
	string request = "command_list_begin\n";
	if(!password.empty()) request += "password \"" + string(password) + "\"\n";
	request += "status\ncurrentsong\ncommand_list_end\n";
	if(!socket.write(request, deadline)) { error = "could not send the request"; return false; }
	// The answer ends with a line "OK"; a refusal is a line that begins "ACK".
	auto complete = [](const string& s) {
		return ends_with(s, "\nOK\n") || s == "OK\n" || s.compare(0, 4, "ACK ") == 0 || s.find("\nACK ") != string::npos;
	};
	const auto end = socket.read(reply, 16 * 1024, deadline, complete);
	if(end != Loopback::End::Done) { error = end == Loopback::End::Timeout ? "no answer in time" : "no usable answer"; return false; }
	if(reply.compare(0, 4, "ACK ") == 0 || reply.find("\nACK ") != string::npos) { error = "MPD refused the request (a password is needed?)"; return false; }
	socket.write("close\n", deadline);
	return true;
}

// ---- ListenBrainz and Last.fm (the answers that http_get brought) ----------------------------------------

/** What GET /1/user/<name>/playing-now says: a listen under payload.listens, and payload.playing_now when it is one. */
inline bool parse_listenbrainz(string_view body, Track& t) {
	dcx::json::Value root;
	dcx::json::Limits limits;
	limits.max_depth = 12;
	limits.max_nodes = 5000;
	if(!dcx::json::parse(body, root, nullptr, limits) || !root.is_object()) return false;
	const auto* payload = root.get("payload");
	if(!payload || !payload->is_object() || !payload->bool_or("playing_now")) return false;
	const auto* listens = payload->get("listens");
	if(!listens || !listens->is_array() || listens->items.empty()) return false;
	const auto* meta = listens->items.front().get("track_metadata");
	if(!meta || !meta->is_object()) return false;
	t.source = "listenbrainz";
	t.app = "listenbrainz";
	t.player = "ListenBrainz";
	t.state = State::Playing;
	t.artist = meta->string_or("artist_name");
	t.title = meta->string_or("track_name");
	t.album = meta->string_or("release_name");
	return !t.title.empty();
}

/** What user.getRecentTracks says (format=json): the first track, if it carries @attr.nowplaying = "true". */
inline bool parse_lastfm(string_view body, Track& t) {
	dcx::json::Value root;
	dcx::json::Limits limits;
	limits.max_depth = 12;
	limits.max_nodes = 5000;
	if(!dcx::json::parse(body, root, nullptr, limits) || !root.is_object()) return false;
	const auto* recent = root.get("recenttracks");
	const auto* tracks = recent ? recent->get("track") : nullptr;
	if(!tracks) return false;
	// With one track Last.fm sends an object instead of a list of one.
	const dcx::json::Value* first = tracks->is_array() ? (tracks->items.empty() ? nullptr : &tracks->items.front()) : (tracks->is_object() ? tracks : nullptr);
	if(!first || !first->is_object()) return false;
	const auto* attr = first->get("@attr");
	if(!attr || !attr->is_object() || attr->string_or("nowplaying") != "true") return false;
	auto text_of = [first](const char* key) {
		const auto* v = first->get(key);
		if(!v) return string();
		if(v->is_string()) return v->string;
		return v->is_object() ? v->string_or("#text") : string();
	};
	t.source = "lastfm";
	t.app = "lastfm";
	t.player = "Last.fm";
	t.state = State::Playing;
	t.artist = text_of("artist");
	t.title = text_of("name");
	t.album = text_of("album");
	return !t.title.empty();
}

} } // namespace np::net

#endif // NP_NET_HPP

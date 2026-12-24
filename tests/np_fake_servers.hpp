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

// Servers on 127.0.0.1 that stand in for VLC's web interface and for MPD in the tests of Now Playing: a handler is given each
// connection and says what it likes. They are real sockets, so the plugin's own socket code is what is tested.
#pragma once

#include "np_net.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <thread>

using std::string, std::to_string;
using std::atomic, std::thread;
using std::function;
using std::runtime_error;
namespace chrono = std::chrono;

#ifdef _WIN32
using SockT = SOCKET;
inline const SockT kBadSock = INVALID_SOCKET;
inline void close_sock(SockT s) { ::closesocket(s); }
#else
using SockT = int;
inline const SockT kBadSock = -1;
inline void close_sock(SockT s) { ::close(s); }
#endif

// (Starts Winsock on Windows, once, before the first server: the Loopback of the plugin does it in its constructor.)
inline void startSockets() { static np::net::Loopback sockets; (void)sockets; }

// A server on 127.0.0.1 that calls `handler` for each of the first `accepts` connections.
class FakeServer {
public:
	using Handler = function<void(SockT)>;
	explicit FakeServer(Handler handler, int accepts = 1) : serve(std::move(handler)), acceptsLeft(accepts) {
		startSockets();
		listener = ::socket(AF_INET, SOCK_STREAM, 0);
		sockaddr_in a {};
		a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
		if(listener == kBadSock || ::bind(listener, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || ::listen(listener, 8) != 0) throw runtime_error("the test server cannot listen");
#ifdef _WIN32
		int len = sizeof(a);
#else
		socklen_t len = sizeof(a);
#endif
		::getsockname(listener, reinterpret_cast<sockaddr*>(&a), &len);
		listenPort = ntohs(a.sin_port);
		worker = thread([this] { run(); });
	}
	~FakeServer() {
		stopping = true;
		if(worker.joinable()) worker.join();
		close_sock(listener);
	}
	uint16_t port() const { return listenPort; }
	int served() const { return servedCount; }

	static bool send_text(SockT s, const string& text) {
		size_t sent = 0;
		while(sent < text.size()) {
#ifdef _WIN32
			const int n = ::send(s, text.data() + sent, static_cast<int>(text.size() - sent), 0);
#else
			const ssize_t n = ::send(s, text.data() + sent, text.size() - sent, MSG_NOSIGNAL);
#endif
			if(n <= 0) return false;
			sent += static_cast<size_t>(n);
		}
		return true;
	}
	// Read until `marker` has arrived (or 3 seconds, or the peer closes).
	static string read_until(SockT s, const string& marker) {
		string got;
		const auto end = chrono::steady_clock::now() + chrono::seconds(3);
		char buffer[1024];
		while(got.find(marker) == string::npos && chrono::steady_clock::now() < end) {
#ifdef _WIN32
			WSAPOLLFD p { s, POLLRDNORM, 0 };
			if(::WSAPoll(&p, 1, 100) <= 0) continue;
			const int n = ::recv(s, buffer, sizeof(buffer), 0);
#else
			pollfd p { s, POLLIN, 0 };
			if(::poll(&p, 1, 100) <= 0) continue;
			const ssize_t n = ::recv(s, buffer, sizeof(buffer), 0);
#endif
			if(n <= 0) break;
			got.append(buffer, static_cast<size_t>(n));
		}
		return got;
	}

private:
	void run() {
		while(!stopping && servedCount < acceptsLeft) {
#ifdef _WIN32
			WSAPOLLFD p { listener, POLLRDNORM, 0 };
			if(::WSAPoll(&p, 1, 50) <= 0) continue;
#else
			pollfd p { listener, POLLIN, 0 };
			if(::poll(&p, 1, 50) <= 0) continue;
#endif
			const SockT client = ::accept(listener, nullptr, nullptr);
			if(client == kBadSock) continue;
			try { serve(client); } catch(...) { }
			close_sock(client);
			++servedCount;
		}
	}
	Handler serve;
	int acceptsLeft;
	SockT listener = kBadSock;
	uint16_t listenPort = 0;
	atomic<bool> stopping { false };
	atomic<int> servedCount { 0 };
	thread worker;
};

inline string http_reply(int status, const string& body, const string& extra = "") {
	return "HTTP/1.0 " + to_string(status) + " X\r\nContent-Type: application/json\r\nContent-Length: " + to_string(body.size()) + "\r\n" + extra + "\r\n" + body;
}

inline const char* kVlcJson = "{\"state\":\"playing\",\"time\":42,\"length\":215,\"information\":{\"category\":{\"meta\":{\"artist\":\"Band\",\"title\":\"Song\"}}}}";

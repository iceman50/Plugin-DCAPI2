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
 * MPRIS on Linux: every media player there (VLC, Spotify, Rhythmbox, Audacious, Strawberry, Clementine, mpv with a script, a browser
 * that plays a video) publishes what it plays on the session bus of D-Bus, as org.mpris.MediaPlayer2.<name>. This file is a small
 * D-Bus client, just big enough to ask for that. It does not use libdbus (there is nothing to install and nothing to link), and it
 * is written for what it reads, which is other programs' output:
 *
 *  - the codec (Value, Decoder, parse_message, build_method_call) works on bytes and has no system calls, so it is tested on any
 *    platform, against messages that a real D-Bus daemon produced;
 *  - every length is checked against what is left before it is used, every count is bounded (a message is at most 256 KiB, a value
 *    has at most 800 parts and 20 levels, a string 64 KiB), a string must be UTF-8 and end in NUL, and a message that is not exactly
 *    as long as it says is refused;
 *  - the connection (Bus, Linux only) never waits without a deadline, never lets SIGPIPE reach the program (MSG_NOSIGNAL), marks its
 *    calls NO_AUTO_START (asking a bus name that is not running must not start a player), and speaks only to the bus the session
 *    says is its own.
 *
 * Only what MPRIS needs is here: method calls that carry strings, and replies of any shape. The rest of the specification
 * (signals, file descriptors, other authentication) is not.
 */

#ifndef NP_DBUS_HPP
#define NP_DBUS_HPP

#include "np_track.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#ifndef _WIN32
#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace np { namespace dbus {

using std::string, std::string_view, std::to_string;
using std::map, std::vector;
using std::atomic;
using std::clamp, std::min;
namespace chrono = std::chrono;

constexpr size_t kMaxMessage = 256 * 1024;
constexpr size_t kMaxFields = 16 * 1024;
constexpr size_t kMaxString = 64 * 1024;
constexpr size_t kMaxNodes = 800;
constexpr int kMaxDepth = 20;

// ---- values ---------------------------------------------------------------------------------------------

/** One decoded value. `type` is the D-Bus type character: y b n q i u x t d s o g, v (items[0] is the content), a (items are the
 elements), '(' (items are the members) and '{' (items[0] is the key, items[1] the value). */
struct Value {
	char type = 0;
	int64_t i = 0;          // y b n q i u x
	uint64_t u = 0;         // t
	double d = 0;           // d
	string s;               // s o g
	vector<Value> items;

	bool is_text() const noexcept { return type == 's' || type == 'o' || type == 'g'; }

	/** A whole number of any integer type (a player may send a length as x, t, i or u). */
	bool integer(int64_t& out) const noexcept {
		switch(type) {
		case 'y': case 'n': case 'q': case 'i': case 'u': case 'x': out = i; return true;
		case 't': if(u > static_cast<uint64_t>(INT64_MAX)) return false; out = static_cast<int64_t>(u); return true;
		case 'd': if(!(d > -9e15 && d < 9e15)) return false; out = static_cast<int64_t>(d); return true;
		default: return false;
		}
	}

	/** In an a{sv}: the value of the entry called `key`, with its variant taken off. */
	const Value* entry(string_view key) const noexcept {
		if(type != 'a') return nullptr;
		for(const Value& e: items) {
			if(e.type != '{' || e.items.size() != 2 || e.items[0].type != 's' || e.items[0].s != key) continue;
			const Value& v = e.items[1];
			return v.type == 'v' && !v.items.empty() ? &v.items[0] : &v;
		}
		return nullptr;
	}
};

// ---- types ----------------------------------------------------------------------------------------------

/** The length of the first complete type in `sig`, 0 if it is not a type. */
inline size_t type_extent(string_view sig, int depth = 0) noexcept {
	if(sig.empty() || depth > 32) return 0;
	switch(sig[0]) {
	case 'y': case 'b': case 'n': case 'q': case 'i': case 'u': case 'x': case 't': case 'd': case 's': case 'o': case 'g': case 'v': case 'h':
		return 1;
	case 'a': {
		const size_t n = type_extent(sig.substr(1), depth + 1);
		return n ? n + 1 : 0;
	}
	case '(': {
		size_t at = 1;
		while(at < sig.size() && sig[at] != ')') {
			const size_t n = type_extent(sig.substr(at), depth + 1);
			if(!n) return 0;
			at += n;
		}
		return (at < sig.size() && at > 1) ? at + 1 : 0;
	}
	case '{': {
		const size_t key = type_extent(sig.substr(1), depth + 1);
		if(!key || string_view("ybnqiuxtdsog").find(sig[1]) == string_view::npos) return 0;
		const size_t value = type_extent(sig.substr(1 + key), depth + 1);
		return (value && sig.size() > 1 + key + value && sig[1 + key + value] == '}') ? key + value + 2 : 0;
	}
	default:
		return 0;
	}
}

inline size_t alignment(char type) noexcept {
	switch(type) {
	case 'n': case 'q': return 2;
	case 'b': case 'i': case 'u': case 's': case 'o': case 'a': return 4;
	case 'x': case 't': case 'd': case '(': case '{': return 8;
	default: return 1;
	}
}

// ---- reading --------------------------------------------------------------------------------------------

class Decoder {
public:
	Decoder(const uint8_t* data, size_t size, bool little) noexcept : payload(data), buffer_size(size), little_endian(little) { }

	size_t pos() const noexcept { return offset; }
	void seek(size_t pos) noexcept { offset = pos; }
	bool align(size_t n) noexcept {
		const size_t at = (offset + n - 1) & ~(n - 1);
		if(at > buffer_size) return false;
		offset = at;
		return true;
	}

	/** Read one value of the complete type `sig`. */
	bool read(string_view sig, Value& out, int depth = 0) {
		if(sig.empty() || depth > kMaxDepth || ++nodes > kMaxNodes) return false;
		out = Value();
		out.type = sig[0];
		const char c = sig[0];
		if(!align(alignment(c))) return false;
		switch(c) {
		case 'y': { uint64_t v; if(!number(1, v)) return false; out.i = static_cast<int64_t>(v); return true; }
		case 'b': { uint64_t v; if(!number(4, v) || v > 1) return false; out.i = static_cast<int64_t>(v); return true; }
		case 'n': { uint64_t v; if(!number(2, v)) return false; out.i = static_cast<int16_t>(v); return true; }
		case 'q': { uint64_t v; if(!number(2, v)) return false; out.i = static_cast<int64_t>(v); return true; }
		case 'i': { uint64_t v; if(!number(4, v)) return false; out.i = static_cast<int32_t>(v); return true; }
		case 'u': { uint64_t v; if(!number(4, v)) return false; out.i = static_cast<int64_t>(v); return true; }
		case 'x': { uint64_t v; if(!number(8, v)) return false; out.i = static_cast<int64_t>(v); return true; }
		case 't': { uint64_t v; if(!number(8, v)) return false; out.u = v; return true; }
		case 'd': { uint64_t v; if(!number(8, v)) return false; memcpy(&out.d, &v, 8); return true; }
		case 's': case 'o': {
			uint64_t len;
			if(!number(4, len)) return false;
			return text(static_cast<size_t>(len), out.s);
		}
		case 'g': {
			uint64_t len;
			if(!number(1, len)) return false;
			return text(static_cast<size_t>(len), out.s);
		}
		case 'v': {
			uint64_t len;
			if(!number(1, len) || len == 0 || offset + len + 1 > buffer_size) return false;
			const string_view inner(reinterpret_cast<const char*>(payload + offset), static_cast<size_t>(len));
			if(payload[offset + len] != 0 || type_extent(inner) != inner.size()) return false;
			offset += static_cast<size_t>(len) + 1;
			out.items.emplace_back();
			return read(inner, out.items.back(), depth + 1);
		}
		case 'a': {
			uint64_t len;
			if(!number(4, len)) return false;
			const string_view element = sig.substr(1, type_extent(sig.substr(1)));
			if(element.empty() || !align(alignment(element[0]))) return false;
			if(len > buffer_size - offset) return false;
			const size_t end = offset + static_cast<size_t>(len);
			while(offset < end) {
				out.items.emplace_back();
				if(!read(element, out.items.back(), depth + 1) || offset > end) return false;
			}
			return offset == end;
		}
		case '(': case '{': {
			string_view members = sig.substr(1, sig.size() - 2);
			while(!members.empty()) {
				const size_t n = type_extent(members);
				if(!n) return false;
				out.items.emplace_back();
				if(!read(members.substr(0, n), out.items.back(), depth + 1)) return false;
				members.remove_prefix(n);
			}
			return c == '(' ? !out.items.empty() : out.items.size() == 2;
		}
		default:
			return false;       // 'h' (a file descriptor) is not supported: the connection does not offer to receive them
		}
	}

private:
	bool number(size_t bytes, uint64_t& out) noexcept {
		if(bytes > buffer_size - offset) return false;
		uint64_t v = 0;
		for(size_t k = 0; k < bytes; ++k) {
			const uint64_t b = payload[offset + k];
			if(little_endian) v |= b << (8 * k);
			else v = (v << 8) | b;
		}
		offset += bytes;
		out = v;
		return true;
	}
	bool text(size_t len, string& out) {
		if(len > kMaxString || len + 1 > buffer_size - offset) return false;
		const string_view s(reinterpret_cast<const char*>(payload + offset), len);
		if(payload[offset + len] != 0 || s.find('\0') != string_view::npos || !dcx::valid_utf8(s)) return false;
		out.assign(s);
		offset += len + 1;
		return true;
	}

	const uint8_t* payload;
	size_t buffer_size;
	size_t offset = 0;
	bool little_endian;
	size_t nodes = 0;
};

// ---- messages -------------------------------------------------------------------------------------------

enum MessageType : uint8_t { kMethodCall = 1, kMethodReturn = 2, kError = 3, kSignal = 4 };

struct Message {
	uint8_t type = 0, flags = 0;
	uint32_t serial = 0, reply_serial = 0;
	bool has_reply_serial = false;
	string path, iface, member, error, dest, sender, signature;
	Value body;                 // type '(' with one item for each complete type of the signature
};

/** From the first 16 bytes of a message: how long the whole of it is. False for what is not a message or is too big to read. */
inline bool frame_length(const uint8_t* header, size_t& total) noexcept {
	if((header[0] != 'l' && header[0] != 'B') || header[3] != 1) return false;
	const bool little = header[0] == 'l';
	auto u32 = [&](size_t at) {
		uint64_t v = 0;
		for(size_t k = 0; k < 4; ++k) v = little ? (v | static_cast<uint64_t>(header[at + k]) << (8 * k)) : ((v << 8) | header[at + k]);
		return v;
	};
	const uint64_t body = u32(4), fields = u32(12);
	if(fields > kMaxFields || body > kMaxMessage) return false;
	const uint64_t all = 16 + fields + ((8 - fields % 8) % 8) + body;
	if(all > kMaxMessage) return false;
	total = static_cast<size_t>(all);
	return true;
}

/** Decode one whole message (exactly `size` bytes). On failure `why` says what was wrong. */
inline bool parse_message(const uint8_t* data, size_t size, Message& out, string* why = nullptr) {
	auto fail = [why](const char* message) { if(why) *why = message; return false; };
	size_t total = 0;
	if(size < 16 || !frame_length(data, total) || total != size) return fail("the message has a bad header or length");
	const bool little = data[0] == 'l';
	Decoder decoder(data, size, little);
	Message m;
	m.type = data[1];
	m.flags = data[2];
	if(m.type < kMethodCall || m.type > kSignal) return fail("unknown message type");
	uint64_t body_len = 0;
	{
		Decoder d(data, size, little);
		d.seek(4);
		Value v;
		if(!d.read("u", v)) return fail("short header");
		body_len = static_cast<uint64_t>(v.i);
		if(!d.read("u", v) || v.i == 0) return fail("a message has a serial number");
		m.serial = static_cast<uint32_t>(v.i);
	}
	decoder.seek(12);
	Value fields;
	if(!decoder.read("a(yv)", fields)) return fail("the header fields are not well formed");
	for(const Value& field: fields.items) {
		const int64_t code = field.items[0].i;
		const Value& v = field.items[1].items[0];
		switch(code) {
		case 1: if(v.type != 'o') return fail("path"); m.path = v.s; break;
		case 2: if(v.type != 's') return fail("interface"); m.iface = v.s; break;
		case 3: if(v.type != 's') return fail("member"); m.member = v.s; break;
		case 4: if(v.type != 's') return fail("error name"); m.error = v.s; break;
		case 5: if(v.type != 'u') return fail("reply serial"); m.reply_serial = static_cast<uint32_t>(v.i); m.has_reply_serial = true; break;
		case 6: if(v.type != 's') return fail("destination"); m.dest = v.s; break;
		case 7: if(v.type != 's') return fail("sender"); m.sender = v.s; break;
		case 8: if(v.type != 'g') return fail("signature"); m.signature = v.s; break;
		case 9: if(v.type != 'u') return fail("fd count"); if(v.i != 0) return fail("file descriptors are not supported"); break;
		default: break;     // a field this reader does not know is ignored, as the specification says
		}
	}
	if(!decoder.align(8)) return fail("the header is cut short");
	if(decoder.pos() + body_len != size) return fail("the body is not as long as the header says");
	if((m.type == kMethodReturn || m.type == kError) && !m.has_reply_serial) return fail("a reply that answers nothing");
	if(m.type == kError && m.error.empty()) return fail("an error without a name");
	m.body.type = '(';
	string_view sig = m.signature;
	if(sig.empty() && body_len != 0) return fail("a body without a signature");
	while(!sig.empty()) {
		const size_t n = type_extent(sig);
		if(!n) return fail("the signature is not valid");
		m.body.items.emplace_back();
		if(!decoder.read(sig.substr(0, n), m.body.items.back())) return fail("the body is not well formed");
		sig.remove_prefix(n);
	}
	if(decoder.pos() != size) return fail("bytes left after the body");
	out = std::move(m);
	return true;
}

// ---- writing --------------------------------------------------------------------------------------------

namespace detail {
struct Out {
	vector<uint8_t> bytes;
	void align(size_t n) { while(bytes.size() % n) bytes.push_back(0); }
	void u8(uint8_t v) { bytes.push_back(v); }
	void u32(uint32_t v) { for(int k = 0; k < 4; ++k) bytes.push_back(static_cast<uint8_t>(v >> (8 * k))); }
	void str(string_view s) { align(4); u32(static_cast<uint32_t>(s.size())); bytes.insert(bytes.end(), s.begin(), s.end()); bytes.push_back(0); }
	void sig(string_view s) { u8(static_cast<uint8_t>(s.size())); bytes.insert(bytes.end(), s.begin(), s.end()); bytes.push_back(0); }
};
} // namespace detail

/** A method call whose arguments are all strings (little-endian, NO_AUTO_START). The names are checked by the caller. */
inline vector<uint8_t> build_method_call(uint32_t serial, string_view dest, string_view path, string_view iface,
	string_view member, const vector<string_view>& args)
{
	detail::Out body;
	for(const auto a: args) body.str(a);
	detail::Out fields;                // starts at offset 16 of the message, a multiple of 8, so its own offsets have the same alignment
	auto field = [&fields](uint8_t code, char type, string_view value) {
		fields.align(8);
		fields.u8(code);
		fields.sig(string_view(&type, 1));
		if(type == 'g') fields.sig(value);
		else fields.str(value);
	};
	field(1, 'o', path);
	if(!iface.empty()) field(2, 's', iface);
	field(3, 's', member);
	field(6, 's', dest);
	if(!args.empty()) field(8, 'g', string(args.size(), 's'));
	detail::Out out;
	out.u8('l'); out.u8(kMethodCall); out.u8(0x02); out.u8(1);
	out.u32(static_cast<uint32_t>(body.bytes.size()));
	out.u32(serial);
	out.u32(static_cast<uint32_t>(fields.bytes.size()));
	out.bytes.insert(out.bytes.end(), fields.bytes.begin(), fields.bytes.end());
	out.align(8);
	out.bytes.insert(out.bytes.end(), body.bytes.begin(), body.bytes.end());
	return out.bytes;
}

// ---- where the bus is -----------------------------------------------------------------------------------

struct Endpoint {
	string path;
	bool abstract = false;
};

inline bool percent_decode(string_view in, string& out) {
	auto hex = [](char c) -> int {
		if(c >= '0' && c <= '9') return c - '0';
		if(c >= 'a' && c <= 'f') return c - 'a' + 10;
		if(c >= 'A' && c <= 'F') return c - 'A' + 10;
		return -1;
	};
	out.clear();
	for(size_t i = 0; i < in.size(); ++i) {
		if(in[i] != '%') { out += in[i]; continue; }
		if(in.size() - i < 3) return false;
		const int hi = hex(in[i + 1]), lo = hex(in[i + 2]);
		if(hi < 0 || lo < 0 || (hi == 0 && lo == 0)) return false;
		out += static_cast<char>(hi * 16 + lo);
		i += 2;
	}
	return true;
}

/** The unix sockets in a D-Bus address ("unix:path=/run/user/1000/bus;unix:abstract=..."). `runtime_dir` is for "unix:runtime=yes". */
inline vector<Endpoint> parse_bus_address(string_view address, string_view runtime_dir) {
	vector<Endpoint> found;
	address = dcx::truncate_utf8(address, 1024);
	for(const auto entry: dcx::split(address, ';')) {
		if(found.size() >= 4) break;
		if(entry.compare(0, 5, "unix:") != 0) continue;
		Endpoint e;
		bool have = false;
		for(const auto pair: dcx::split(entry.substr(5), ',')) {
			const size_t eq = pair.find('=');
			if(eq == string_view::npos) continue;
			const string_view key = pair.substr(0, eq);
			string value;
			if(!percent_decode(pair.substr(eq + 1), value) || value.empty()) { have = false; break; }
			if(key == "path") { e.path = value; e.abstract = false; have = true; }
			else if(key == "abstract") { e.path = value; e.abstract = true; have = true; }
			else if(key == "runtime" && value == "yes" && !runtime_dir.empty()) { e.path = string(runtime_dir) + "/bus"; e.abstract = false; have = true; }
		}
		if(have && e.path.size() < 100) found.push_back(std::move(e));      // sun_path has 108 bytes
	}
	return found;
}

// ---- MPRIS ----------------------------------------------------------------------------------------------

constexpr char kMprisPrefix[] = "org.mpris.MediaPlayer2.";
constexpr char kMprisPath[] = "/org/mpris/MediaPlayer2";
constexpr char kMprisRoot[] = "org.mpris.MediaPlayer2";
constexpr char kMprisPlayer[] = "org.mpris.MediaPlayer2.Player";

/** "a", "a, b" or "a, b, c": the artists of a track, which a player sends as a list of strings (a few send one string). */
inline string join_texts(const Value* v) {
	if(!v) return {};
	if(v->is_text()) return v->s;
	string out;
	size_t n = 0;
	if(v->type == 'a') {
		for(const Value& item: v->items) {
			if(!item.is_text() || item.s.empty()) continue;
			if(++n > 3) break;
			if(!out.empty()) out += ", ";
			out += item.s;
		}
	}
	return out;
}

/** What a player says in the properties of org.mpris.MediaPlayer2.Player (the a{sv} of GetAll) as a Track. */
inline Track track_from_properties(const Value& props) {
	Track t;
	t.source = "mpris";
	if(const Value* status = props.entry("PlaybackStatus"); status && status->is_text()) {
		t.state = status->s == "Playing" ? State::Playing : (status->s == "Paused" ? State::Paused : State::Stopped);
	}
	if(const Value* meta = props.entry("Metadata"); meta && meta->type == 'a') {
		if(const Value* v = meta->entry("xesam:title"); v && v->is_text()) t.title = v->s;
		t.artist = join_texts(meta->entry("xesam:artist"));
		if(const Value* v = meta->entry("xesam:album"); v && v->is_text()) t.album = v->s;
		t.genre = join_texts(meta->entry("xesam:genre"));
		if(const Value* v = meta->entry("xesam:contentCreated"); v && v->is_text()) t.year = v->s;
		int64_t n = 0;
		if(const Value* v = meta->entry("xesam:trackNumber"); v && v->integer(n) && n > 0 && n < 100000) t.track_no = static_cast<int>(n);
		if(const Value* v = meta->entry("mpris:length"); v && v->integer(n) && n > 0) t.length_s = n / 1000000;                                           // microseconds
		if(const Value* v = meta->entry("xesam:audioBitrate"); v && v->integer(n) && n > 0) t.bitrate = static_cast<int>(min<int64_t>(n / 1000, 9999));   // bit/s
	}
	int64_t position = 0;
	if(const Value* v = props.entry("Position"); v && v->integer(position) && position >= 0) t.position_s = position / 1000000;
	return t;
}

/** "vlc" from "org.mpris.MediaPlayer2.vlc.instance1234"; empty if `name` is not an MPRIS name. */
inline string app_of_bus_name(string_view name) {
	if(name.compare(0, sizeof(kMprisPrefix) - 1, kMprisPrefix) != 0) return {};
	name.remove_prefix(sizeof(kMprisPrefix) - 1);
	const size_t dot = name.find('.');
	return string(name.substr(0, dot));
}

// ---- the connection (Linux) -----------------------------------------------------------------------------

#ifndef _WIN32

class Bus {
public:
	Bus() = default;
	Bus(const Bus&) = delete;
	Bus& operator=(const Bus&) = delete;
	~Bus() { close(); }

	bool connected() const noexcept { return fd >= 0; }

	void close() noexcept {
		if(fd >= 0) ::close(fd);
		fd = -1;
	}

	/** Open the session bus, log in and say Hello. `error` says what failed. */
	bool connect(string& error, int timeout_ms = 800) {
		close();
		string runtime;
		if(const char* dir = getenv("XDG_RUNTIME_DIR")) runtime = dir;
		vector<Endpoint> endpoints;
		if(const char* address = getenv("DBUS_SESSION_BUS_ADDRESS")) endpoints = parse_bus_address(address, runtime);
		if(endpoints.empty()) {
			// The usual place, when the program was started without the session's environment.
			const string fallback = "/run/user/" + to_string(::getuid()) + "/bus";
			endpoints.push_back({ fallback, false });
		}
		const auto deadline = chrono::steady_clock::now() + chrono::milliseconds(timeout_ms);
		for(const Endpoint& e: endpoints) {
			if(open_socket(e) && login(deadline) && hello(timeout_ms)) return true;
			close();
		}
		error = "there is no session bus to ask (D-Bus)";
		return false;
	}

	struct Reply {
		bool ok = false;        // false: the other side answered with an error (see `error`)
		string error;
		Value body;
	};

	enum class Result {
		Failed,        // the connection broke or sent what is not D-Bus: it is closed
		TimedOut,      // nothing came in time; the connection is as it was (a late answer is skipped when it arrives)
		Answered       // an answer came; it may be an error from the other side (`reply.ok` is false then)
	};

	/** Call a method and wait for its answer, at most `timeout_ms`. */
	Result call(string_view dest, string_view path, string_view iface, string_view member,
		const vector<string_view>& args, Reply& reply, int timeout_ms)
	{
		if(fd < 0 || dest.size() > 255 || path.size() > 255 || iface.size() > 255 || member.size() > 255) return Result::Failed;
		if(++next_serial == 0) ++next_serial;
		const uint32_t serial = next_serial;
		const auto request = build_method_call(serial, dest, path, iface, member, args);
		const auto deadline = chrono::steady_clock::now() + chrono::milliseconds(timeout_ms);
		if(!send_all(request.data(), request.size(), deadline)) { close(); return Result::Failed; }
		for(int seen = 0; seen < 24; ++seen) {         // signals, and answers to calls that timed out, may come first
			Message m;
			const Read r = read_message(m, deadline);
			if(r == Read::Timeout) return Result::TimedOut;
			if(r == Read::Failed) { close(); return Result::Failed; }
			if((m.type != kMethodReturn && m.type != kError) || !m.has_reply_serial || m.reply_serial != serial) continue;
			reply.ok = m.type == kMethodReturn;
			reply.error = m.error;
			reply.body = std::move(m.body);
			return Result::Answered;
		}
		close();
		return Result::Failed;
	}

private:
	using Clock = chrono::steady_clock;

	static int remaining_ms(Clock::time_point deadline) {
		const auto left = chrono::duration_cast<chrono::milliseconds>(deadline - Clock::now()).count();
		return left < 0 ? 0 : static_cast<int>(min<long long>(left, 5000));
	}

	bool wait(short events, Clock::time_point deadline) {
		for(;;) {
			pollfd p {};
			p.fd = fd;
			p.events = events;
			const int left = remaining_ms(deadline);
			const int r = ::poll(&p, 1, left);
			if(r > 0) return (p.revents & (events | POLLHUP | POLLERR)) != 0;
			if(r == 0) return false;
			if(errno != EINTR) return false;
		}
	}

	bool send_all(const uint8_t* data, size_t size, Clock::time_point deadline) {
		size_t sent = 0;
		while(sent < size) {
			const ssize_t n = ::send(fd, data + sent, size - sent, MSG_NOSIGNAL);
			if(n > 0) { sent += static_cast<size_t>(n); continue; }
			if(n < 0 && errno == EINTR) continue;
			if(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { if(!wait(POLLOUT, deadline)) return false; continue; }
			return false;
		}
		return true;
	}

	enum class Read { Ok, Timeout, Failed };

	/** Read exactly `size` bytes. `got` is how many arrived: a timeout with none is a clean one, between two messages. */
	Read recv_exact(uint8_t* data, size_t size, Clock::time_point deadline, size_t* got = nullptr) {
		size_t have = 0;
		auto done = [&](Read r) { if(got) *got = have; return r; };
		while(have < size) {
			const ssize_t n = ::recv(fd, data + have, size - have, 0);
			if(n > 0) { have += static_cast<size_t>(n); continue; }
			if(n == 0) return done(Read::Failed);
			if(errno == EINTR) continue;
			if(errno == EAGAIN || errno == EWOULDBLOCK) { if(!wait(POLLIN, deadline)) return done(Read::Timeout); continue; }
			return done(Read::Failed);
		}
		return done(Read::Ok);
	}

	/** One whole message. A timeout is only called one when it came before the first byte: after that the stream is out of step. */
	Read read_message(Message& m, Clock::time_point deadline) {
		uint8_t header[16];
		size_t got = 0;
		const Read first = recv_exact(header, sizeof(header), deadline, &got);
		if(first == Read::Timeout) return got == 0 ? Read::Timeout : Read::Failed;
		if(first != Read::Ok) return Read::Failed;
		size_t total = 0;
		if(!frame_length(header, total)) return Read::Failed;
		vector<uint8_t> bytes(total);
		memcpy(bytes.data(), header, sizeof(header));
		if(total > sizeof(header) && recv_exact(bytes.data() + sizeof(header), total - sizeof(header), deadline) != Read::Ok) return Read::Failed;
		return parse_message(bytes.data(), bytes.size(), m) ? Read::Ok : Read::Failed;
	}

	bool open_socket(const Endpoint& e) {
		fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
		if(fd < 0) return false;
		sockaddr_un address {};
		address.sun_family = AF_UNIX;
		if(e.path.size() >= sizeof(address.sun_path) - 1) return false;
		socklen_t length;
		if(e.abstract) {
			memcpy(address.sun_path + 1, e.path.data(), e.path.size());
			length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + e.path.size());
		} else {
			memcpy(address.sun_path, e.path.data(), e.path.size());
			length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + e.path.size() + 1);
		}
		if(::connect(fd, reinterpret_cast<sockaddr*>(&address), length) == 0) return true;
		if(errno != EINPROGRESS && errno != EAGAIN) return false;
		if(!wait(POLLOUT, Clock::now() + chrono::milliseconds(500))) return false;
		int error = 0;
		socklen_t size = sizeof(error);
		return ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0;
	}

	/** The login of D-Bus: a NUL, then AUTH EXTERNAL with the user's id (as text, written in hexadecimal), then BEGIN. */
	bool login(Clock::time_point deadline) {
		static const char digits[] = "0123456789abcdef";
		string hex;
		for(const char c: to_string(::geteuid())) { hex += digits[(c >> 4) & 15]; hex += digits[c & 15]; }
		const string hello = string(1, '\0') + "AUTH EXTERNAL " + hex + "\r\n";
		if(!send_all(reinterpret_cast<const uint8_t*>(hello.data()), hello.size(), deadline)) return false;
		string line;
		for(uint8_t byte; line.size() < 256 && recv_exact(&byte, 1, deadline) == Read::Ok;) {      // one byte at a time: nothing after the line may be consumed
			line += static_cast<char>(byte);
			if(line.size() >= 2 && line.compare(line.size() - 2, 2, "\r\n") == 0) break;
		}
		if(line.compare(0, 3, "OK ") != 0) return false;
		static const char begin[] = "BEGIN\r\n";
		return send_all(reinterpret_cast<const uint8_t*>(begin), sizeof(begin) - 1, deadline);
	}

	bool hello(int timeout_ms) {
		Reply reply;
		return call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", {}, reply, timeout_ms) == Result::Answered && reply.ok;
	}

	int fd = -1;
	uint32_t next_serial = 0;
};

/**
 * Every MPRIS player that runs, one pass at a time. The connection is kept between passes and made again when it breaks; the
 * names of players are asked only for what is running now (ListNames never lists a service that merely could be started, and every
 * call is NO_AUTO_START, so looking cannot launch a player).
 */
class Mpris {
public:
	/**
	 * Fill `out` with a track for every player found (at most 12). False, with `note`, when there was no way to ask. A pass has a
	 * budget of a second and a half in all, and ends at once when `stop` is set, so that a player that has hung (it answers
	 * nothing, and the bus waits for it) cannot hold the thread of the plugin for the five seconds the host allows for stopping.
	 */
	bool poll(vector<Track>& out, string& note, const atomic<bool>& stop) {
		const auto end = chrono::steady_clock::now() + chrono::milliseconds(1500);
		auto left = [&end](int most) {
			const auto ms = chrono::duration_cast<chrono::milliseconds>(end - chrono::steady_clock::now()).count();
			return static_cast<int>(clamp<long long>(ms, 0, most));
		};
		if(!bus.connected() && !bus.connect(note)) return false;
		Bus::Reply names;
		const auto listed = bus.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "ListNames", {}, names, left(500));
		if(listed != Bus::Result::Answered) {
			note = "the session bus stopped answering";
			return false;
		}
		if(!names.ok || names.body.items.empty() || names.body.items[0].type != 'a') { note = "the session bus gave no list of names"; return false; }
		size_t players = 0, silent = 0;
		for(const Value& name: names.body.items[0].items) {
			if(!name.is_text() || app_of_bus_name(name.s).empty()) continue;
			if(++players > 12) break;
			if(stop.load() || left(1) == 0) { note = stop.load() ? "stopped looking" : "stopped looking after a second and a half"; return true; }
			Bus::Reply props;
			const auto asked = bus.call(name.s, kMprisPath, "org.freedesktop.DBus.Properties", "GetAll", { kMprisPlayer }, props, left(400));
			if(asked == Bus::Result::Failed) {
				note = "the session bus stopped answering";
				return false;
			}
			if(asked == Bus::Result::TimedOut) { ++silent; continue; }                                  // that player is stuck: the others are not
			if(!props.ok || props.body.items.empty() || props.body.items[0].type != 'a') continue;      // not a player (any more)
			Track t = track_from_properties(props.body.items[0]);
			t.app = app_of_bus_name(name.s);
			t.player = identity_of(name.s, t.app, left(300));
			out.push_back(std::move(t));
		}
		if(silent) note = to_string(silent) + (silent == 1 ? " player did not answer" : " players did not answer");
		return true;
	}

	void reset() {
		bus.close();
		identities.clear();
	}

private:
	/** "VLC media player" for org.mpris.MediaPlayer2.vlc: what the player calls itself, asked once for each name. */
	string identity_of(const string& bus_name, const string& fallback, int timeout_ms) {
		const auto known = identities.find(bus_name);
		if(known != identities.end()) return known->second;
		string name = fallback;
		Bus::Reply reply;
		if(bus.call(bus_name, kMprisPath, "org.freedesktop.DBus.Properties", "Get", { kMprisRoot, "Identity" }, reply, timeout_ms) == Bus::Result::Answered && reply.ok &&
			!reply.body.items.empty() && reply.body.items[0].type == 'v' && !reply.body.items[0].items.empty() && reply.body.items[0].items[0].is_text())
		{
			name = reply.body.items[0].items[0].s;
		}
		if(identities.size() >= 32) identities.clear();
		identities[bus_name] = name;
		return name;
	}

	Bus bus;
	map<string, string> identities;
};

#endif // !_WIN32

} } // namespace np::dbus

#endif // NP_DBUS_HPP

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
 * The places a track can be read from, and the thread that reads them.
 *
 * Asking a media player means waiting for another program: a window message, a socket, the session bus. None of that may happen on a
 * thread of the host (a command runs on the interface thread, a timer on the dispatcher), so one thread of the plugin's own, the
 * Poller, asks every source in turn each couple of seconds and publishes what it found as an immutable Reading. Everything else only
 * reads the latest Reading, which costs a pointer copy. The Poller:
 *
 *  - gives every wait a deadline (nothing here holds the thread for much more than a second, so stopping the plugin, which joins
 *    the thread, is quick);
 *  - looks again later at a source that failed, and later still the more often it fails (a player that is not running is not an
 *    error, and no reason to knock on its door twice a second);
 *  - never lets an exception out: a source that throws is a source that found nothing.
 *
 * The sources: mpris (Linux), winamp and windows (Windows), vlc, mpd and file (both). ListenBrainz and Last.fm are asked through the
 * host's http_get, not from here (now_playing.cpp).
 */

#ifndef NP_SOURCES_HPP
#define NP_SOURCES_HPP

#include "np_dbus.hpp"
#include "np_net.hpp"
#include "np_titles.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace np {

using std::string, std::string_view, std::to_string, std::wstring;
using std::map, std::vector;
using std::shared_ptr;
using std::atomic, std::condition_variable, std::lock_guard, std::mutex, std::thread, std::unique_lock;
using std::clamp, std::find, std::min;
using std::function;
namespace chrono = std::chrono;

using Clock = chrono::steady_clock;

/** The settings of the sources, read once and then only read: a new set replaces the old one whole. */
struct SourceConfig {
	vector<string> order;                    // the ids of the sources to use, most preferred first
	string pin;                              // when set, only this source is asked
	uint16_t vlc_port = 8080;
	string vlc_password;                     // VLC's web interface refuses an empty one, so VLC is not asked without
	uint16_t mpd_port = 6600;                // 0: MPD is not asked
	string mpd_password;
	string file_path;
	Pattern file_pattern;                    // how a line of the file is read
	shared_ptr<const TitleRules> rules; // for the titles of windows (Windows)

	bool uses(string_view id) const {
		if(!pin.empty() && pin != id) return false;
		return find(order.begin(), order.end(), id) != order.end();
	}
};

struct Report {
	string source;
	string note;        // what the source says about itself: why it found nothing, or what it did
	size_t found = 0;
};

/** What one pass over the sources found. */
struct Reading {
	vector<Track> tracks;
	vector<Report> reports;
	Clock::time_point at {};
	uint64_t generation = 0;
};

// ---- Windows: Winamp and windows -------------------------------------------------------------------------

#ifdef _WIN32
namespace win {

inline string to_utf8(const wchar_t* text, int length) {
	if(!text || length <= 0) return {};
	const int n = ::WideCharToMultiByte(CP_UTF8, 0, text, length, nullptr, 0, nullptr, nullptr);
	if(n <= 0) return {};
	string out(static_cast<size_t>(n), '\0');
	::WideCharToMultiByte(CP_UTF8, 0, text, length, out.data(), n, nullptr, nullptr);
	return out;
}

inline wstring to_wide(string_view utf8) {
	if(utf8.empty() || utf8.size() > 4096) return {};
	const int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
	if(n <= 0) return {};
	wstring out(static_cast<size_t>(n), L'\0');
	::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), out.data(), n);
	return out;
}

/**
 * Winamp (and the players that copy its window, WACUP among them) answers messages to its main window. Each is sent with
 * SendMessageTimeout: a plain SendMessage to a window that has hung never returns, and would take this thread with it.
 */
inline bool poll_winamp(vector<Track>& out, string& note) {
	const HWND window = ::FindWindowW(L"Winamp v1.x", nullptr);
	if(!window) { note = "Winamp is not running"; return true; }
	auto ask = [window](WPARAM wparam, LPARAM command, int32_t& result) {
		DWORD_PTR r = 0;
		if(!::SendMessageTimeoutW(window, WM_USER, wparam, command, SMTO_ABORTIFHUNG | SMTO_BLOCK, 300, &r)) return false;
		result = static_cast<int32_t>(r);
		return true;
	};
	int32_t playing = 0, position_ms = -1, length_s = -1, bitrate = 0;
	if(!ask(0, 104 /* IPC_ISPLAYING */, playing)) { note = "Winamp did not answer"; return false; }
	ask(0, 105 /* IPC_GETOUTPUTTIME, 0: position in ms */, position_ms);
	ask(1, 105 /* 1: length in s */, length_s);
	ask(1, 126 /* IPC_GETINFO, 1: bitrate in kbit/s */, bitrate);
	wchar_t title[512];
	const int n = ::GetWindowTextW(window, title, 512);
	Track t;
	t.source = "winamp";
	t.app = "winamp";
	t.player = "Winamp";
	t.state = playing == 1 ? State::Playing : (playing == 3 ? State::Paused : State::Stopped);
	parse_winamp_title(to_utf8(title, n), t);
	if(position_ms >= 0) t.position_s = position_ms / 1000;
	if(length_s > 0) t.length_s = length_s;
	if(bitrate > 0 && bitrate <= 9999) t.bitrate = bitrate;
	out.push_back(std::move(t));
	return true;
}

inline string exe_of(DWORD pid) {
	const HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
	if(!process) return {};
	wchar_t path[MAX_PATH * 2];
	DWORD size = sizeof(path) / sizeof(path[0]);
	string name;
	if(::QueryFullProcessImageNameW(process, 0, path, &size) && size > 0) {
		const wchar_t* base = path;
		for(DWORD i = 0; i < size; ++i) if(path[i] == L'\\' || path[i] == L'/') base = path + i + 1;
		name = dcx::to_lower(to_utf8(base, static_cast<int>(size - static_cast<DWORD>(base - path))));
	}
	::CloseHandle(process);
	return name;
}

struct EnumState {
	const TitleRules* rules = nullptr;
	vector<Track>* out = nullptr;
	map<DWORD, string> exes;     // program of each process, looked up once a pass
	int windows = 0;
};

inline BOOL CALLBACK enum_window(HWND window, LPARAM param) {
	auto* state = reinterpret_cast<EnumState*>(param);
	try {
		if(++state->windows > 4000 || state->out->size() >= 12) return FALSE;
		if(!::IsWindowVisible(window)) return TRUE;
		wchar_t title[512];
		const int n = ::GetWindowTextW(window, title, 512);     // reads the caption without sending a message to the window's thread
		if(n <= 0) return TRUE;
		DWORD pid = 0;
		::GetWindowThreadProcessId(window, &pid);
		if(!pid) return TRUE;
		auto it = state->exes.find(pid);
		if(it == state->exes.end()) it = state->exes.emplace(pid, exe_of(pid)).first;
		if(it->second.empty() || !state->rules->wants(it->second)) return TRUE;
		wchar_t cls[128];
		const int c = ::GetClassNameW(window, cls, 128);
		Track t;
		if(state->rules->match(it->second, to_utf8(cls, c), to_utf8(title, n), t)) {
			t.source = "windows";
			state->out->push_back(std::move(t));
		}
	} catch(...) {
		return FALSE;
	}
	return TRUE;
}

inline bool poll_windows(const TitleRules& rules, vector<Track>& out, string& note) {
	EnumState state;
	state.rules = &rules;
	state.out = &out;
	::EnumWindows(enum_window, reinterpret_cast<LPARAM>(&state));
	if(out.empty()) note = "no window of a known player";
	return true;
}

} // namespace win
#endif // _WIN32

// ---- a file ------------------------------------------------------------------------------------------------

/**
 * The first 4 KiB of a regular file. A device, a pipe or a FIFO is refused: opening one can wait for a writer for ever, and this
 * is a thread that has to be stopped. (On Windows a path on another computer, \\server\share, is refused as well: a server that
 * does not answer holds the open for tens of seconds.)
 */
inline bool read_small_file(const string& path, string& out, string& note) {
	out.clear();
	if(path.empty()) { note = "no file is set"; return false; }
	if(path.size() > 1024 || path.find('\0') != string::npos) { note = "the path is not usable"; return false; }
	char buffer[4096];
	size_t got = 0;
#ifdef _WIN32
	if(path.compare(0, 2, "\\\\") == 0 || path.compare(0, 2, "//") == 0) { note = "a file on another computer is not read (it can hang)"; return false; }
	const wstring wide = win::to_wide(path);
	if(wide.empty()) { note = "the path is not usable"; return false; }
	const HANDLE file = ::CreateFileW(wide.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
		FILE_ATTRIBUTE_NORMAL, nullptr);
	if(file == INVALID_HANDLE_VALUE) { note = "the file cannot be opened"; return false; }
	bool ok = ::GetFileType(file) == FILE_TYPE_DISK;
	if(!ok) note = "that is not a file";
	if(ok) {
		DWORD n = 0;
		ok = ::ReadFile(file, buffer, sizeof(buffer), &n, nullptr) != 0;
		if(ok) got = n; else note = "the file cannot be read";
	}
	::CloseHandle(file);
	if(!ok) return false;
#else
	const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
	if(fd < 0) { note = "the file cannot be opened"; return false; }
	struct stat info {};
	if(::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) { ::close(fd); note = "that is not a file"; return false; }
	const ssize_t n = ::read(fd, buffer, sizeof(buffer));
	::close(fd);
	if(n < 0) { note = "the file cannot be read"; return false; }
	got = static_cast<size_t>(n);
#endif
	out.assign(buffer, got);
	return true;
}

inline bool poll_file(const SourceConfig& config, vector<Track>& out, string& note) {
	if(config.file_path.empty()) { note = "no file is set"; return true; }
	string text;
	if(!read_small_file(config.file_path, text, note)) return false;
	string_view view(text);
	if(view.compare(0, 3, "\xEF\xBB\xBF") == 0) view.remove_prefix(3);
	string_view line;
	for(const auto candidate: dcx::split(view, '\n')) {
		line = dcx::trim(candidate);
		if(!line.empty()) break;
	}
	if(line.empty()) { note = "the file is empty"; return true; }
	Track t;
	t.source = "file";
	t.app = "file";
	t.player = "Now-playing file";
	t.state = State::Unknown;       // a file does not say whether the player is paused
	if(!config.file_pattern.match(line, t)) { note = "the line does not fit the pattern"; return true; }
	out.push_back(std::move(t));
	return true;
}

// ---- VLC and MPD -------------------------------------------------------------------------------------------

inline bool poll_vlc(const SourceConfig& config, vector<Track>& out, string& note) {
	if(config.vlc_password.empty()) { note = "set the password of VLC's web interface to use it"; return true; }
	net::HttpResult result;
	if(!net::http_get_local(config.vlc_port, "/requests/status.json", config.vlc_password, result, 700)) { note = result.error; return false; }
	if(result.status == 401) { note = "VLC refused the password"; return false; }
	if(result.status != 200) { note = "VLC answered with HTTP " + to_string(result.status); return false; }
	Track t;
	if(!net::parse_vlc_status(result.body, t)) { note = "the answer of VLC could not be read"; return false; }
	out.push_back(std::move(t));
	return true;
}

inline bool poll_mpd(const SourceConfig& config, vector<Track>& out, string& note) {
	if(config.mpd_port == 0) { note = "off (port 0)"; return true; }
	string reply;
	if(!net::mpd_ask(config.mpd_port, config.mpd_password, reply, note, 700)) return false;
	Track t;
	if(!net::parse_mpd(reply, t)) { note = "the answer of MPD could not be read"; return false; }
	out.push_back(std::move(t));
	return true;
}

// ---- the thread --------------------------------------------------------------------------------------------

class Poller {
public:
	using ConfigFn = function<shared_ptr<const SourceConfig>()>;

	explicit Poller(ConfigFn config) : fetchConfig(std::move(config)) { }
	Poller(const Poller&) = delete;
	Poller& operator=(const Poller&) = delete;
	~Poller() { stop(); }

	void start() {
		lock_guard<mutex> lock(mtx);
		if(worker.joinable()) return;
		stopping = false;
		stop_flag.store(false);       // (a poller that was stopped can be started again)
		worker = thread([this] { run(); });
	}

	/** Stop and wait for the thread (a pass in progress ends within about a second). */
	void stop() {
		{
			lock_guard<mutex> lock(mtx);
			stopping = true;
			stop_flag.store(true);
		}
		cv.notify_all();
		if(worker.joinable()) worker.join();
	}

	/** Look again now (a setting changed): sources that had failed are tried at once too. */
	void poke() {
		{
			lock_guard<mutex> lock(mtx);
			poked = true;
			forgiveNext = true;
		}
		cv.notify_all();
	}

	/** How often to look. A new value takes effect at once: the thread is woken, so a long wait is not served first. */
	void set_interval(chrono::milliseconds interval) {
		interval_ms.store(static_cast<int>(clamp<long long>(interval.count(), 200, 60000)));
		{
			lock_guard<mutex> lock(mtx);
			poked = true;
		}
		cv.notify_all();
	}

	shared_ptr<const Reading> latest() const {
		lock_guard<mutex> lock(latest_mutex);
		return snapshot;
	}

private:
	struct Backoff {
		int fails = 0;
		Clock::time_point next {};
		string note;
	};

	void run() {
		try {
			for(;;) {
				bool forgive = false;
				{
					lock_guard<mutex> lock(mtx);
					if(stopping) return;
					poked = false;
					forgive = forgiveNext;
					forgiveNext = false;
				}
				if(forgive) backoff.clear();
				publish(pass());
				unique_lock<mutex> lock(mtx);
				cv.wait_for(lock, chrono::milliseconds(interval_ms.load()), [this] { return stopping || poked; });
				if(stopping) return;
			}
		} catch(...) { }
	}

	void publish(Reading reading) {
		reading.at = Clock::now();
		auto fresh = shared_ptr<const Reading>(new Reading(std::move(reading)));
		lock_guard<mutex> lock(latest_mutex);
		snapshot = std::move(fresh);
	}

	Reading pass() {
		Reading reading;
		reading.generation = ++sequence;
		const auto config = fetchConfig();
		if(!config) return reading;
		vector<string> done;
		for(const string& id: config->order) {
			if(find(done.begin(), done.end(), id) != done.end() || !config->uses(id)) continue;
			done.push_back(id);
			if(id != "mpris" && id != "winamp" && id != "windows" && id != "vlc" && id != "mpd" && id != "file") continue;    // the others come by http_get
			Report report;
			report.source = id;
			auto& wait = backoff[id];
			if(Clock::now() < wait.next) {
				report.note = wait.note + " (looking again later)";
				reading.reports.push_back(std::move(report));
				continue;
			}
			vector<Track> found;
			bool ok = false;
			try {
				ok = ask(id, *config, found, report.note);
			} catch(...) {
				ok = false;
				report.note = "failed";
			}
			if(ok) {
				wait = Backoff();
			} else {
				++wait.fails;
				wait.note = report.note;
				wait.next = Clock::now() + chrono::seconds(min(30, 2 << min(wait.fails, 4)));
			}
			for(Track& t: found) {
				if(t.source.empty()) t.source = id;
				sanitize(t);
				reading.tracks.push_back(std::move(t));
			}
			report.found = found.size();
			reading.reports.push_back(std::move(report));
			if(stop_flag.load()) break;
		}
		return reading;
	}

	bool ask(const string& id, const SourceConfig& config, vector<Track>& out, string& note) {
		if(id == "mpris") {
#ifndef _WIN32
			const bool ok = mpris.poll(out, note, stop_flag);
			if(!ok) mpris.reset();
			return ok;
#else
			note = "MPRIS is a Linux thing";
			return true;
#endif
		}
		if(id == "winamp" || id == "windows") {
#ifdef _WIN32
			if(id == "winamp") return win::poll_winamp(out, note);
			static const TitleRules builtin;
			return win::poll_windows(config.rules ? *config.rules : builtin, out, note);
#else
			note = "that is a Windows thing";
			return true;
#endif
		}
		if(id == "vlc") return poll_vlc(config, out, note);
		if(id == "mpd") return poll_mpd(config, out, note);
		if(id == "file") return poll_file(config, out, note);
		return true;
	}

	ConfigFn fetchConfig;
	mutex mtx;
	condition_variable cv;
	bool stopping = false, poked = false, forgiveNext = false;
	atomic<bool> stop_flag { false };
	atomic<int> interval_ms { 2000 };
	thread worker;

	mutable mutex latest_mutex;
	shared_ptr<const Reading> snapshot;

	// Only the poller's thread touches these.
	map<string, Backoff> backoff;
	uint64_t sequence = 0;
#ifndef _WIN32
	dbus::Mpris mpris;
#endif
};

} // namespace np

#endif // NP_SOURCES_HPP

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

#include "testing.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>

using std::getline, std::string, std::stringstream;
using std::vector;
using std::make_unique, std::unique_ptr;
using std::atomic, std::thread;
using std::sort;
using std::cerr, std::ifstream, std::ios, std::ofstream;
namespace chrono = std::chrono;
namespace this_thread = std::this_thread;

using namespace mock;
namespace fs = std::filesystem;

namespace {

// 2026-12-23T00:00:00Z
const uint64_t kDec2026 = 1797984000ull;
const uint64_t kDay = 86400;

fs::path P(const string& s) { return fs::u8path(s); }

string slurp(const fs::path& p) {
	ifstream in(p, ios::binary);
	stringstream ss;
	ss << in.rdbuf();
	return ss.str();
}
vector<string> linesOf(const string& text) {
	vector<string> out;
	stringstream ss(text);
	for(string l; getline(ss, l);) out.push_back(l);
	return out;
}
void touch(const fs::path& p, const string& text = "x") { ofstream(p, ios::binary) << text; }

} // namespace

namespace {
struct W {
	Mock m;
	Hub* hub = nullptr;
	string dir;
	explicit W(Options o = options("stats-logger", "stats_logger")) : m(std::move(o)) {
		string error;
		if(!m.load(error)) { cerr << "load failed: " << error << "\n"; exit(3); }
		hub = &m.addHub("adc://hub.example.org:411", "Example Hub", "Me");
	}
	W(const W&) = delete;
	void startOk() { const auto st = m.start(); CHECK_EQ(st, DCAPI2_OK); }
	void set(const string& key, const string& value) { CHECK_EQ(m.userSetting(key, value), DCAPI2_OK); m.sync(); }
	void minute(uint64_t utc) { m.emitTimerMinute(utc); m.sync(); }
	bool said(const string& part) { for(const auto& l: m.systemLog) if(l.find(part) != string::npos) return true; return false; }
	string lastLocal() { for(auto it = m.sent.rbegin(); it != m.sent.rend(); ++it) if(it->kind == "local") return it->text; return ""; }
	size_t count(const string& kind) { size_t n = 0; for(const auto& s: m.sent) if(s.kind == kind) ++n; return n; }
};

// A world with a data folder of its own whose path is known.
struct Held {
	string dir;
	unique_ptr<W> w;
	explicit Held(const string& tag = "data", bool ui = true, const string& suffix = "") {
		auto o = options("stats-logger", "stats_logger", tag);
		if(!suffix.empty()) { o.dataDir.pop_back(); o.dataDir += "-" + suffix + "/"; fs::remove_all(P(o.dataDir)); fs::create_directories(P(o.dataDir)); }
		o.ui = ui;
		dir = o.dataDir;
		w = make_unique<W>(std::move(o));
	}
	Mock& m() { return w->m; }
	fs::path file(const string& name) const { return P(dir) / P(name); }
};

vector<string> csvFiles(const string& dir) {
	vector<string> names;
	for(const auto& e: fs::directory_iterator(P(dir))) names.push_back(e.path().filename().u8string());
	sort(names.begin(), names.end());
	return names;
}

} // namespace

TEST(describe_and_start) {
	Held h;
	CHECK_EQ(h.m().describedName, string("Stats Logger"));
	h.w->startOk();
	CHECK(h.m().subscriptions() >= 2);
	CHECK_EQ(h.m().commandNames().size(), size_t(1));
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(a_line_is_written_each_minute_to_the_file_of_the_month) {
	Held h;
	h.w->startOk();
	auto& s = h.m().stats.s;
	s.uptime_s = 3725; s.download_speed = 1234; s.upload_speed = 5678; s.total_downloaded = 11; s.total_uploaded = 22;
	s.hubs = 3; s.hubs_op = 1; s.downloads_running = 2; s.uploads_running = 4; s.upload_slots_used = 5; s.upload_slots_total = 8;
	s.queue_items = 99; s.share_bytes = 1ull << 40; s.share_files = 12345;
	h.w->minute(kDec2026 + 3600);
	h.w->minute(kDec2026 + 3660);
	const auto text = slurp(h.file("stats-2026-12.csv"));
	const auto lines = linesOf(text);
	CHECK_EQ(lines.size(), size_t(3));
	CHECK_CONTAINS(lines[0], "time_utc,uptime_s,download_bytes_per_s");
	CHECK_EQ(lines[1], string("2026-12-23T01:00:00Z,3725,1234,5678,11,22,3,1,2,4,5,8,99,1099511627776,12345"));
	CHECK_CONTAINS(lines[2], "2026-12-23T01:01:00Z,");
	for(size_t i = 0; i < lines.size(); ++i) CHECK_EQ(std::count(lines[i].begin(), lines[i].end(), ','), ptrdiff_t(14));
	CHECK_EQ(csvFiles(h.dir).size(), size_t(1));
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(the_months_have_their_own_files) {
	Held h;
	h.w->startOk();
	h.w->minute(1798761540ull);          // 2026-12-31T23:59:00Z
	h.w->minute(1798761600ull);          // 2027-01-01T00:00:00Z
	CHECK(csvFiles(h.dir) == (vector<string>{ "stats-2026-12.csv", "stats-2027-01.csv" }));
	CHECK_CONTAINS(slurp(h.file("stats-2027-01.csv")), "time_utc,");
	CHECK_EQ(linesOf(slurp(h.file("stats-2027-01.csv"))).size(), size_t(2));
	h.m().stop();
}

TEST(a_longer_interval_and_a_clock_put_back) {
	Held h;
	h.w->startOk();
	h.w->set("interval", "3");
	const uint64_t t0 = kDec2026 + 36000;
	for(int i = 0; i < 7; ++i) h.w->minute(t0 + i * 60);           // lines at 0, 3 and 6
	CHECK_EQ(linesOf(slurp(h.file("stats-2026-12.csv"))).size(), size_t(1 + 3));
	h.w->minute(t0 + 6 * 60);                                      // the same minute again: nothing
	CHECK_EQ(linesOf(slurp(h.file("stats-2026-12.csv"))).size(), size_t(1 + 3));
	h.w->minute(t0 - 3600);                                        // the clock was put back an hour: a line at once
	CHECK_EQ(linesOf(slurp(h.file("stats-2026-12.csv"))).size(), size_t(1 + 4));
	CHECK_EQ(h.m().userSetting("interval", "0"), DCAPI2_E_ARG);
	CHECK_EQ(h.m().userSetting("interval", "61"), DCAPI2_E_ARG);
	h.m().stop();
}

TEST(it_can_be_switched_off_and_a_bad_clock_writes_nothing) {
	Held h;
	h.w->startOk();
	h.w->set("enabled", "0");
	h.w->minute(kDec2026);
	CHECK(csvFiles(h.dir).empty());
	h.w->set("enabled", "1");
	h.w->minute(0);
	h.w->minute(86400);
	h.w->minute(946684799);
	CHECK(csvFiles(h.dir).empty());
	size_t warnings = 0;
	for(const auto& l: h.m().systemLog) if(l.find("clock of the host is not set") != string::npos) ++warnings;
	CHECK_EQ(warnings, size_t(1));
	h.w->minute(kDec2026);
	CHECK_EQ(csvFiles(h.dir).size(), size_t(1));
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(old_months_are_deleted_and_nothing_else) {
	Held h;
	const fs::path d = P(h.dir);
	// the plugin's own files, old and new
	for(const char* n: { "stats-2020-01.csv", "stats-2025-12.csv", "stats-2026-01.csv", "stats-2026-11.csv", "stats-2999-12.csv", "stats-2000-01.csv" }) touch(d / n);
	// and everything that only looks like them
	const char* decoys[] = {
		"stats-2020-01.csv.bak", "my-stats-2020-01.csv", "stats-2020-13.csv", "stats-2020-00.csv", "stats-20-01.csv", "STATS-2019-02.csv",
		"stats-2020-1.csv", "stats-1999-12.csv", "stats-2019-03.CSV", "stats-2020_01.csv", " stats-2020-01.csv", "notes.txt", "stats-abcd-01.csv",
#ifndef _WIN32
		"stats-2019-04.csv ",      // (Windows drops a trailing space: there it would be the real name)
#endif
	};
	for(const char* n: decoys) touch(d / n);
	fs::create_directories(d / "stats-2019-05.csv");                        // a folder with the right name
	touch(d / "stats-2019-05.csv" / "stats-2019-05.csv");                   // and a file with the right name inside it
	h.w->startOk();
	h.w->minute(kDec2026);                                                  // 2026-12-23, keep 12: 2025-12 and older go
	const auto left = csvFiles(h.dir);
	for(const char* n: { "stats-2020-01.csv", "stats-2025-12.csv", "stats-2000-01.csv" }) CHECK(!fs::exists(d / n));
	for(const char* n: { "stats-2026-01.csv", "stats-2026-11.csv", "stats-2999-12.csv", "stats-2026-12.csv" }) CHECK(fs::exists(d / n));
	for(const char* n: decoys) CHECK(fs::exists(d / n));
	CHECK(fs::is_directory(d / "stats-2019-05.csv"));
	CHECK(fs::exists(d / "stats-2019-05.csv" / "stats-2019-05.csv"));
	CHECK(h.w->said("removed stats-2020-01.csv"));
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(retention_runs_once_a_day_and_not_when_it_is_off) {
	Held h;
	const fs::path d = P(h.dir);
	h.w->startOk();
	h.w->minute(kDec2026 + 100);
	touch(d / "stats-2019-01.csv");
	h.w->minute(kDec2026 + 200);                       // the same day: not looked at again
	CHECK(fs::exists(d / "stats-2019-01.csv"));
	h.w->minute(kDec2026 + kDay + 100);                // the next day
	CHECK(!fs::exists(d / "stats-2019-01.csv"));
	h.w->set("keep_months", "0");
	touch(d / "stats-2010-01.csv");
	h.w->minute(kDec2026 + 5 * kDay);
	CHECK(fs::exists(d / "stats-2010-01.csv"));        // 0 keeps everything
	h.w->set("keep_months", "1");
	h.w->minute(kDec2026 + 6 * kDay);
	CHECK(!fs::exists(d / "stats-2010-01.csv"));
	CHECK(fs::exists(d / "stats-2026-12.csv"));        // the current month is never old
	CHECK_EQ(h.m().userSetting("keep_months", "121"), DCAPI2_E_ARG);
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(only_so_many_files_go_at_a_time) {
	Held h;
	const fs::path d = P(h.dir);
	for(int y = 2000; y < 2040; ++y) { char n[32]; snprintf(n, sizeof(n), "stats-%d-03.csv", y); touch(d / n); }
	h.w->startOk();
	h.w->minute(kDec2026);
	size_t old = 0;
	for(const auto& n: csvFiles(h.dir)) if(n != "stats-2026-12.csv" && n < "stats-2026") ++old;
	CHECK_EQ(old, size_t(26 - 24));                                 // 2000-2025 are old: 26 files, of which 24 went
	h.w->minute(kDec2026 + kDay);
	for(int y = 2000; y <= 2025; ++y) { char n[32]; snprintf(n, sizeof(n), "stats-%d-03.csv", y); CHECK(!fs::exists(d / n)); }
	for(int y = 2026; y < 2040; ++y) { char n[32]; snprintf(n, sizeof(n), "stats-%d-03.csv", y); CHECK(fs::exists(d / n)); }
	h.m().stop();
}

TEST(a_data_folder_with_any_characters_works) {
	Held h("data", true, "dat\xC3\xA4-\xE3\x83\x87\xE3\x83\xBC\xE3\x82\xBF \xF0\x9F\x93\x81");
	h.w->startOk();
	h.w->minute(kDec2026);
	CHECK(fs::exists(h.file("stats-2026-12.csv")));
	CHECK_EQ(linesOf(slurp(h.file("stats-2026-12.csv"))).size(), size_t(2));
	touch(h.file("stats-2001-01.csv"));
	h.w->minute(kDec2026 + kDay);
	CHECK(!fs::exists(h.file("stats-2001-01.csv")));
	h.w->m.runCommand("/statslog file", h.w->hub->id);
	CHECK_CONTAINS(h.w->lastLocal(), "dat\xC3\xA4-\xE3\x83\x87\xE3\x83\xBC\xE3\x82\xBF");
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(a_folder_that_cannot_be_written_is_said_once_and_recovers) {
	Held h;
	// the data folder is a file
	fs::remove_all(P(h.dir));
	touch(P(h.dir.substr(0, h.dir.size() - 1)));
	h.w->startOk();
	for(int i = 0; i < 5; ++i) h.w->minute(kDec2026 + i * 60);
	size_t warnings = 0;
	for(const auto& l: h.m().systemLog) if(l.find("cannot write the history") != string::npos) ++warnings;
	CHECK_EQ(warnings, size_t(1));
	fs::remove(P(h.dir.substr(0, h.dir.size() - 1)));
	h.w->minute(kDec2026 + 600);
	CHECK(fs::exists(h.file("stats-2026-12.csv")));
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(a_file_that_was_deleted_meanwhile_starts_again_with_its_header) {
	Held h;
	h.w->startOk();
	h.w->minute(kDec2026);
	fs::remove(h.file("stats-2026-12.csv"));
	h.w->minute(kDec2026 + 60);
	const auto lines = linesOf(slurp(h.file("stats-2026-12.csv")));
	CHECK_EQ(lines.size(), size_t(2));
	CHECK_CONTAINS(lines[0], "time_utc");
	h.m().stop();
}

TEST(the_command_shows_the_numbers_to_you_alone) {
	Held h;
	h.w->startOk();
	auto& s = h.m().stats.s;
	s.share_bytes = 3ull << 39; s.share_files = 12345; s.download_speed = 1258291; s.upload_speed = 307200; s.total_downloaded = 5ull << 30; s.total_uploaded = 11ull << 30;
	s.hubs = 3; s.hubs_op = 1; s.downloads_running = 2; s.uploads_running = 4; s.upload_slots_used = 2; s.upload_slots_total = 5; s.queue_items = 12; s.uptime_s = 273900;
	CHECK(h.m().runCommand("/statslog", h.w->hub->id));
	CHECK_EQ(h.w->count("local"), size_t(1));
	const auto text = h.w->lastLocal();
	CHECK_CONTAINS(text, "Share 1.50 TiB in 12,345 files");
	CHECK_CONTAINS(text, "down 1.20 MiB/s, up 300.00 KiB/s");
	CHECK_CONTAINS(text, "slots 2/5");
	CHECK_CONTAINS(text, "total: down 5.00 GiB, up 11.00 GiB");
	CHECK_CONTAINS(text, "3 hubs (operator in 1)");
	CHECK_CONTAINS(text, "queue: 12");
	CHECK_CONTAINS(text, "uptime 3d 4h 5m");
	CHECK_EQ(h.w->count("chat"), size_t(0));
	CHECK_EQ(h.w->count("pm"), size_t(0));
	CHECK(h.m().runCommand("/statslog show", h.w->hub->id));
	CHECK_EQ(h.w->count("local"), size_t(2));
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(sharing_is_only_when_asked_and_only_where_it_was_typed) {
	Held h;
	h.w->startOk();
	h.m().stats.s.share_bytes = 1ull << 30;
	h.m().stats.s.total_downloaded = 999999;
	auto& other = h.m().addHub("adc://other.example.org:411", "Other", "Me");
	auto& u = h.m().addUser(other.id, "Bob", cid(2));
	CHECK(h.m().runCommand("/statslog share", h.w->hub->id));
	CHECK_EQ(h.w->count("chat"), size_t(1));
	CHECK_EQ(h.m().sent.back().target, h.w->hub->id);
	CHECK_CONTAINS(h.m().sent.back().text, "Stats: Share 1.00 GiB");
	CHECK(h.m().sent.back().text.find("total") == string::npos);        // the short form: no totals, hubs or queue
	CHECK(h.m().sent.back().text.find("queue") == string::npos);
	CHECK(h.m().sent.back().text.find("hubs") == string::npos);
	// in a private chat it goes to that person, not to the hub
	CHECK(h.m().runCommand("/statslog share", other.id, u.id));
	CHECK_EQ(h.w->count("pm"), size_t(1));
	CHECK_EQ(h.m().sent.back().target, u.id);
	CHECK_EQ(h.w->count("chat"), size_t(1));
	// with no chat to send to, nothing is sent
	CHECK(h.m().runCommand("/statslog share", 0, 0));
	CHECK_EQ(h.w->count("chat") + h.w->count("pm"), size_t(2));
	CHECK(h.w->said("type /statslog share in a chat window"));
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(bad_arguments_and_a_hub_that_left) {
	Held h;
	h.w->startOk();
	CHECK(h.m().runCommand("/statslog bogus", h.w->hub->id));
	CHECK_CONTAINS(h.w->lastLocal(), "Usage: /statslog");
	CHECK(h.m().runCommand("/statslog share now", h.w->hub->id));
	CHECK_EQ(h.w->count("chat"), size_t(0));
	CHECK(h.m().runCommand(string("/statslog \xFF\xFE"), h.w->hub->id));
	CHECK(h.m().runCommand("/statslog " + string(5000, 'x'), h.w->hub->id));
	CHECK_EQ(h.w->count("chat"), size_t(0));
	CHECK(h.m().runCommand("/statslog", 99999));                    // a hub that is gone: the answer goes to the system log
	CHECK(h.w->said("Stats: Share"));
	CHECK(h.m().runCommand("/statslog share", 99999));              // and nothing is sent
	CHECK_EQ(h.w->count("chat"), size_t(0));
	h.m().stop();
}

TEST(without_permissions_it_says_so_and_carries_on) {
	{
		auto o = options("stats-logger", "stats_logger", "nostats");
		o.deny.insert("core.stats");
		const auto dir = o.dataDir;
		W w(std::move(o));
		w.startOk();
		w.minute(kDec2026);
		w.minute(kDec2026 + 60);
		CHECK(csvFiles(dir).empty());
		size_t warnings = 0;
		for(const auto& l: w.m.systemLog) if(l.find("statistics are not available") != string::npos) ++warnings;
		CHECK_EQ(warnings, size_t(1));
		w.m.runCommand("/statslog", w.hub->id);
		CHECK_CONTAINS(w.lastLocal(), "not available");
		w.m.stop();
	}
	{
		auto o = options("stats-logger", "stats_logger", "nochat");
		o.deny.insert("chat.write");
		const auto dir = o.dataDir;
		W w(std::move(o));
		w.startOk();
		w.minute(kDec2026);
		CHECK_EQ(csvFiles(dir).size(), size_t(1));
		w.m.runCommand("/statslog", w.hub->id);
		CHECK(w.said("Stats: Share"));                          // it could not say it in the chat, so it said it in the log
		w.m.runCommand("/statslog share", w.hub->id);
		CHECK_EQ(w.count("chat"), size_t(0));
		w.m.stop();
	}
}

TEST(in_the_daemon_it_works_the_same) {
	Held h("daemon", false);
	h.w->startOk();
	h.w->minute(kDec2026);
	CHECK(fs::exists(h.file("stats-2026-12.csv")));
	h.m().runCommand("/statslog", h.w->hub->id);
	CHECK_EQ(h.w->count("local"), size_t(1));
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(commands_and_minutes_at_the_same_time) {
	Held h;
	h.w->startOk();
	atomic<bool> stop { false };
	thread ui([&] {
		for(int i = 0; !stop; ++i) {
			h.m().runCommand(i % 3 ? "/statslog" : "/statslog share", h.w->hub->id);
			h.m().userSetting("interval", i % 2 ? "1" : "2");
			h.m().userSetting("keep_months", i % 2 ? "12" : "1");
			this_thread::sleep_for(chrono::milliseconds(2));
		}
	});
	for(int i = 0; i < 300; ++i) h.m().emitTimerMinute(kDec2026 + i * 60 + (i / 100) * 40 * kDay);
	h.w->m.sync();
	stop = true;
	ui.join();
	h.w->m.sync();
	for(const auto& n: csvFiles(h.dir)) {
		for(const auto& l: linesOf(slurp(h.file(n)))) CHECK_EQ(std::count(l.begin(), l.end(), ','), ptrdiff_t(14));
	}
	CHECK_NO_MISTAKES(h.m());
	h.m().stop();
}

TEST(it_can_be_stopped_and_started_again) {
	Held h;
	for(int round = 0; round < 3; ++round) {
		h.w->startOk();
		h.w->minute(kDec2026 + round * 60);
		h.m().stop();
		CHECK_EQ(h.m().subscriptions(), size_t(0));
		CHECK_EQ(h.m().registeredCommands(), size_t(0));
	}
	CHECK_EQ(linesOf(slurp(h.file("stats-2026-12.csv"))).size(), size_t(1 + 3));
	CHECK_NO_MISTAKES(h.m());
	CHECK_STOPPED_CLEANLY(h.m());
}

int main(int argc, char** argv) { return runTests(argc, argv); }

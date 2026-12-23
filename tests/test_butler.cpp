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
#include <ctime>
#include <thread>

using namespace mock;

namespace {

const std::string kDir = "C:/Downloads/";
const uint64_t kT0 = 1800000000;      // a time, as the utc of a timer event

struct World {
	Mock m;
	explicit World(Options o = options("download-butler", "download_butler")) : m(std::move(o)) {
		std::string error;
		if(!m.load(error)) { std::cerr << "load failed: " << error << "\n"; std::exit(3); }
	}
	void startOk() { const auto st = m.start(); CHECK_EQ(st, DCAPI2_OK); m.emitUiReady(); m.sync(); }
	void set(const std::string& key, const std::string& value) { CHECK_EQ(m.userSetting(key, value), DCAPI2_OK); m.sync(); }
	void tick() { m.emitTimerSecond(kT0); m.sync(); }
	void minute(uint64_t utc) { m.emitTimerMinute(utc); m.sync(); }

	QueueItem item(const std::string& name, uint64_t size = 1000, int priority = 3, uint32_t flags = 0) {
		QueueItem q;
		q.target = kDir + name; q.size = size; q.priority = priority; q.flags = flags; q.tth = flags & DCAPI2_QUEUEF_FILE_LIST ? "" : "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ";
		return q;
	}
	// Queue the item and tell the plugin, as the program does.
	QueueItem add(const std::string& name, uint64_t size = 1000, int priority = 3, uint32_t flags = 0) {
		auto q = item(name, size, priority, flags);
		m.addQueueItem(q);
		m.emitQueue(DCAPI2_EV_QUEUE_ADDED, q);
		return q;
	}
	void finish(const QueueItem& q) { m.removeQueueItem(q.target); m.emitQueue(DCAPI2_EV_QUEUE_FINISHED, q); }

	std::vector<std::string> lines() { tick(); return m.logLinesOf("Download Butler"); }
	bool said(const std::string& part) { for(const auto& l: m.logLinesOf("Download Butler")) if(l.find(part) != std::string::npos) return true; return false; }
	int lastPriority(const std::string& target) {
		int found = -1;
		const std::string prefix = "priority " + target + " ";
		for(const auto& op: m.queueOps) if(op.compare(0, prefix.size(), prefix) == 0) found = std::stoi(op.substr(prefix.size()));
		return found;
	}
	size_t opCount() { return m.queueOps.size(); }
};

} // namespace

TEST(describe_and_start) {
	World w;
	CHECK_EQ(w.m.describedName, std::string("Download Butler"));
	w.startOk();
	CHECK(w.m.subscriptions() >= 7);
	CHECK_EQ(w.m.commandNames().size(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(downloads_get_a_priority_by_their_type) {
	World w;
	w.startOk();
	const auto a = w.add("readme.nfo");
	const auto b = w.add("movie.ISO", 4000000000ull);
	const auto c = w.add("notes.txt");
	const auto d = w.add("song.mp3");
	const auto e = w.add("archive.tar.gz");
	const auto f = w.add("README");
	const auto g = w.add(".profile");
	const auto h = w.add("trailing.");
	const auto i = w.add("long.extensionxxxxx");
	w.m.sync();
	CHECK_EQ(w.lastPriority(a.target), 5);
	CHECK_EQ(w.lastPriority(b.target), 1);
	CHECK_EQ(w.lastPriority(c.target), 5);
	for(const auto* q: { &d, &e, &f, &g, &h, &i }) CHECK_EQ(w.lastPriority(q->target), -1);
	CHECK_EQ(w.opCount(), size_t(3));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(file_lists_are_left_alone) {
	World w;
	w.startOk();
	w.add("someone.nfo", 1000, 3, DCAPI2_QUEUEF_FILE_LIST);
	w.m.sync();
	CHECK_EQ(w.opCount(), size_t(0));
	w.m.stop();
}

TEST(a_priority_somebody_chose_is_respected) {
	World w;
	w.startOk();
	const auto a = w.add("chosen.iso", 1000, 5);                  // the user put a disk image first
	const auto b = w.add("chosen.nfo", 1000, 1);                  // and a text file last
	const auto c = w.add("fine.nfo", 1000, 5);                    // already what the rule wants
	w.m.sync();
	CHECK_EQ(w.opCount(), size_t(0));
	w.m.runCommand("/butler status");
	CHECK(w.said("2 left as somebody chose them"));
	(void)a; (void)b; (void)c;
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(the_priority_chosen_after_the_event_is_respected_too) {
	World w;
	w.startOk();
	auto q = w.item("late.nfo");
	w.m.addQueueItem(q).priority = 2;              // the person changed it between the event and the plugin looking
	w.m.emitQueue(DCAPI2_EV_QUEUE_ADDED, q);       // (the event still says 3)
	w.m.sync();
	CHECK_EQ(w.opCount(), size_t(0));
	w.m.stop();
}

TEST(a_download_that_is_gone_is_not_an_error) {
	World w;
	w.startOk();
	auto q = w.item("gone.nfo");
	w.m.emitQueue(DCAPI2_EV_QUEUE_ADDED, q);       // it was removed before the plugin got to it
	w.m.sync();
	CHECK_EQ(w.opCount(), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(big_files_go_last_but_a_rule_wins) {
	World w;
	w.startOk();
	w.set("big_gb", "2");
	const uint64_t gib = 1ull << 30;
	const auto a = w.add("big.mkv", 3 * gib);
	const auto b = w.add("exactly.mkv", 2 * gib);
	const auto c = w.add("small.mkv", 2 * gib - 1);
	const auto d = w.add("big.nfo", 3 * gib);
	const auto e = w.add("zero.mkv", 0);
	w.m.sync();
	CHECK_EQ(w.lastPriority(a.target), 1);
	CHECK_EQ(w.lastPriority(b.target), 1);
	CHECK_EQ(w.lastPriority(c.target), -1);
	CHECK_EQ(w.lastPriority(d.target), 5);
	CHECK_EQ(w.lastPriority(e.target), -1);
	CHECK_EQ(w.m.userSetting("big_gb", "4097"), DCAPI2_E_ARG);
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(rules_are_read_with_care) {
	World w;
	w.startOk();
	w.set("rules", "txt=lowest; TXT=highest; .Log , tmp = 0 ;;bad;x=nonsense;a=b=c;=5;toolongextension1=5;with space=5; mp3=4");
	const auto a = w.add("a.txt");
	const auto b = w.add("b.log");
	const auto c = w.add("c.tmp");
	const auto d = w.add("d.mp3");
	const auto e = w.add("e.x");
	w.m.sync();
	CHECK_EQ(w.lastPriority(a.target), 1);          // the first rule for an extension wins
	CHECK_EQ(w.lastPriority(b.target), 0);
	CHECK_EQ(w.lastPriority(c.target), 0);
	CHECK_EQ(w.lastPriority(d.target), 4);
	CHECK_EQ(w.lastPriority(e.target), -1);
	CHECK(w.said("parts of the rules were not understood"));
	w.m.runCommand("/butler rules");
	CHECK(w.said(".txt=lowest"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(only_so_many_extensions_are_read) {
	World w;
	w.startOk();
	std::string rules = "e0";
	for(int i = 1; i < 100; ++i) rules += ",e" + std::to_string(i);
	w.set("rules", rules + "=highest");
	const auto a = w.add("f.e63");
	const auto b = w.add("f.e64");
	w.m.sync();
	CHECK_EQ(w.lastPriority(a.target), 5);
	CHECK_EQ(w.lastPriority(b.target), -1);
	w.m.stop();
}

TEST(a_big_batch_is_summarised_not_listed) {
	World w;
	w.startOk();
	for(int i = 0; i < 3000; ++i) w.add("file" + std::to_string(i) + (i % 3 ? ".nfo" : ".iso"));
	w.m.sync();
	const auto lines = w.lines();
	CHECK_EQ(lines.size(), size_t(3));                         // two summaries, and the warning that only 1000 are watched
	CHECK(w.said("2000 downloads were set to priority highest, for example: file1.nfo"));
	CHECK(w.said("1000 downloads were set to priority lowest, for example: file0.iso"));
	CHECK_EQ(w.opCount(), size_t(3000));
	// and one at a time, in the singular
	w.add("one.nfo");
	w.m.sync();
	w.lines();
	CHECK(w.said("1 download was set to priority highest: one.nfo"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(finished_downloads_are_announced_once) {
	World w;
	w.startOk();
	auto a = w.add("one.mkv");
	w.m.clearOutput();
	w.finish(a);
	w.tick();
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].title, std::string("Download finished"));
	CHECK_EQ(w.m.notices[0].text, std::string("one.mkv"));
	CHECK_EQ(w.m.sounds.size(), size_t(1));
	CHECK_EQ(w.m.sounds[0], std::string("done.wav"));
	CHECK(w.said("Finished: one.mkv"));
	w.tick();
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(many_that_finish_together_make_one_notification_and_one_sound) {
	World w;
	w.startOk();
	std::vector<QueueItem> items;
	for(int i = 0; i < 120; ++i) items.push_back(w.add("movie" + std::to_string(i) + ".mkv"));
	w.m.clearOutput();
	for(const auto& q: items) w.finish(q);
	w.tick();
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.sounds.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].title, std::string("120 downloads finished"));
	CHECK_CONTAINS(w.m.notices[0].text, "movie0.mkv, movie1.mkv, movie2.mkv, movie3.mkv and 116 more");
	CHECK_EQ(w.m.countStatus(DCAPI2_E_LIMIT), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(an_announcement_that_comes_too_soon_waits) {
	World w;
	w.startOk();
	auto a = w.add("first.mkv");
	auto b = w.add("second.mkv");
	w.m.clearOutput();
	w.finish(a);
	w.tick();
	CHECK_EQ(w.m.notices.size(), size_t(1));
	w.finish(b);
	w.tick();
	w.tick();
	CHECK_EQ(w.m.notices.size(), size_t(1));
	std::this_thread::sleep_for(std::chrono::milliseconds(6200));
	w.tick();
	CHECK_EQ(w.m.notices.size(), size_t(2));
	CHECK_EQ(w.m.notices[1].text, std::string("second.mkv"));
	CHECK_EQ(w.m.countStatus(DCAPI2_E_LIMIT), size_t(0));
	w.m.stop();
}

TEST(file_lists_that_finish_are_not_announced) {
	World w;
	w.startOk();
	auto q = w.item("someone.xml.bz2", 100, 5, DCAPI2_QUEUEF_FILE_LIST);
	w.m.emitQueue(DCAPI2_EV_QUEUE_FINISHED, q);
	w.tick();
	CHECK(w.m.notices.empty());
	w.m.stop();
}

TEST(notification_and_sound_can_be_switched_off) {
	World w;
	w.startOk();
	w.set("sound", "0");
	w.finish(w.add("a.mkv"));
	w.tick();
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK(w.m.sounds.empty());
	w.set("notify", "0");
	auto b = w.add("b.mkv");
	w.m.clearOutput();
	w.finish(b);
	w.tick();
	CHECK(w.m.notices.empty());
	CHECK(w.said("Finished: b.mkv"));                     // still written to the tab
	w.m.stop();
}

TEST(names_of_strangers_are_cleaned) {
	World w;
	w.startOk();
	auto q = w.add("evil\n\x1b[31m\xE2\x80\xAEgnp.nfo");
	w.m.clearOutput();
	w.finish(q);
	w.tick();
	CHECK_EQ(w.m.notices.size(), size_t(1));
	for(const char c: w.m.notices[0].text) CHECK(static_cast<unsigned char>(c) >= 0x20);
	CHECK(w.m.notices[0].text.find("\xE2\x80\xAE") == std::string::npos);
	for(const auto& l: w.m.logLinesOf("Download Butler")) for(const char c: l) CHECK(static_cast<unsigned char>(c) >= 0x20);
	w.add(std::string(900, 'n') + ".nfo");
	w.m.sync();
	w.lines();
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_stalled_download_is_reported_once) {
	World w;
	w.startOk();
	auto q = w.item("slow.mkv", 1000);
	q.downloaded = 100;
	w.m.addQueueItem(q);
	w.m.emitQueue(DCAPI2_EV_QUEUE_ADDED, q);
	w.m.sync();
	w.m.clearOutput();
	w.minute(kT0);                                    // first look: it is where it is
	w.minute(kT0 + 29 * 60);
	CHECK(w.m.notices.empty());
	w.minute(kT0 + 31 * 60);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	CHECK_EQ(w.m.notices[0].title, std::string("Download stalled"));
	CHECK(w.said("Stalled for 31m"));
	CHECK(w.said("slow.mkv (10% of 1000 B, 1 source)"));
	w.minute(kT0 + 40 * 60);                          // not again
	CHECK_EQ(w.m.notices.size(), size_t(1));
	// it moves, then stops again: reported again after another half hour
	w.m.addQueueItem(q).downloaded = 500;
	w.minute(kT0 + 41 * 60);
	w.minute(kT0 + 60 * 60);
	CHECK_EQ(w.m.notices.size(), size_t(1));
	w.m.clearOutput();
	w.minute(kT0 + 72 * 60);
	CHECK(w.said("slow.mkv (50%"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(stalls_are_not_reported_for_what_is_paused_complete_or_switched_off) {
	World w;
	w.startOk();
	auto paused = w.item("paused.mkv", 1000, 0);
	auto complete = w.item("complete.mkv", 1000);
	complete.downloaded = 1000;
	auto unknown = w.item("unknown.mkv", 0);
	for(const auto& q: { paused, complete, unknown }) { w.m.addQueueItem(q); w.m.emitQueue(DCAPI2_EV_QUEUE_ADDED, q); }
	w.m.sync();
	w.m.clearOutput();
	w.minute(kT0);
	w.minute(kT0 + 3 * 3600);
	CHECK(w.m.notices.empty());
	CHECK(!w.said("Stalled"));
	w.set("stall_minutes", "0");
	auto q = w.add("never.mkv");
	w.minute(kT0 + 4 * 3600);
	w.minute(kT0 + 9 * 3600);
	CHECK(w.m.notices.empty());
	CHECK_EQ(w.m.userSetting("stall_minutes", "1441"), DCAPI2_E_ARG);
	(void)q;
	w.m.stop();
}

TEST(downloads_that_are_gone_are_forgotten) {
	World w;
	w.startOk();
	const auto a = w.add("a.mkv");
	const auto b = w.add("b.mkv");
	w.minute(kT0);
	w.m.removeQueueItem(a.target);                              // gone, and the event was lost
	w.m.emitQueue(DCAPI2_EV_QUEUE_REMOVED, b);                  // gone, and the event came
	w.minute(kT0 + 60);
	w.m.runCommand("/butler status");
	CHECK(w.said("0 downloads watched"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(a_moved_download_is_still_watched) {
	World w;
	w.startOk();
	auto q = w.item("old.mkv", 1000);
	q.downloaded = 10;
	w.m.addQueueItem(q);
	w.m.emitQueue(DCAPI2_EV_QUEUE_ADDED, q);
	w.minute(kT0);
	auto moved = q;
	moved.source = q.target;
	moved.target = kDir + "new.mkv";
	w.m.removeQueueItem(q.target);
	w.m.addQueueItem(moved);
	w.m.emitQueue(DCAPI2_EV_QUEUE_MOVED, moved);
	w.m.sync();
	w.m.clearOutput();
	w.minute(kT0 + 60);
	w.minute(kT0 + 40 * 60);
	CHECK(w.said("new.mkv"));
	w.m.runCommand("/butler status");
	CHECK(w.said("1 downloads watched"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(only_so_many_downloads_are_watched) {
	World w;
	w.startOk();
	for(int i = 0; i < 1200; ++i) w.add("f" + std::to_string(i) + ".mkv");
	w.m.sync();
	w.m.runCommand("/butler status");
	CHECK(w.said("1000 downloads watched"));
	size_t warnings = 0;
	for(const auto& l: w.m.logLinesOf("Download Butler")) if(l.find("are not watched for stalling") != std::string::npos) ++warnings;
	CHECK_EQ(warnings, size_t(1));
	// room again once some go
	for(int i = 0; i < 100; ++i) w.m.emitQueue(DCAPI2_EV_QUEUE_REMOVED, w.item("f" + std::to_string(i) + ".mkv"));
	w.add("again.mkv");
	w.m.sync();
	w.m.runCommand("/butler status");
	CHECK_CONTAINS(w.m.logLinesOf("Download Butler").back(), "901 downloads watched");
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(lost_events_are_reported) {
	World w;
	w.startOk();
	w.m.emitDropped(DCAPI2_EV_QUEUE_ADDED, 7);
	w.m.emitDropped(DCAPI2_EV_QUEUE_FINISHED, 3);
	w.m.sync();
	CHECK(w.said("7 events of downloads added to the queue were lost"));
	CHECK(w.said("3 events of downloads finished were lost"));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(without_queue_write_it_says_so_once) {
	auto o = options("download-butler", "download_butler");
	o.deny.insert("queue.write");
	World w(std::move(o));
	w.startOk();
	for(int i = 0; i < 5; ++i) w.add("f" + std::to_string(i) + ".nfo");
	w.m.sync();
	size_t warnings = 0;
	for(const auto& l: w.m.logLinesOf("Download Butler")) if(l.find("cannot set a priority") != std::string::npos) ++warnings;
	CHECK_EQ(warnings, size_t(1));
	w.m.stop();
}

TEST(without_queue_read_it_refuses_to_start) {
	auto o = options("download-butler", "download_butler");
	o.deny.insert("queue.read");
	World w(std::move(o));
	CHECK(w.m.start() != DCAPI2_OK);
	bool said = false;
	for(const auto& l: w.m.systemLog) if(l.find("cannot watch the queue") != std::string::npos) said = true;
	CHECK(said);
	w.m.stop();
}

TEST(in_the_daemon_everything_goes_to_the_system_log) {
	auto o = options("download-butler", "download_butler");
	o.ui = false;
	World w(std::move(o));
	w.startOk();
	auto q = w.add("a.nfo");
	w.m.sync();
	w.finish(q);
	w.tick();
	bool set = false, finished = false;
	for(const auto& l: w.m.systemLog) {
		if(l.find("set to priority highest") != std::string::npos) set = true;
		if(l.find("Finished: a.nfo") != std::string::npos) finished = true;
	}
	CHECK(set);
	CHECK(finished);
	CHECK_EQ(w.m.openLogs(), size_t(0));
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(it_holds_up_under_load_and_changes) {
	World w;
	w.startOk();
	std::atomic<bool> stop { false };
	std::thread ui([&] {
		for(int i = 0; !stop; ++i) {
			w.m.runCommand(i % 2 ? "/butler status" : "/butler rules");
			w.m.userSetting("rules", i % 3 ? "nfo=highest" : "nfo=low;mkv=high");
			w.m.userSetting("stall_minutes", i % 2 ? "1" : "30");
			std::this_thread::sleep_for(std::chrono::milliseconds(2));
		}
	});
	for(int i = 0; i < 1500; ++i) {
		auto q = w.add("f" + std::to_string(i) + (i % 2 ? ".nfo" : ".mkv"));
		if(i % 3 == 0) w.finish(q);
		if(i % 100 == 0) { w.m.emitTimerMinute(kT0 + i * 60); w.m.emitTimerSecond(kT0 + i); }
	}
	stop = true;
	ui.join();
	w.m.sync();
	for(int i = 0; i < 3; ++i) w.tick();
	CHECK_NO_MISTAKES(w.m);
	w.m.stop();
}

TEST(it_can_be_stopped_and_started_again) {
	World w;
	for(int round = 0; round < 3; ++round) {
		w.startOk();
		w.add("r" + std::to_string(round) + ".nfo");
		w.m.sync();
		w.m.stop();
		CHECK_EQ(w.m.subscriptions(), size_t(0));
		CHECK_EQ(w.m.registeredCommands(), size_t(0));
	}
	CHECK_NO_MISTAKES(w.m);
	CHECK_STOPPED_CLEANLY(w.m);
}

int main(int argc, char** argv) { return runTests(argc, argv); }

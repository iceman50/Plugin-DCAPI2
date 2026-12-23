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
 * Stats Logger: keeps a history of how the client is doing, and says how it is doing when asked.
 *
 *  - once a minute (or every few) it adds a line to a spreadsheet file, one file for each month: speeds, totals, hubs, slots,
 *    queue, share. It opens the file for each line and closes it again, so you can open, copy or delete it at any time;
 *  - months older than the number you set are deleted, and nothing else is: only files that are named exactly like its own;
 *  - /statslog shows the current numbers to you alone, in the chat you typed it in; /statslog share sends a short version
 *    to that chat or private chat for everybody in it to see, and only when you ask.
 *
 * What it shows of the API:
 *
 *  - core_stats (core.stats): one call that returns every number the program keeps, as a plain struct;
 *  - timers without a capability (DCAPI2_EV_TIMER_MINUTE) that carry the time, so the plugin never asks the clock, and
 *    its calendar arithmetic is the same on every platform;
 *  - the plugin's own data folder (host_info.data_dir): the one place it may write, a folder that can have any characters in
 *    its name, which is why the paths are built from UTF-8 with std::filesystem::u8path and nothing is passed to a narrow API;
 *  - chat_local (chat.write): text that only the user sees, against chat_send and pm_send, which everybody does. A
 *    command that can talk to others must do it only when told to, and to the place it was typed in, not another;
 *  - that a plugin works without an interface: it needs none, so it works in the daemon (noxdcppd) as it is.
 *
 * Nothing but numbers is written to the file, so there is nothing in it that a stranger could have chosen.
 */

#include <dcapi2.hpp>

#include "plugin_support.hpp"
#include "plugin_util.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace {

namespace fs = std::filesystem;

constexpr uint64_t kFirstValidTime = 946684800;        // 2000-01-01: an earlier clock is a clock that is not set
constexpr size_t kMaxRemovalsPerRun = 24;
constexpr char kHeader[] = "time_utc,uptime_s,download_bytes_per_s,upload_bytes_per_s,total_downloaded_bytes,total_uploaded_bytes,"
	"hubs,hubs_op,downloads_running,uploads_running,upload_slots_used,upload_slots_total,queue_items,share_bytes,share_files\n";

struct Settings {
	bool enabled = true;
	unsigned interval = 1;           // minutes between lines
	unsigned keepMonths = 12;        // 0: keep every month
};

/** "stats-2026-12.csv" for a time in December 2026. */
std::string fileNameFor(uint64_t utc) {
	const auto t = dcx::utc_from_unix(utc);
	char name[32];
	std::snprintf(name, sizeof(name), "stats-%04d-%02u.csv", t.year, t.month);
	return name;
}

/**
 * The month (year * 12 + month - 1) in a name that is exactly what fileNameFor makes, or -1 for any other name. Nothing is
 * deleted unless this says it is one of the plugin's own: not "stats-2020-01.csv.bak", not "my-stats-2020-01.csv", not a folder.
 */
int64_t monthOfName(std::string_view name) {
	if(name.size() != 17 || name.substr(0, 6) != "stats-" || name[10] != '-' || name.substr(13) != ".csv") return -1;
	auto digits = [&](size_t from, size_t count, int& out) {
		out = 0;
		for(size_t i = from; i < from + count; ++i) {
			if(name[i] < '0' || name[i] > '9') return false;
			out = out * 10 + (name[i] - '0');
		}
		return true;
	};
	int year = 0, month = 0;
	if(!digits(6, 4, year) || !digits(11, 2, month)) return -1;
	if(year < 2000 || year > 2999 || month < 1 || month > 12) return -1;
	return static_cast<int64_t>(year) * 12 + month - 1;
}

int64_t monthOfTime(uint64_t utc) {
	const auto t = dcx::utc_from_unix(utc);
	return static_cast<int64_t>(t.year) * 12 + static_cast<int64_t>(t.month) - 1;
}

std::string line(const dcapi2_core_stats& s, bool everything) {
	std::string text = "Share " + dcx::format_bytes(s.share_bytes) + " in " + dcx::format_count(s.share_files) + " files | speed: down " +
		dcx::format_rate(s.download_speed) + ", up " + dcx::format_rate(s.upload_speed) + " | upload slots " + std::to_string(s.upload_slots_used) + "/" +
		std::to_string(s.upload_slots_total);
	if(everything) {
		text += " | total: down " + dcx::format_bytes(s.total_downloaded) + ", up " + dcx::format_bytes(s.total_uploaded) + " | " + std::to_string(s.hubs) +
			(s.hubs == 1 ? " hub" : " hubs") + " (operator in " + std::to_string(s.hubs_op) + ") | running: " + std::to_string(s.downloads_running) +
			" down, " + std::to_string(s.uploads_running) + " up | queue: " + std::to_string(s.queue_items);
	}
	text += " | uptime " + dcx::format_duration(s.uptime_s);
	return text;
}

class StatsLogger : public dcapi2::Plugin {
public:
	dcapi2_status start(dcapi2::Host& host) override {
		host_ = &host;
		const auto info = host.info();
		if(info && !info->data_dir.empty()) directory_ = fs::u8path(info->data_dir);
		else host.warning("the host names no data folder: nothing will be written to a file");
		readSettings();

		dcapi2_status status = DCAPI2_OK;
		minute_ = host.observe(DCAPI2_EV_TIMER_MINUTE, [this](int32_t event, const void* payload) {
			if(event == DCAPI2_EV_TIMER_MINUTE) onMinute(static_cast<const dcapi2_timer_event*>(payload)->utc);
		}, nullptr, &status);
		if(!minute_) host.warning(std::string("cannot watch the clock, so nothing will be written: ") + dcapi2::status_name(status));
		config_ = host.observe(DCAPI2_EV_CONFIG_CHANGED, [this](int32_t event, const void*) {
			if(event == DCAPI2_EV_CONFIG_CHANGED) readSettings();
		});
		command_ = host.command("statslog", "Stats Logger: /statslog (show to you) | share (send to this chat) | file (where the history is)",
			[this](const dcapi2_command_ctx& ctx) { onCommand(ctx); }, &status);
		if(!command_) host.warning(std::string("the /statslog command is not available: ") + dcapi2::status_name(status));
		host.info("started");
		return DCAPI2_OK;
	}

	void stop() override {
		minute_.reset();
		config_.reset();
		command_.reset();
	}

private:
	void readSettings() {
		Settings settings;
		settings.enabled = host_->get_bool("enabled").value_or(true);
		settings.interval = static_cast<unsigned>(std::min<int64_t>(60, std::max<int64_t>(1, host_->get_int("interval").value_or(1))));
		settings.keepMonths = static_cast<unsigned>(std::min<int64_t>(120, std::max<int64_t>(0, host_->get_int("keep_months").value_or(12))));
		settings_.set(settings);
	}

	// ---- the history (the plugin's own thread) --------------------------------------------------------------------

	void onMinute(uint64_t utc) {
		if(utc < kFirstValidTime) {
			if(!warnedClock_.exchange(true)) host_->warning("the clock of the host is not set: nothing is written until it is");
			return;
		}
		warnedClock_ = false;
		const auto settings = settings_.get();
		if(settings->enabled) {
			const uint64_t minute = utc / 60;
			// Every `interval` minutes from the last line; a clock that was put back starts again.
			if(!haveSample_ || minute < lastSampleMinute_ || minute - lastSampleMinute_ >= settings->interval) {
				if(sample(utc)) { haveSample_ = true; lastSampleMinute_ = minute; }
			}
		}
		const uint64_t day = utc / 86400;
		if(settings->keepMonths && day != lastRetentionDay_) {
			lastRetentionDay_ = day;
			removeOldMonths(utc, settings->keepMonths);
		}
	}

	bool sample(uint64_t utc) {
		if(directory_.empty()) return false;
		const auto stats = host_->stats();
		if(!stats) {
			if(!warnedStats_.exchange(true)) host_->warning("the statistics are not available (core.stats was not granted?)");
			return false;
		}
		warnedStats_ = false;
		char row[512];
		std::snprintf(row, sizeof(row), "%s,%llu,%llu,%llu,%llu,%llu,%u,%u,%u,%u,%u,%u,%u,%llu,%llu\n", dcx::format_utc(utc).c_str(),
			static_cast<unsigned long long>(stats->uptime_s), static_cast<unsigned long long>(stats->download_speed),
			static_cast<unsigned long long>(stats->upload_speed), static_cast<unsigned long long>(stats->total_downloaded),
			static_cast<unsigned long long>(stats->total_uploaded), stats->hubs, stats->hubs_op, stats->downloads_running, stats->uploads_running,
			stats->upload_slots_used, stats->upload_slots_total, stats->queue_items, static_cast<unsigned long long>(stats->share_bytes),
			static_cast<unsigned long long>(stats->share_files));
		const std::string error = append(directory_ / fs::u8path(fileNameFor(utc)), row);
		if(!error.empty()) {
			if(!warnedWrite_.exchange(true)) host_->warning("cannot write the history: " + error);
			return false;
		}
		warnedWrite_ = false;
		return true;
	}

	/** Add `row` to the file, with the header first if the file is new. Returns what went wrong, or nothing. */
	static std::string append(const fs::path& path, const char* row) {
		std::error_code ec;
		fs::create_directories(path.parent_path(), ec);
		if(ec) return "the folder cannot be made (" + ec.message() + ")";
		const bool fresh = !fs::exists(path, ec) || fs::file_size(path, ec) == 0;
		std::ofstream out(path, std::ios::binary | std::ios::app);
		if(!out) return "the file cannot be opened";
		if(fresh) out << kHeader;
		out << row;
		out.flush();
		return out.good() ? std::string() : std::string("the file cannot be written (is the disk full?)");
	}

	/** Delete the history files of months that are `keep` months or more behind this one. Only the plugin's own names. */
	void removeOldMonths(uint64_t utc, unsigned keep) {
		if(directory_.empty()) return;
		// First look, then delete: a folder is not changed while it is being read.
		std::vector<fs::path> old;
		{
			std::error_code ec;
			fs::directory_iterator it(directory_, fs::directory_options::skip_permission_denied, ec);
			if(ec) return;
			const int64_t current = monthOfTime(utc);
			for(const fs::directory_iterator end; it != end && old.size() < kMaxRemovalsPerRun; it.increment(ec)) {
				if(ec) break;
				std::error_code status_ec;
				const auto status = it->symlink_status(status_ec);
				if(status_ec || status.type() != fs::file_type::regular) continue;             // not a link, not a folder
				const int64_t month = monthOfName(it->path().filename().u8string());
				if(month >= 0 && month <= current - static_cast<int64_t>(keep)) old.push_back(it->path());
			}
		}
		for(const auto& path: old) {
			const std::string name = path.filename().u8string();
			std::error_code ec;
			if(fs::remove(path, ec) && !ec) host_->info("removed " + name + " (older than " + std::to_string(keep) + " months)");
			else host_->warning("cannot remove " + name + ": " + ec.message());
		}
	}

	// ---- /statslog (the interface thread) ------------------------------------------------------------------------

	void onCommand(const dcapi2_command_ctx& ctx) {
		const std::string what = dcx::to_lower(dcx::trim(dcapi2::view(ctx.args)));
		if(what == "file") {
			tell(ctx, directory_.empty() ? std::string("No data folder.") : "The history is in " + directory_.u8string() + " (one file for each month: stats-YYYY-MM.csv).");
			return;
		}
		if(what != "" && what != "show" && what != "share") {
			tell(ctx, "Usage: /statslog | /statslog share | /statslog file");
			return;
		}
		const auto stats = host_->stats();
		if(!stats) {
			tell(ctx, "The statistics are not available.");
			return;
		}
		if(what == "share") {
			// To others, and only because it was asked for, and only to the place the command was typed in.
			const std::string text = "Stats: " + line(*stats, false);
			dcapi2_status status = DCAPI2_E_STALE;
			if(ctx.user) status = host_->pm_send(ctx.user, text);
			else if(ctx.hub) status = host_->chat_send(ctx.hub, text);
			if(status != DCAPI2_OK) tell(ctx, std::string("Nothing was sent: ") + (ctx.hub || ctx.user ? dcapi2::status_name(status) : "type /statslog share in a chat window"));
			return;
		}
		tell(ctx, "Stats: " + line(*stats, true));
	}

	/** Say something to the user alone: in the chat window the command was typed in, if there is one. */
	void tell(const dcapi2_command_ctx& ctx, const std::string& text) {
		if(ctx.hub && host_->chat_local(ctx.hub, text) == DCAPI2_OK) return;
		host_->info(text);
	}

	dcapi2::Host* host_ = nullptr;
	fs::path directory_;
	dcx::Snapshot<Settings> settings_;

	// Dispatcher thread only.
	bool haveSample_ = false;
	uint64_t lastSampleMinute_ = 0, lastRetentionDay_ = 0;
	std::atomic<bool> warnedClock_ { false }, warnedStats_ { false }, warnedWrite_ { false };

	dcapi2::Subscription minute_, config_;
	dcapi2::Command command_;
};

} // namespace

DCAPI2_PLUGIN(StatsLogger, "{45e5b0f1-bdf3-4b87-a5bd-353a55b5d47f}", "Stats Logger", "1.0.0",
	DCAPI2_CAP_CORE_STATS | DCAPI2_CAP_CHAT_WRITE,
	0)

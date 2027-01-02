/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "Settings.h"
#include "HostBridge.h"
#include "LogPath.h"
#include "TextConv.h"
#include "TimestampFormat.h"

#include <cstdio>
#include <utility>

namespace protocol_analyzer {

namespace {

constexpr std::size_t MAX_FILTER_BYTES = 4096;
constexpr std::size_t MAX_REGEX_BYTES = 1024;
constexpr Range WINDOW_WIDTH { 640, 16384, 1180 };
constexpr Range WINDOW_HEIGHT { 420, 16384, 780 };
constexpr Range INSPECTOR_SHARE { 5, 90, 35 };
constexpr Range COLUMN_WIDTH { 20, 4000, 100 };

constexpr const char* FILTER_KEYS[] = {
	"filter_protocol", "filter_ip", "filter_port", "filter_peer", "filter_command", "filter_category"
};
static_assert(sizeof(FILTER_KEYS) / sizeof(FILTER_KEYS[0]) == FILTER_FIELDS, "every filter has a key");

// A stored filter says whether it is one, so that a peer called "all:" can be one too.
constexpr const char* FILTER_NONE = "all:";
constexpr const char* FILTER_VALUE = "value:";

int getNumber(const char* key, const Range& range) {
	return range.clamp(host::getInt(key, range.normal));
}

} // unnamed namespace

Settings::Settings(std::string folder) : dataDir(std::move(folder)), timestamp(DEFAULT_TIMESTAMP_FORMAT) { }

void Settings::load() {
	timestamp = normalizeTimestampFormat(host::getString("timestamp_format"));
	sensitive = host::getBool("disable_redaction", false);
	messages = getNumber("capture_queue_capacity", QUEUE_MESSAGES);
	memory = getNumber("capture_queue_memory_mib", QUEUE_MEMORY_MIB);
	clipboard = getNumber("clipboard_limit_mib", CLIPBOARD_MIB);
	logSetting = host::getString("log");

	darkMode.reset();
	// (The two values tell a setting that is off from one that is not there.)
	if(host::getBool("dark_mode", true) == host::getBool("dark_mode", false)) darkMode = host::getBool("dark_mode");
	follow = host::getBool("auto_scroll", true);
	onTop = host::getBool("keep_on_top", false);
	open = host::getBool("dialog", true);

	for(std::size_t i = 0; i < FILTER_FIELDS; ++i) {
		const auto stored = host::getString(FILTER_KEYS[i]);
		const std::string prefix = FILTER_VALUE;
		filters[i] = stored.compare(0, prefix.size(), prefix) == 0 ?
			sanitizeDisplayText(std::string_view(stored).substr(prefix.size()), MAX_FILTER_BYTES) : std::string();
	}
	expression = sanitizeDisplayText(host::getString("regex"), MAX_REGEX_BYTES);

	size.width = getNumber("window_width", WINDOW_WIDTH);
	size.height = getNumber("window_height", WINDOW_HEIGHT);
	size.maximized = host::getBool("window_maximized", false);
	share = getNumber("inspector_share", INSPECTOR_SHARE);
	colors.load();
}

void Settings::setTimestampFormat(const std::string& format) {
	timestamp = normalizeTimestampFormat(format);
	host::setString("timestamp_format", timestamp);
}

void Settings::setShowSensitive(bool show) {
	sensitive = show;
	host::setBool("disable_redaction", show);
}

void Settings::setQueueMessages(int count) {
	messages = QUEUE_MESSAGES.clamp(count);
	host::setInt("capture_queue_capacity", messages);
}

void Settings::setQueueMemoryMiB(int next) {
	memory = QUEUE_MEMORY_MIB.clamp(next);
	host::setInt("capture_queue_memory_mib", memory);
}

std::string Settings::logPath() const {
	return resolveLogPath(logSetting, dataDir).path;
}

std::string Settings::logProblem() const {
	return resolveLogPath(logSetting, dataDir).error;
}

std::string Settings::setLog(const std::string& path) {
	const auto checked = resolveLogPath(path, dataDir);
	if(!checked.ok) return checked.error;
	logSetting = path;
	host::setString("log", path);
	return std::string();
}

CaptureEngine::Settings Settings::capture() const {
	CaptureEngine::Settings result;
	result.timestampFormat = timestamp;
	result.redact = !sensitive;
	result.queueMessages = static_cast<std::size_t>(messages);
	result.queueBytes = static_cast<std::size_t>(memory) * 1024 * 1024;
	result.logPath = logPath();
	return result;
}

void Settings::setDark(std::optional<bool> on) {
	darkMode = on;
	if(on) host::setBool("dark_mode", *on);
	else host::removeValue("dark_mode");
}

void Settings::setFollowNewest(bool on) {
	follow = on;
	host::setBool("auto_scroll", on);
}

void Settings::setAlwaysOnTop(bool on) {
	onTop = on;
	host::setBool("keep_on_top", on);
}

void Settings::setClipboardMiB(int next) {
	clipboard = CLIPBOARD_MIB.clamp(next);
	host::setInt("clipboard_limit_mib", clipboard);
}

void Settings::setWindowOpen(bool isOpen) {
	open = isOpen;
	host::setBool("dialog", isOpen);
}

void Settings::setFilter(FilterField field, const std::string& value) {
	const auto index = static_cast<std::size_t>(field);
	filters[index] = value;
	host::setString(FILTER_KEYS[index], value.empty() ? std::string(FILTER_NONE) : FILTER_VALUE + value);
}

void Settings::setRegex(const std::string& pattern) {
	expression = pattern;
	host::setString("regex", pattern);
}

void Settings::setWindowSize(const WindowSize& next) {
	size.maximized = next.maximized;
	host::setBool("window_maximized", next.maximized);
	// (The size to go back to when it is no longer maximized stays.)
	if(next.maximized) return;
	size.width = WINDOW_WIDTH.clamp(next.width);
	size.height = WINDOW_HEIGHT.clamp(next.height);
	host::setInt("window_width", size.width);
	host::setInt("window_height", size.height);
}

void Settings::setInspectorShare(int percent) {
	share = INSPECTOR_SHARE.clamp(percent);
	host::setInt("inspector_share", share);
}

std::vector<Settings::Column> Settings::columns(int count) const {
	// "0:125,1:50,...": every column once, or the whole of it counts as not set.
	const auto stored = host::getString("columns");
	std::vector<Column> result;
	std::vector<bool> seen(static_cast<std::size_t>(count), false);
	const char* at = stored.c_str();
	while(*at) {
		Column column;
		int length = 0;
		if(std::sscanf(at, "%5d:%5d%n", &column.index, &column.width, &length) != 2 || length <= 0) return {};
		if(column.index < 0 || column.index >= count || seen[static_cast<std::size_t>(column.index)]) return {};
		seen[static_cast<std::size_t>(column.index)] = true;
		column.width = COLUMN_WIDTH.clamp(column.width);
		result.push_back(column);
		at += length;
		if(*at == ',') ++at;
		else if(*at) return {};
	}
	if(result.size() != static_cast<std::size_t>(count)) return {};
	return result;
}

void Settings::setColumns(const std::vector<Column>& next) {
	std::string text;
	for(const auto& column : next) {
		if(!text.empty()) text += ",";
		text += std::to_string(column.index) + ":" + std::to_string(COLUMN_WIDTH.clamp(column.width));
	}
	host::setString("columns", text);
}

} // namespace protocol_analyzer

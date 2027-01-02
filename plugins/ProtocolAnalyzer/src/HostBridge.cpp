/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "HostBridge.h"
#include "TextConv.h"

#include <mutex>
#include <optional>
#include <shared_mutex>

namespace protocol_analyzer::host {

namespace {

constexpr std::size_t MAX_LOG_LINE_BYTES = 4096;
constexpr std::size_t MAX_VALUE_BYTES = 64 * 1024;

// Held shared for the length of a call, and alone to attach and detach: when detach() returns, no call is under way.
std::shared_mutex access;
std::optional<dcapi2::Host> attached;

/** Call `use` with the host, when there is one. */
template<class Use> void withHost(Use use) noexcept {
	try {
		std::shared_lock<std::shared_mutex> lock(access);
		if(attached) use(*attached);
	} catch(...) {
		// (Out of memory. What was asked for does not happen.)
	}
}

} // unnamed namespace

void attach(const dcapi2::Host& host) {
	std::unique_lock<std::shared_mutex> lock(access);
	attached = host;
}

void detach() noexcept {
	std::unique_lock<std::shared_mutex> lock(access);
	attached.reset();
}

void log(int32_t level, const std::string& text) noexcept {
	withHost([&](const dcapi2::Host& host) { host.log(level, sanitizeDisplayText(text, MAX_LOG_LINE_BYTES)); });
}

std::string getString(const std::string& key, const std::string& fallback) {
	std::string result = fallback;
	withHost([&](const dcapi2::Host& host) {
		if(auto value = host.get_string(key)) result = std::move(*value);
	});
	return result;
}

int64_t getInt(const std::string& key, int64_t fallback) {
	int64_t result = fallback;
	withHost([&](const dcapi2::Host& host) { result = host.get_int(key).value_or(fallback); });
	return result;
}

bool getBool(const std::string& key, bool fallback) {
	bool result = fallback;
	withHost([&](const dcapi2::Host& host) { result = host.get_bool(key).value_or(fallback); });
	return result;
}

void setString(const std::string& key, const std::string& value) {
	if(value.size() > MAX_VALUE_BYTES) return;
	withHost([&](const dcapi2::Host& host) {
		if(host.get_string(key) != value) host.set_string(key, value);
	});
}

void setInt(const std::string& key, int64_t value) {
	withHost([&](const dcapi2::Host& host) {
		if(host.get_int(key) != value) host.set_int(key, value);
	});
}

void setBool(const std::string& key, bool value) {
	withHost([&](const dcapi2::Host& host) {
		if(host.get_bool(key) != value) host.set_bool(key, value);
	});
}

void removeValue(const std::string& key) {
	withHost([&](const dcapi2::Host& host) { host.remove(key); });
}

} // namespace protocol_analyzer::host

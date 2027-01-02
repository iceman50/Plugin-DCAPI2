/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_HOST_BRIDGE_H
#define PROTOCOL_ANALYZER_HOST_BRIDGE_H

#include <dcapi2.hpp>

#include <cstdint>
#include <string>

/**
 * The one place from which the rest of the plugin reaches the host, for its settings and for the log of the program.
 *
 * attach() is called when the plugin starts and detach() when it stops. After detach() every call does nothing and gives the
 * default, so that nothing calls into a session that is ending. Every function may be called from any thread.
 */
namespace protocol_analyzer::host {

void attach(const dcapi2::Host& host);
void detach() noexcept;

/** One line for the system log of the program: control characters are replaced, and a long line is cut. */
void log(int32_t level, const std::string& text) noexcept;
inline void logInfo(const std::string& text) noexcept { log(DCAPI2_LOG_INFO, text); }
inline void logWarning(const std::string& text) noexcept { log(DCAPI2_LOG_WARNING, text); }
inline void logError(const std::string& text) noexcept { log(DCAPI2_LOG_ERROR, text); }

/**
 * The values that the host keeps for the plugin. Reading never fails: a key that is not there, or that has a value of another type,
 * gives the fallback. Writing leaves a value alone that is stored already.
 *
 * Keys are 1 to 64 characters of a-z 0-9 _ . - (the rule of the host).
 */
std::string getString(const std::string& key, const std::string& fallback = std::string());
int64_t getInt(const std::string& key, int64_t fallback = 0);
bool getBool(const std::string& key, bool fallback = false);

void setString(const std::string& key, const std::string& value);
void setInt(const std::string& key, int64_t value);
void setBool(const std::string& key, bool value);
void removeValue(const std::string& key);

} // namespace protocol_analyzer::host

#endif

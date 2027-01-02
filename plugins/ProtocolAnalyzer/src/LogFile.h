/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_LOG_FILE_H
#define PROTOCOL_ANALYZER_LOG_FILE_H

#include <cstdint>
#include <string>
#include <string_view>

namespace protocol_analyzer {

constexpr uint64_t MAX_LOG_FILE_BYTES = 10 * 1024 * 1024;
constexpr unsigned LOG_BACKUPS = 3;

/** The end of a line in the log, as the other programs of the system expect it. */
#ifdef _WIN32
constexpr std::string_view LOG_LINE_END = "\r\n";
#else
constexpr std::string_view LOG_LINE_END = "\n";
#endif

/**
 * Append UTF-8 text to the log file. `path` comes from resolveLogPath(). Returns an empty string, or what went wrong.
 *
 * A file that would grow beyond MAX_LOG_FILE_BYTES becomes `path`.1 first, the one before that `path`.2, and so on up to LOG_BACKUPS.
 * Only an ordinary file is renamed or written to: a link, a folder or a device at the path is refused, also when it was put there
 * a moment ago. On Linux a new file can be read by its owner only, because the log has what the user sends and receives.
 */
std::string appendToLog(const std::string& path, std::string_view text);

/** A value as it is written to the log: on one line, and no control character of it reaches a terminal that shows the file. */
std::string escapeForLog(std::string_view value);

} // namespace protocol_analyzer

#endif

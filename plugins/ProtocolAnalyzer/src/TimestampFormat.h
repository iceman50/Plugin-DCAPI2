/*
* Copyright (C) 2022-2026 iceman50
*
* This program is free software; you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation; either version 2 of the License, or
* (at your option) any later version.
*
* This program is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
* GNU General Public License for more details.
*/

#ifndef PROTOCOL_ANALYZER_TIMESTAMP_FORMAT_H
#define PROTOCOL_ANALYZER_TIMESTAMP_FORMAT_H

#include <chrono>
#include <cstddef>
#include <string>

namespace protocol_analyzer {

constexpr const char* DEFAULT_TIMESTAMP_FORMAT = "[%Y-%m-%d %H:%M:%S]";
constexpr std::size_t MAX_TIMESTAMP_FORMAT_CODE_POINTS = 64;

/*
 * The timestamp column is formatted with strftime-style patterns typed by the
 * user. The Windows CRT does not report an unknown conversion specifier as an
 * error: the UCRT calls the invalid-parameter handler, which terminates the
 * host process. A pattern therefore has to be proven safe before it reaches
 * strftime, not tried and recovered from. The same patterns are allowed
 * everywhere, so that a setting means the same on every system.
 *
 * Supported: "%%", the conversions a d H I j m M p S U w W x X y Y z Z (and
 * the '#' flag in front of them), plus the shorthands %D %F %T %R %r %e %h,
 * which normalizeTimestampFormat() expands into those. A trailing '%', an
 * unknown conversion, or malformed UTF-8 is unsupported.
 */
bool hasSupportedTimestampSpecifiers(const std::string& utf8Format);

/*
 * Returns a pattern that is safe to hand to strftime: the input limited to
 * MAX_TIMESTAMP_FORMAT_CODE_POINTS characters with the shorthands expanded, or
 * DEFAULT_TIMESTAMP_FORMAT when the input is empty, is not valid UTF-8, or
 * uses an unsupported specifier.
 */
std::string normalizeTimestampFormat(const std::string& utf8Format);

/*
 * The local time of `moment` as UTF-8, by a pattern from
 * normalizeTimestampFormat(). Never empty, and free of control characters.
 */
std::string formatTimestamp(std::chrono::system_clock::time_point moment,
	const std::string& normalizedFormat);

} // namespace protocol_analyzer

#endif

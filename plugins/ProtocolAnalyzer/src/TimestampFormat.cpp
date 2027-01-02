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

#include "TimestampFormat.h"
#include "TextConv.h"

#include <array>
#include <ctime>
#include <string_view>

namespace protocol_analyzer {
namespace {

using std::string;
using std::string_view;

/*
 * On Windows the plugin can be built against msvcrt.dll (MinGW default) or the
 * UCRT (MSVC). Their strftime implementations differ: msvcrt implements the C89
 * conversions only, while the UCRT adds most of C99. Only the conversions both
 * implement are passed on; the C99 shorthands users commonly type are
 * expanded here into those, and everything else is refused.
 */
constexpr string_view DIRECT_CONVERSIONS = "aAbBcdHIjmMpSUwWxXyYzZ";

struct Shorthand {
	char conversion;
	string_view expansion;
};

constexpr std::array<Shorthand, 7> SHORTHANDS {{
	{ 'D', "%m/%d/%y" }, { 'F', "%Y-%m-%d" }, { 'T', "%H:%M:%S" },
	{ 'R', "%H:%M" }, { 'r', "%I:%M:%S %p" }, { 'e', "%#d" }, { 'h', "%b" }
}};

bool isContinuationByte(char ch) noexcept {
	return (static_cast<unsigned char>(ch) & 0xc0U) == 0x80U;
}

// Length of the well-formed UTF-8 sequence at `index`, or 0.
std::size_t utf8Length(string_view value, std::size_t index) noexcept {
	const auto first = static_cast<unsigned char>(value[index]);
	if(first < 0x80U) {
		return 1;
	}
	std::size_t length = 0;
	if(first >= 0xc2U && first <= 0xdfU) length = 2;
	else if(first >= 0xe0U && first <= 0xefU) length = 3;
	else if(first >= 0xf0U && first <= 0xf4U) length = 4;
	else return 0;
	if(index + length > value.size()) {
		return 0;
	}
	for(std::size_t offset = 1; offset < length; ++offset) {
		if(!isContinuationByte(value[index + offset])) {
			return 0;
		}
	}
	const auto second = static_cast<unsigned char>(value[index + 1]);
	if((first == 0xe0U && second < 0xa0U) || (first == 0xedU && second > 0x9fU) ||
		(first == 0xf0U && second < 0x90U) || (first == 0xf4U && second > 0x8fU))
	{
		return 0;
	}
	return length;
}

bool isDirect(char ch) noexcept {
	return DIRECT_CONVERSIONS.find(ch) != string_view::npos;
}

const Shorthand* findShorthand(char ch) noexcept {
	for(const auto& shorthand : SHORTHANDS) {
		if(shorthand.conversion == ch) {
			return &shorthand;
		}
	}
	return nullptr;
}

/*
 * Walks the pattern once. When `output` is not null the validated pattern is
 * rebuilt into it with the shorthands expanded. Returns false at the first
 * problem.
 */
bool scan(string_view format, string* output) {
	for(std::size_t i = 0; i < format.size();) {
		const auto length = utf8Length(format, i);
		if(length == 0) {
			return false;
		}
		if(format[i] != '%') {
			if(output) {
				output->append(format.substr(i, length));
			}
			i += length;
			continue;
		}

		if(i + 1 >= format.size()) {
			return false; // trailing '%'
		}
		const char first = format[i + 1];
		if(first == '%') {
			if(output) {
				output->append("%%");
			}
			i += 2;
		} else if(first == '#') {
			// The '#' flag (no leading zeros) is defined for the direct
			// conversions only.
			if(i + 2 >= format.size() || !isDirect(format[i + 2])) {
				return false;
			}
			if(output) {
				output->append(format.substr(i, 3));
			}
			i += 3;
		} else if(isDirect(first)) {
			if(output) {
				output->append(format.substr(i, 2));
			}
			i += 2;
		} else if(const auto shorthand = findShorthand(first)) {
			if(output) {
				output->append(shorthand->expansion);
			}
			i += 2;
		} else {
			return false;
		}
	}
	return true;
}

constexpr std::size_t MAX_TIMESTAMP_CHARACTERS = 512;

// One try with one pattern: empty when it gives nothing.
string formatOnce(const std::tm& local, const string& format) {
#ifdef _WIN32
	// (In wide characters, because the names of months, days and time zones are
	// in the character set of the system otherwise.)
	const auto wideFormat = utf8ToWide(format);
	std::array<wchar_t, MAX_TIMESTAMP_CHARACTERS> buffer {};
	const auto length = std::wcsftime(buffer.data(), buffer.size(), wideFormat.c_str(), &local);
	return wideToUtf8(std::wstring_view(buffer.data(), length));
#else
	// "%#d", without leading zeros, is "%-d" here.
	string native = format;
	for(std::size_t i = 0; i + 1 < native.size(); ++i) {
		if(native[i] == '%') {
			++i;
			if(native[i] == '#') {
				native[i] = '-';
			}
		}
	}
	std::array<char, MAX_TIMESTAMP_CHARACTERS> buffer {};
	const auto length = std::strftime(buffer.data(), buffer.size(), native.c_str(), &local);
	return string(buffer.data(), length);
#endif
}

} // namespace

bool hasSupportedTimestampSpecifiers(const string& utf8Format) {
	return scan(utf8Format, nullptr);
}

string normalizeTimestampFormat(const string& utf8Format) {
	if(utf8Format.empty()) {
		return DEFAULT_TIMESTAMP_FORMAT;
	}

	// Limit by characters, never splitting a UTF-8 sequence.
	std::size_t end = 0;
	std::size_t characters = 0;
	while(end < utf8Format.size() && characters < MAX_TIMESTAMP_FORMAT_CODE_POINTS) {
		const auto length = utf8Length(utf8Format, end);
		if(length == 0) {
			return DEFAULT_TIMESTAMP_FORMAT;
		}
		end += length;
		++characters;
	}

	// Cutting the pattern can strand a '%' or a flag at its end; scan() treats
	// that like any other malformed specifier.
	const string limited = utf8Format.substr(0, end);
	string normalized;
	normalized.reserve(limited.size() + 16);
	if(!scan(limited, &normalized)) {
		return DEFAULT_TIMESTAMP_FORMAT;
	}
	return normalized;
}

string formatTimestamp(std::chrono::system_clock::time_point moment,
	const string& normalizedFormat)
{
	const auto time = std::chrono::system_clock::to_time_t(moment);
	std::tm local {};
#ifdef _WIN32
	const bool known = localtime_s(&local, &time) == 0;
#else
	const bool known = localtime_r(&time, &local) != nullptr;
#endif
	string text;
	if(known) {
		text = formatOnce(local, normalizedFormat);
		if(text.empty()) {
			text = formatOnce(local, DEFAULT_TIMESTAMP_FORMAT);
		}
		text = sanitizeDisplayText(text, MAX_TIMESTAMP_CHARACTERS);
	}
	return text.empty() ? string("[time unavailable]") : text;
}

} // namespace protocol_analyzer

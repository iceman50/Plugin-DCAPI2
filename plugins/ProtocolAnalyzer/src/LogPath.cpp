/*
 * Copyright (C) 2026 iceman50
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "LogPath.h"

#include "TextConv.h"

#include <cstddef>
#include <utility>
#include <vector>

namespace protocol_analyzer {

namespace {

constexpr std::size_t MAX_WINDOWS_PATH_BYTES = 240;
constexpr std::size_t MAX_POSIX_PATH_BYTES = 1024;
constexpr std::size_t MAX_POSIX_NAME_BYTES = 255;

LogPathResult refuse(const char* message) {
	LogPathResult result;
	result.ok = false;
	result.error = message;
	return result;
}

char asciiUpper(char ch) noexcept {
	return ch >= 'a' && ch <= 'z' ? static_cast<char>(ch - 'a' + 'A') : ch;
}

bool equalsAsciiNoCase(std::string_view value, std::string_view upperName) noexcept {
	if(value.size() != upperName.size()) {
		return false;
	}
	for(std::size_t i = 0; i < value.size(); ++i) {
		if(asciiUpper(value[i]) != upperName[i]) {
			return false;
		}
	}
	return true;
}

bool isDriveLetter(char ch) noexcept {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}

// Windows ignores the extension and trailing spaces when it decides that a name
// is a device: "con.txt", "NUL.log" and "COM1 .x" all name devices.
bool isReservedDeviceName(std::string_view component) {
	auto stem = component.substr(0, component.find('.'));
	while(!stem.empty() && stem.back() == ' ') {
		stem.remove_suffix(1);
	}
	if(equalsAsciiNoCase(stem, "CON") || equalsAsciiNoCase(stem, "PRN") ||
		equalsAsciiNoCase(stem, "AUX") || equalsAsciiNoCase(stem, "NUL") ||
		equalsAsciiNoCase(stem, "CONIN$") || equalsAsciiNoCase(stem, "CONOUT$") ||
		equalsAsciiNoCase(stem, "CLOCK$"))
	{
		return true;
	}
	if(stem.size() >= 4) {
		const auto prefix = stem.substr(0, 3);
		if(equalsAsciiNoCase(prefix, "COM") || equalsAsciiNoCase(prefix, "LPT")) {
			const auto rest = stem.substr(3);
			if(rest.size() == 1 && rest[0] >= '0' && rest[0] <= '9') {
				return true;
			}
			// COM¹ COM² COM³ (and the LPT forms), which Windows also reserves.
			if(rest == "\xC2\xB9" || rest == "\xC2\xB2" || rest == "\xC2\xB3") {
				return true;
			}
		}
	}
	return false;
}

// The components of a path. Returns false for an empty one (two separators in
// a row, a leading or trailing separator).
bool splitComponents(std::string_view path, char separator,
	std::vector<std::string_view>& out)
{
	std::size_t start = 0;
	while(true) {
		const auto end = path.find(separator, start);
		const auto component = path.substr(start,
			end == std::string_view::npos ? std::string_view::npos : end - start);
		if(component.empty()) {
			return false;
		}
		out.push_back(component);
		if(end == std::string_view::npos) {
			return true;
		}
		start = end + 1;
	}
}

constexpr const char* NO_DOTS = "The log path may not contain \".\" or \"..\".";
constexpr const char* NOT_UTF8 = "The log path is not valid UTF-8.";
constexpr const char* CONTROL_CHARACTER = "The log path contains a control character.";
constexpr const char* EMPTY_COMPONENT =
	"The log path is empty, ends in a separator, or has two separators in a row.";

const char* checkWindowsComponents(const std::vector<std::string_view>& components) {
	for(const auto component : components) {
		if(component == "." || component == "..") {
			return NO_DOTS;
		}
		if(component.back() == '.' || component.back() == ' ') {
			return "A log path name may not end with a dot or a space.";
		}
		if(isReservedDeviceName(component)) {
			return "The log path names a Windows device (CON, NUL, COM1, ...), not a file.";
		}
	}
	return nullptr;
}

} // namespace

LogPathResult resolveLogPath(std::string_view configured, std::string_view dataDir) {
#ifdef _WIN32
	return resolveWindowsLogPath(configured, dataDir);
#else
	return resolvePosixLogPath(configured, dataDir);
#endif
}

LogPathResult resolveWindowsLogPath(std::string_view configured, std::string_view dataDir) {
	LogPathResult result;
	if(configured.empty()) {
		return result;
	}
	if(configured.size() > MAX_WINDOWS_PATH_BYTES) {
		return refuse("The log path is longer than 240 bytes.");
	}
	for(const char raw : configured) {
		const auto ch = static_cast<unsigned char>(raw);
		if(ch < 0x20 || ch == 0x7f) {
			return refuse(CONTROL_CHARACTER);
		}
		if(raw == '<' || raw == '>' || raw == '"' || raw == '|' || raw == '?' || raw == '*') {
			return refuse("The log path contains a character Windows does not allow in file names.");
		}
	}
	if(!isValidUtf8(configured)) {
		return refuse(NOT_UTF8);
	}

	std::string path(configured);
	for(auto& ch : path) {
		if(ch == '/') {
			ch = '\\';
		}
	}

	if(path.size() >= 2 && path[0] == '\\' && path[1] == '\\') {
		return refuse("Network (UNC), device and extended-length paths are not allowed; "
			"use a local drive path or a plain file name.");
	}
	if(path[0] == '\\') {
		return refuse("Start the log path with a drive letter (D:\\...), or use a plain file name.");
	}

	std::string_view rest = path;
	std::string prefix;
	if(path.size() >= 2 && path[1] == ':') {
		if(!isDriveLetter(path[0]) || path.size() < 3 || path[2] != '\\') {
			return refuse("A drive-relative log path (D:file) is not allowed; use D:\\folder\\file.");
		}
		prefix = path.substr(0, 3);
		rest = std::string_view(path).substr(3);
	} else {
		// Everything else is relative to the plugin's own data folder.
		std::string base(dataDir);
		for(auto& ch : base) {
			if(ch == '/') {
				ch = '\\';
			}
		}
		if(base.size() < 3 || !isDriveLetter(base[0]) || base[1] != ':' || base[2] != '\\') {
			return refuse("This host reports no usable data folder; give the log path as D:\\folder\\file.");
		}
		if(base.back() != '\\') {
			base.push_back('\\');
		}
		prefix = base;
	}
	if(rest.find(':') != std::string_view::npos) {
		return refuse("The log path may not contain \":\" (alternate data streams and devices).");
	}

	std::vector<std::string_view> components;
	if(!splitComponents(rest, '\\', components)) {
		return refuse(EMPTY_COMPONENT);
	}
	if(const auto problem = checkWindowsComponents(components)) {
		return refuse(problem);
	}
	result.path = prefix + std::string(rest);
	return result;
}

LogPathResult resolvePosixLogPath(std::string_view configured, std::string_view dataDir) {
	LogPathResult result;
	if(configured.empty()) {
		return result;
	}
	for(const char raw : configured) {
		const auto ch = static_cast<unsigned char>(raw);
		if(ch < 0x20 || ch == 0x7f) {
			return refuse(CONTROL_CHARACTER);
		}
	}
	if(!isValidUtf8(configured)) {
		return refuse(NOT_UTF8);
	}
	if(configured == "~" || configured.substr(0, 2) == "~/") {
		return refuse("Write the log path in full: \"~\" is not your home folder here.");
	}

	const bool absolute = configured.front() == '/';
	std::string prefix = "/";
	if(!absolute) {
		// Everything else is relative to the plugin's own data folder.
		if(dataDir.empty() || dataDir.front() != '/') {
			return refuse("This host reports no usable data folder; give the log path as /folder/file.");
		}
		prefix = std::string(dataDir);
		if(prefix.back() != '/') {
			prefix.push_back('/');
		}
	}
	const auto rest = absolute ? configured.substr(1) : configured;
	std::vector<std::string_view> components;
	if(!splitComponents(rest, '/', components)) {
		return refuse(EMPTY_COMPONENT);
	}
	for(const auto component : components) {
		if(component == "." || component == "..") {
			return refuse(NO_DOTS);
		}
		if(component.size() > MAX_POSIX_NAME_BYTES) {
			return refuse("A name in the log path is longer than 255 bytes.");
		}
	}
	if(absolute && (components.front() == "dev" || components.front() == "proc" ||
		components.front() == "sys"))
	{
		return refuse("The log path names a device or a file of the kernel (/dev, /proc, /sys), "
			"not a file.");
	}
	prefix.append(rest);
	if(prefix.size() > MAX_POSIX_PATH_BYTES) {
		return refuse("The log path is longer than 1024 bytes.");
	}
	result.path = std::move(prefix);
	return result;
}

} // namespace protocol_analyzer

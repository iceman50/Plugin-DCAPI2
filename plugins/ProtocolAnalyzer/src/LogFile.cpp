/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "LogFile.h"
#include "TextConv.h"

#include <algorithm>
#include <limits>

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#endif

namespace protocol_analyzer {

namespace {

constexpr const char* NOT_A_FILE = "The log path is a folder, a link or a device, not a file.";

#ifdef _WIN32

using SystemError = DWORD;
constexpr DWORD SPECIAL_FILE = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE;

std::string describe(SystemError error) {
	wchar_t* buffer = nullptr;
	const auto length = ::FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
		nullptr, error, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
	auto text = length && buffer ? wideToUtf8(std::wstring_view(buffer, length)) : "error " + std::to_string(error);
	if(buffer) ::LocalFree(buffer);
	while(!text.empty() && (text.back() == '\r' || text.back() == '\n' || text.back() == ' ')) text.pop_back();
	return text;
}

bool isMissing(SystemError error) noexcept { return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND; }

/** The size of the ordinary file at the path: 0 when there is none yet. */
std::string inspect(const std::string& path, uint64_t& size) {
	size = 0;
	WIN32_FILE_ATTRIBUTE_DATA attributes {};
	if(!::GetFileAttributesExW(utf8ToWide(path).c_str(), GetFileExInfoStandard, &attributes)) {
		const auto error = ::GetLastError();
		return isMissing(error) ? std::string() : "Unable to inspect the log file: " + describe(error);
	}
	if(attributes.dwFileAttributes & SPECIAL_FILE) return NOT_A_FILE;
	size = (static_cast<uint64_t>(attributes.nFileSizeHigh) << 32) | attributes.nFileSizeLow;
	return std::string();
}

/** Returns 0, or the error. */
SystemError rename(const std::string& from, const std::string& to) {
	return ::MoveFileExW(utf8ToWide(from).c_str(), utf8ToWide(to).c_str(), MOVEFILE_REPLACE_EXISTING) ? 0 : ::GetLastError();
}

std::string write(const std::string& path, std::string_view text) {
	// (It opens a link itself, never what the link points to.)
	const HANDLE file = ::CreateFileW(utf8ToWide(path).c_str(), FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
		FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS,
		FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
	if(file == INVALID_HANDLE_VALUE) return "Unable to open the log file: " + describe(::GetLastError());
	struct Closer { HANDLE handle; ~Closer() { ::CloseHandle(handle); } } closer { file };

	BY_HANDLE_FILE_INFORMATION information {};
	if(::GetFileType(file) != FILE_TYPE_DISK || !::GetFileInformationByHandle(file, &information) ||
		(information.dwFileAttributes & SPECIAL_FILE))
	{
		return NOT_A_FILE;
	}
	const auto put = [file](std::string_view data) {
		while(!data.empty()) {
			const auto part = static_cast<DWORD>((std::min<std::size_t>)(data.size(), 1 << 30));
			DWORD written = 0;
			if(!::WriteFile(file, data.data(), part, &written, nullptr) || written == 0) return false;
			data.remove_prefix(written);
		}
		return true;
	};
	// A new file says that it is UTF-8: without that, some programs take it for the character set of the system.
	const bool isNew = information.nFileSizeHigh == 0 && information.nFileSizeLow == 0;
	if((isNew && !put("\xEF\xBB\xBF")) || !put(text)) return "Unable to write the log file: " + describe(::GetLastError());
	return std::string();
}

#else

using SystemError = int;

std::string describe(SystemError error) { return std::system_category().message(error); }

bool isMissing(SystemError error) noexcept { return error == ENOENT; }

std::string inspect(const std::string& path, uint64_t& size) {
	size = 0;
	struct stat status {};
	if(::lstat(path.c_str(), &status) != 0) {
		const auto error = errno;
		return isMissing(error) ? std::string() : "Unable to inspect the log file: " + describe(error);
	}
	if(!S_ISREG(status.st_mode)) return NOT_A_FILE;
	size = static_cast<uint64_t>(status.st_size);
	return std::string();
}

SystemError rename(const std::string& from, const std::string& to) {
	return std::rename(from.c_str(), to.c_str()) == 0 ? 0 : errno;
}

std::string write(const std::string& path, std::string_view text) {
	// Never through a link; and a pipe that nobody reads must not hold the thread (O_NONBLOCK changes nothing for a file).
	const int file = ::open(path.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY, 0600);
	if(file < 0) {
		const auto error = errno;
		return error == ELOOP || error == EISDIR || error == ENXIO ? NOT_A_FILE : "Unable to open the log file: " + describe(error);
	}
	struct Closer { int file; ~Closer() { ::close(file); } } closer { file };

	struct stat status {};
	if(::fstat(file, &status) != 0 || !S_ISREG(status.st_mode)) return NOT_A_FILE;
	while(!text.empty()) {
		const auto written = ::write(file, text.data(), text.size());
		if(written < 0 && errno == EINTR) continue;
		if(written <= 0) return "Unable to write the log file: " + describe(written < 0 ? errno : EIO);
		text.remove_prefix(static_cast<std::size_t>(written));
	}
	return std::string();
}

#endif

std::string rotate(const std::string& path) {
	for(unsigned i = LOG_BACKUPS; i > 0; --i) {
		const auto from = i == 1 ? path : path + "." + std::to_string(i - 1);
		const auto error = rename(from, path + "." + std::to_string(i));
		if(error && !isMissing(error)) return "Unable to rotate the log file: " + describe(error);
	}
	return std::string();
}

} // unnamed namespace

std::string appendToLog(const std::string& path, std::string_view text) {
	if(path.empty() || text.empty()) return std::string();
	uint64_t size = 0;
	if(auto problem = inspect(path, size); !problem.empty()) return problem;
	if(size > 0 && (text.size() > MAX_LOG_FILE_BYTES || size > MAX_LOG_FILE_BYTES - text.size())) {
		if(auto problem = rotate(path); !problem.empty()) return problem;
	}
	return write(path, text);
}

std::string escapeForLog(std::string_view value) {
	static const char hex[] = "0123456789ABCDEF";
	std::string result;
	result.reserve(value.size() + 8);
	for(const char c : value) {
		const auto byte = static_cast<unsigned char>(c);
		switch(c) {
		case '\r': result += "\\r"; break;
		case '\n': result += "\\n"; break;
		case '\t': result += "\\t"; break;
		default:
			if(byte < 0x20 || byte == 0x7f) {
				result += "\\x";
				result += hex[byte >> 4];
				result += hex[byte & 0x0f];
			} else {
				result.push_back(c);
			}
			break;
		}
	}
	return result;
}

} // namespace protocol_analyzer

/*
 * Copyright (C) 2026 iceman50
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "TextConv.h"

#include <algorithm>
#include <cstdint>
#include <limits>

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <iconv.h>
#endif

namespace protocol_analyzer {

namespace {

constexpr std::string_view REPLACEMENT = "\xEF\xBF\xBD";

char asciiLower(char c) noexcept {
	return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

// Folds case and drops the separators, so "Windows-1252", "windows_1252"
// and "CP1252" are all comparable with a plain string compare.
std::string canonicalCharset(std::string_view label) {
	std::string canonical;
	for(const char c : label) {
		if(c == '-' || c == '_' || c == ' ') {
			continue;
		}
		canonical.push_back(asciiLower(c));
		if(canonical.size() > 32) {
			break;
		}
	}
	return canonical;
}

struct CharsetEntry {
	// In canonical form (lower case, no '-', '_' or ' ').
	const char* label;
	// The code page of Windows, and the name iconv knows the same charset by.
	unsigned codePage;
	const char* name;
};

constexpr CharsetEntry CHARSETS[] = {
	{ "windows1250", 1250, "CP1250" }, { "cp1250", 1250, "CP1250" },
	{ "windows1251", 1251, "CP1251" }, { "cp1251", 1251, "CP1251" },
	{ "windows1252", 1252, "CP1252" }, { "cp1252", 1252, "CP1252" },
	{ "windows1253", 1253, "CP1253" }, { "cp1253", 1253, "CP1253" },
	{ "windows1254", 1254, "CP1254" }, { "cp1254", 1254, "CP1254" },
	{ "windows1255", 1255, "CP1255" }, { "cp1255", 1255, "CP1255" },
	{ "windows1256", 1256, "CP1256" }, { "cp1256", 1256, "CP1256" },
	{ "windows1257", 1257, "CP1257" }, { "cp1257", 1257, "CP1257" },
	{ "windows1258", 1258, "CP1258" }, { "cp1258", 1258, "CP1258" },
	{ "iso88591", 28591, "ISO-8859-1" }, { "latin1", 28591, "ISO-8859-1" },
	{ "l1", 28591, "ISO-8859-1" },
	{ "iso88592", 28592, "ISO-8859-2" }, { "latin2", 28592, "ISO-8859-2" },
	{ "iso88593", 28593, "ISO-8859-3" }, { "latin3", 28593, "ISO-8859-3" },
	{ "iso88594", 28594, "ISO-8859-4" }, { "latin4", 28594, "ISO-8859-4" },
	{ "iso88595", 28595, "ISO-8859-5" }, { "cyrillic", 28595, "ISO-8859-5" },
	{ "iso88596", 28596, "ISO-8859-6" }, { "arabic", 28596, "ISO-8859-6" },
	{ "iso88597", 28597, "ISO-8859-7" }, { "greek", 28597, "ISO-8859-7" },
	{ "iso88598", 28598, "ISO-8859-8" }, { "hebrew", 28598, "ISO-8859-8" },
	{ "iso88599", 28599, "ISO-8859-9" }, { "latin5", 28599, "ISO-8859-9" },
	{ "iso885913", 28603, "ISO-8859-13" }, { "latin7", 28603, "ISO-8859-13" },
	{ "iso885915", 28605, "ISO-8859-15" }, { "latin9", 28605, "ISO-8859-15" },
	{ "koi8r", 20866, "KOI8-R" }, { "koi8u", 21866, "KOI8-U" },
	{ "cp437", 437, "CP437" }, { "ibm437", 437, "CP437" },
	{ "cp720", 720, "CP720" }, { "cp737", 737, "CP737" }, { "cp775", 775, "CP775" },
	{ "cp850", 850, "CP850" }, { "ibm850", 850, "CP850" },
	{ "cp852", 852, "CP852" }, { "cp855", 855, "CP855" },
	{ "cp857", 857, "CP857" }, { "cp858", 858, "CP858" }, { "cp862", 862, "CP862" },
	{ "cp866", 866, "CP866" }, { "ibm866", 866, "CP866" },
	{ "gbk", 936, "GBK" }, { "gb2312", 936, "GBK" }, { "cp936", 936, "GBK" },
	{ "gb18030", 54936, "GB18030" },
	{ "big5", 950, "BIG5" }, { "cp950", 950, "BIG5" },
	{ "shiftjis", 932, "CP932" }, { "sjis", 932, "CP932" },
	{ "cp932", 932, "CP932" }, { "eucjp", 20932, "EUC-JP" },
	{ "euckr", 949, "UHC" }, { "cp949", 949, "UHC" },
	{ "tis620", 874, "TIS-620" }, { "windows874", 874, "TIS-620" },
	{ "cp874", 874, "TIS-620" },
	{ "usascii", 20127, "ASCII" }, { "ascii", 20127, "ASCII" }, { "ansix3.41968", 20127, "ASCII" },
	{ "macintosh", 10000, "MACINTOSH" }, { "macroman", 10000, "MACINTOSH" }
};

/*
 * The code page in a name of the kind that Windows and the settings of a program
 * have: "1251", "1251 (ANSI - Cyrillic)", or a locale ("English_England.1252").
 * 0 when it is none.
 */
unsigned codePageOf(std::string_view label) noexcept {
	if(label.empty()) {
		return 0;
	}
	auto digits = label.substr(0, label.find(' '));
	if(digits.empty() || digits.front() < '0' || digits.front() > '9') {
		const auto dot = label.rfind('.');
		if(dot == std::string_view::npos) {
			return 0;
		}
		digits = label.substr(dot + 1);
	}
	if(digits.empty() || digits.size() > 5) {
		return 0;
	}
	unsigned page = 0;
	for(const char c : digits) {
		if(c < '0' || c > '9') {
			return 0;
		}
		page = page * 10 + static_cast<unsigned>(c - '0');
	}
	// The numbers that MultiByteToWideChar does not know, by those of the same text.
	switch(page) {
	case 51932: return 20932;
	case 51936: return 936;
	case 51949: return 949;
	default: return page;
	}
}

constexpr unsigned UTF8_CODE_PAGE = 65001;

bool isUtf8Label(std::string_view label) {
	const auto dot = label.rfind('.');
	// (A locale can end in it: "en_US.UTF-8".)
	return canonicalCharset(label) == "utf8" || codePageOf(label) == UTF8_CODE_PAGE ||
		(dot != std::string_view::npos && canonicalCharset(label.substr(dot + 1)) == "utf8");
}

const CharsetEntry* findEntry(std::string_view label) noexcept {
	try {
		const auto canonical = canonicalCharset(label);
		for(const auto& entry : CHARSETS) {
			if(canonical == entry.label) {
				return &entry;
			}
		}
		if(const auto page = codePageOf(label)) {
			for(const auto& entry : CHARSETS) {
				if(page == entry.codePage) {
					return &entry;
				}
			}
		}
	} catch(...) {
	}
	return nullptr;
}

// One character for every byte: nothing is lost, whatever the bytes are.
std::string latin1ToUtf8(std::string_view bytes) {
	std::string result;
	result.reserve(bytes.size() + bytes.size() / 8);
	for(const char c : bytes) {
		const auto byte = static_cast<unsigned char>(c);
		if(byte < 0x80) {
			result.push_back(c);
		} else {
			result.push_back(static_cast<char>(0xC0 | (byte >> 6)));
			result.push_back(static_cast<char>(0x80 | (byte & 0x3F)));
		}
	}
	return result;
}

// Length of the well-formed UTF-8 sequence at the start of `text` (1-4) and its
// code point, or 0 if the bytes there are not a well-formed, shortest-form,
// non-surrogate sequence.
std::size_t decodeUtf8(std::string_view text, std::uint32_t& codePoint) noexcept {
	if(text.empty()) {
		return 0;
	}
	const auto byte = [&text](std::size_t i) {
		return static_cast<std::uint32_t>(static_cast<unsigned char>(text[i]));
	};
	const auto lead = byte(0);
	if(lead < 0x80) {
		codePoint = lead;
		return 1;
	}
	std::size_t length = 0;
	std::uint32_t minimum = 0;
	if(lead >= 0xC2 && lead <= 0xDF) {
		length = 2;
		codePoint = lead & 0x1F;
		minimum = 0x80;
	} else if(lead >= 0xE0 && lead <= 0xEF) {
		length = 3;
		codePoint = lead & 0x0F;
		minimum = 0x800;
	} else if(lead >= 0xF0 && lead <= 0xF4) {
		length = 4;
		codePoint = lead & 0x07;
		minimum = 0x10000;
	} else {
		return 0;
	}
	if(text.size() < length) {
		return 0;
	}
	for(std::size_t i = 1; i < length; ++i) {
		if((byte(i) & 0xC0) != 0x80) {
			return 0;
		}
		codePoint = (codePoint << 6) | (byte(i) & 0x3F);
	}
	if(codePoint < minimum || codePoint > 0x10FFFF ||
		(codePoint >= 0xD800 && codePoint <= 0xDFFF))
	{
		return 0;
	}
	return length;
}

bool isDisplayHazard(std::uint32_t c) noexcept {
	return c < 0x20 || (c >= 0x7F && c <= 0x9F) ||
		c == 0x061C || c == 0x200E || c == 0x200F || c == 0x2028 || c == 0x2029 ||
		(c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069);
}

#ifdef _WIN32

bool fitsWin32Length(std::size_t size) noexcept {
	return size <= static_cast<std::size_t>((std::numeric_limits<int>::max)());
}

std::wstring toWide(UINT codePage, std::string_view bytes) {
	if(bytes.empty() || !fitsWin32Length(bytes.size())) {
		return std::wstring();
	}
	// MB_ERR_INVALID_CHARS is deliberately not set: a legacy code page that
	// leaves a byte undefined must still show the rest of the line.
	const auto length = ::MultiByteToWideChar(codePage, 0, bytes.data(),
		static_cast<int>(bytes.size()), nullptr, 0);
	if(length <= 0) {
		return std::wstring();
	}
	std::wstring wide(static_cast<std::size_t>(length), L'\0');
	const auto written = ::MultiByteToWideChar(codePage, 0, bytes.data(),
		static_cast<int>(bytes.size()), wide.data(), length);
	wide.resize(written > 0 ? static_cast<std::size_t>(written) : 0);
	return wide;
}

std::string convertLegacy(std::string_view bytes, const CharsetEntry& charset) {
	return wideToUtf8(toWide(charset.codePage, bytes));
}

#else

/*
 * The converter of the last charset. A hub sends thousands of lines in the same
 * one, and opening a converter loads a library. One thread converts (the
 * dispatcher's), and any other gets one of its own.
 */
class Converter {
public:
	Converter() = default;
	Converter(const Converter&) = delete;
	Converter& operator=(const Converter&) = delete;
	~Converter() { close(); }

	bool open(const char* name) {
		if(handle != invalid() && name == openName) {
			iconv(handle, nullptr, nullptr, nullptr, nullptr);
			return true;
		}
		close();
		handle = iconv_open("UTF-8", name);
		openName = name;
		return handle != invalid();
	}

	std::string convert(std::string_view bytes) {
		std::string result;
		result.reserve(bytes.size() + bytes.size() / 2 + 16);
		auto* input = const_cast<char*>(bytes.data());
		std::size_t left = bytes.size();
		while(left > 0) {
			if(step(&input, &left, result)) {
				continue;
			}
			// A byte that means nothing here, or the start of a character whose
			// end is missing: show that it was there, and go on with the next.
			finish(result);
			result.append(REPLACEMENT);
			++input;
			--left;
		}
		finish(result);
		return result;
	}

private:
	// One call of iconv, whose output goes to the end of `result`. Returns false
	// at a byte that cannot be converted.
	bool step(char** input, std::size_t* left, std::string& result) {
		char buffer[4096];
		char* output = buffer;
		std::size_t room = sizeof(buffer);
		const auto converted = iconv(handle, input, left, &output, &room);
		const auto problem = errno;
		result.append(buffer, sizeof(buffer) - room);
		return converted != static_cast<std::size_t>(-1) || problem == E2BIG;
	}

	// Some converters keep the last letter back, because an accent can follow it
	// (Windows-1258). This gets it, and makes the converter as new.
	void finish(std::string& result) { step(nullptr, nullptr, result); }

	static iconv_t invalid() noexcept { return reinterpret_cast<iconv_t>(-1); }
	void close() noexcept {
		if(handle != invalid()) {
			iconv_close(handle);
			handle = invalid();
		}
	}

	iconv_t handle = invalid();
	// One of the names in CHARSETS, so comparing the pointers is enough.
	const char* openName = nullptr;
};

std::string convertLegacy(std::string_view bytes, const CharsetEntry& charset) {
	thread_local Converter converter;
	// (A system without this charset still shows the line.)
	return converter.open(charset.name) ? converter.convert(bytes) : latin1ToUtf8(bytes);
}

#endif

} // unnamed namespace

bool isValidUtf8(std::string_view text) noexcept {
	std::uint32_t codePoint = 0;
	for(std::size_t position = 0; position < text.size();) {
		const auto length = decodeUtf8(text.substr(position), codePoint);
		if(length == 0) {
			return false;
		}
		position += length;
	}
	return true;
}

const char* findCharset(std::string_view label) noexcept {
	const auto* entry = findEntry(label);
	return entry ? entry->name : nullptr;
}

std::string convertToUtf8(std::string_view bytes, std::string_view charset,
	bool* recognized)
{
	if(recognized) {
		*recognized = true;
	}
	if(bytes.empty()) {
		return std::string();
	}
	if(canonicalCharset(charset).empty() || isUtf8Label(charset)) {
		return std::string(bytes);
	}
	const auto* entry = findEntry(charset);
	if(!entry) {
		if(recognized) {
			*recognized = false;
		}
		return latin1ToUtf8(bytes);
	}
	return convertLegacy(bytes, *entry);
}

std::string sanitizeDisplayText(std::string_view text, std::size_t maxBytes) {
	std::string result;
	result.reserve((std::min)(text.size(), maxBytes));
	std::size_t position = 0;
	while(position < text.size()) {
		std::uint32_t codePoint = 0;
		const auto length = decodeUtf8(text.substr(position), codePoint);
		std::string_view piece;
		if(length == 0) {
			piece = REPLACEMENT;
			position += 1;
		} else if(isDisplayHazard(codePoint)) {
			piece = "?";
			position += length;
		} else {
			piece = text.substr(position, length);
			position += length;
		}
		if(piece.size() > maxBytes - result.size()) {
			break;
		}
		result.append(piece);
	}
	return result;
}

bool truncateUtf8(std::string& text, std::size_t maxBytes) {
	if(text.size() <= maxBytes) {
		return false;
	}
	std::size_t cut = maxBytes;
	while(cut > 0 && maxBytes - cut < 3 && (static_cast<unsigned char>(text[cut]) & 0xC0) == 0x80) {
		--cut;
	}
	// (A character has three such bytes at most. More of them are no text.)
	text.resize((static_cast<unsigned char>(text[cut]) & 0xC0) == 0x80 ? maxBytes : cut);
	return true;
}

#ifdef _WIN32

std::wstring utf8ToWide(std::string_view utf8) {
	return toWide(CP_UTF8, utf8);
}

std::string wideToUtf8(std::wstring_view wide) {
	if(wide.empty() || !fitsWin32Length(wide.size())) {
		return std::string();
	}
	const auto length = ::WideCharToMultiByte(CP_UTF8, 0, wide.data(),
		static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
	if(length <= 0) {
		return std::string();
	}
	std::string utf8(static_cast<std::size_t>(length), '\0');
	const auto written = ::WideCharToMultiByte(CP_UTF8, 0, wide.data(),
		static_cast<int>(wide.size()), utf8.data(), length, nullptr, nullptr);
	utf8.resize(written > 0 ? static_cast<std::size_t>(written) : 0);
	return utf8;
}

#endif

} // namespace protocol_analyzer

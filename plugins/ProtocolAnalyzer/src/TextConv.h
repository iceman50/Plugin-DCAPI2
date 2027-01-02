/*
 * Copyright (C) 2026 iceman50
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#ifndef PROTOCOL_ANALYZER_TEXT_CONV_H
#define PROTOCOL_ANALYZER_TEXT_CONV_H

#include <cstddef>
#include <string>
#include <string_view>

namespace protocol_analyzer {

/*
 * Text conversion with nothing but what the system has: code pages on Windows,
 * iconv elsewhere. The DCAPI2 host hands out and accepts UTF-8, except for the
 * lines of an NMDC hub, which come in the hub's own character set.
 *
 * Every function here is total: malformed input never throws and never leaves
 * a partially converted string.
 */

/** True when `text` is well-formed UTF-8 (shortest forms, no surrogates). */
bool isValidUtf8(std::string_view text) noexcept;

/**
 * The name of a charset as the conversion below knows it, for a label as an
 * NMDC hub announces it ("windows-1252", "CP1251", "ISO-8859-2", "KOI8-R",
 * "GBK", ...). The match is ASCII case-insensitive and ignores "-" and "_".
 * Returns nullptr for a label that is not recognized.
 */
const char* findCharset(std::string_view label) noexcept;

/**
 * Convert bytes in the named charset to UTF-8. "", "utf-8" and "utf8" pass the
 * bytes through unchanged (malformed UTF-8 is preserved for the analyzer's own
 * sanitizer to report). In a recognized legacy charset, a byte that means
 * nothing becomes what the system shows for it (on Linux U+FFFD); the rest of
 * the line stays. An unrecognized label is decoded as ISO-8859-1, so that every
 * byte stays visible as one character, and `recognized` (if given) is set to
 * false.
 */
std::string convertToUtf8(std::string_view bytes, std::string_view charset,
	bool* recognized = nullptr);

/**
 * Make host-supplied text (an address, a nick, a hub name) safe to place in one
 * table cell or one inspector row. The result is always valid UTF-8 of at most
 * `maxBytes` bytes (never cut inside a character). Malformed bytes become
 * U+FFFD; C0/C1 control characters, the line and paragraph separators and the
 * bidirectional formatting characters (U+200E, U+200F, U+061C, U+202A-U+202E,
 * U+2066-U+2069) become '?', so a peer name can neither start a new row nor
 * reorder the text around it.
 */
std::string sanitizeDisplayText(std::string_view text, std::size_t maxBytes);

/**
 * Cut `text` to at most `maxBytes` bytes without splitting a UTF-8 sequence.
 * Returns true when something was removed.
 */
bool truncateUtf8(std::string& text, std::size_t maxBytes);

#ifdef _WIN32
/** UTF-8 to UTF-16. Malformed sequences become U+FFFD. */
std::wstring utf8ToWide(std::string_view utf8);

/** UTF-16 to UTF-8. An unpaired surrogate becomes U+FFFD. */
std::string wideToUtf8(std::wstring_view wide);
#endif

} // namespace protocol_analyzer

#endif

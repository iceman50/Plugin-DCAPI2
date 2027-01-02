/*
 * Copyright (C) 2026 iceman50
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#ifndef PROTOCOL_ANALYZER_LOG_PATH_H
#define PROTOCOL_ANALYZER_LOG_PATH_H

#include <string>
#include <string_view>

namespace protocol_analyzer {

/**
 * The result of checking the "log" setting.
 *
 * `path` is the absolute UTF-8 path to append to, with the separators of the
 * system; it is empty when logging is off (an empty setting). `error` is set,
 * and `ok` is false, when the setting is not acceptable.
 */
struct LogPathResult {
	bool ok = true;
	std::string path;
	std::string error;
};

/**
 * Turn the user's "log" setting into the one file the plugin may append to.
 *
 * The setting is text a user typed, restored from a settings file, or (on a
 * host that imports settings) supplied by someone else, and the plugin renames
 * and appends to whatever it names. So the rule is narrow:
 *
 *  - a bare file name, or a relative path, lives under `dataDir`, the folder
 *    the host reserves for the plugin's own files;
 *  - an absolute path is accepted;
 *  - "." and ".." components, control characters and overlong paths are refused,
 *    and so is everything that is not a plain file by its name (below).
 *
 * It does no file-system access; the caller still has to open the file and
 * confirm that it is an ordinary file (not a link, folder or device).
 *
 * This is the rule of the system the plugin runs on. Both are always built, so
 * that each can be tested everywhere.
 */
LogPathResult resolveLogPath(std::string_view configured, std::string_view dataDir);

/**
 * Windows: an absolute path starts with a drive ("D:\logs\analyzer.log").
 * Refused are UNC and extended-length ("\\server\share", "\\?\", "\\.\") paths,
 * drive-relative paths, alternate data streams, names Windows treats as devices
 * (CON, NUL, COM1, LPT1, ...), names Windows would silently rewrite (a trailing
 * dot or space), wildcards, and paths of more than 240 bytes.
 */
LogPathResult resolveWindowsLogPath(std::string_view configured, std::string_view dataDir);

/**
 * Everywhere else: an absolute path starts with "/". Refused are the folders
 * of devices and of the kernel (/dev, /proc, /sys), "~" for the home folder
 * (which only a shell knows), and paths of more than 1024 bytes.
 */
LogPathResult resolvePosixLogPath(std::string_view configured, std::string_view dataDir);

} // namespace protocol_analyzer

#endif

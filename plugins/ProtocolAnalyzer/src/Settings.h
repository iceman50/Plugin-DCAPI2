/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_SETTINGS_H
#define PROTOCOL_ANALYZER_SETTINGS_H

#include "CaptureEngine.h"
#include "Palette.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace protocol_analyzer {

/** A whole number with limits. */
struct Range {
	int lowest, highest, normal;
	int clamp(int64_t value) const noexcept {
		return value < lowest ? lowest : value > highest ? highest : static_cast<int>(value);
	}
};

constexpr Range QUEUE_MESSAGES { 64, 65536, 1024 };
constexpr Range QUEUE_MEMORY_MIB { 1, 64, 4 };
constexpr Range CLIPBOARD_MIB { 1, 64, 4 };

/** What the list can be narrowed down by, apart from text. */
enum class FilterField { Protocol, Address, Port, Peer, Command, Category, Count };
constexpr std::size_t FILTER_FIELDS = static_cast<std::size_t>(FilterField::Count);

/**
 * The settings of the plugin. The plugin shows them in a dialog of its own, so the manifest declares none; the host only stores them.
 *
 * Whatever is stored can have been written by another version or by hand. load() therefore takes nothing as it is: a number
 * is brought into its limits, and what makes no sense counts as not set. Each set...() stores the value right away. There is nothing to
 * save when the plugin stops, which would be too late: the host takes no calls then.
 */
class Settings {
public:
	/** `dataDir` is the folder that the host has for the plugin. */
	explicit Settings(std::string dataDir);

	void load();

	// ---- capture
	const std::string& timestampFormat() const noexcept { return timestamp; }
	void setTimestampFormat(const std::string& format);
	bool showSensitive() const noexcept { return sensitive; }
	void setShowSensitive(bool show);
	int queueMessages() const noexcept { return messages; }
	void setQueueMessages(int count);
	int queueMemoryMiB() const noexcept { return memory; }
	void setQueueMemoryMiB(int size);
	/** As the user wrote it; logPath() is the file that it means, and empty when it is none that may be written to: logProblem() says why. */
	const std::string& log() const noexcept { return logSetting; }
	std::string logPath() const;
	std::string logProblem() const;
	/** Returns what is wrong with it, and then changes nothing. */
	std::string setLog(const std::string& path);
	/** The settings of the engine. */
	CaptureEngine::Settings capture() const;

	// ---- the window
	/** Not set: the window looks like the rest of the desktop. */
	std::optional<bool> dark() const noexcept { return darkMode; }
	void setDark(std::optional<bool> on);
	Palette& palette() noexcept { return colors; }
	const Palette& palette() const noexcept { return colors; }
	bool followNewest() const noexcept { return follow; }
	void setFollowNewest(bool on);
	bool alwaysOnTop() const noexcept { return onTop; }
	void setAlwaysOnTop(bool on);
	int clipboardMiB() const noexcept { return clipboard; }
	void setClipboardMiB(int size);
	/** Open the window when the program starts: it was open the last time. */
	bool windowOpen() const noexcept { return open; }
	void setWindowOpen(bool isOpen);

	/** Empty: everything. */
	const std::string& filter(FilterField field) const noexcept { return filters[static_cast<std::size_t>(field)]; }
	void setFilter(FilterField field, const std::string& value);
	const std::string& regex() const noexcept { return expression; }
	void setRegex(const std::string& pattern);

	struct WindowSize {
		int width = 1180, height = 780;
		bool maximized = false;
	};
	const WindowSize& windowSize() const noexcept { return size; }
	void setWindowSize(const WindowSize& next);
	/** The share of the inspector in the height of the window, in percent. */
	int inspectorShare() const noexcept { return share; }
	void setInspectorShare(int percent);
	/** The columns of the list from left to right: which one, and how wide. Empty for the usual ones. */
	struct Column {
		int index = 0, width = 0;
	};
	std::vector<Column> columns(int count) const;
	void setColumns(const std::vector<Column>& next);

private:
	std::string dataDir;
	std::string timestamp, logSetting, expression;
	bool sensitive = false, follow = true, onTop = false, open = true;
	std::optional<bool> darkMode;
	int messages = QUEUE_MESSAGES.normal, memory = QUEUE_MEMORY_MIB.normal, clipboard = CLIPBOARD_MIB.normal, share = 35;
	std::array<std::string, FILTER_FIELDS> filters;
	WindowSize size;
	Palette colors;
};

} // namespace protocol_analyzer

#endif

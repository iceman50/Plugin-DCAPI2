/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_CAPTURE_ENGINE_H
#define PROTOCOL_ANALYZER_CAPTURE_ENGINE_H

#include "Capture.h"
#include "ProtocolAnalyzer.h"
#include "TimestampFormat.h"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace protocol_analyzer {

/** How many messages and bytes the plugin keeps, at most. */
constexpr std::size_t HISTORY_MESSAGES = 20000;
constexpr std::size_t HISTORY_BYTES = 64 * 1024 * 1024;

/** One message, analyzed and ready to be shown. All of it is UTF-8 without control characters (`details` has lines). */
struct CapturedMessage {
	std::string timestamp;
	uint64_t number = 0;
	bool outgoing = false;
	/** The transport, as the program said it; what the bytes look like is in `details`. */
	std::string protocol;
	std::string command, category;
	std::string ip;
	uint32_t port = 0;
	std::string peer;
	std::string summary;
	/** The line as it may be shown: cleaned, and without what the settings say is hidden. */
	std::string message;
	/** The text of the inspector. */
	std::string details;
	std::string validation;
	/** What the program did to the line before the plugin saw it. */
	std::string note;

	std::size_t bytes() const noexcept;
};

/**
 * Takes what the program sends and receives, and makes messages of it that can be shown.
 *
 * The thread of the host only puts an event in a queue (write()). A thread of the engine analyzes it, writes the log, and
 * keeps the result until somebody takes it (take()). So neither the program nor the window ever waits for an analysis, and capture
 * goes on while there is no window. Every step has a limit. When the queue is full, write() waits a moment for room, and the host's own
 * queue takes what comes meanwhile (a hub with thousands of users tells of all of them at once). What finds no room then is counted and
 * dropped, and of the results the oldest go first.
 */
class CaptureEngine {
public:
	struct Settings {
		/** From normalizeTimestampFormat(). */
		std::string timestampFormat = DEFAULT_TIMESTAMP_FORMAT;
		/** Hide passwords and the like. */
		bool redact = true;
		std::size_t queueMessages = 1024;
		std::size_t queueBytes = 4 * 1024 * 1024;
		/** The file to write to, from resolveLogPath(); empty for none. */
		std::string logPath;
	};

	/** The results since the last time, and what was lost since the last clear(). */
	struct Batch {
		std::deque<CapturedMessage> messages;
		uint64_t dropped = 0, droppedBytes = 0;
		/** Messages that were thrown away here because nobody took them. */
		uint64_t evicted = 0;
		std::string logProblem;
	};

	CaptureEngine() = default;
	~CaptureEngine();
	CaptureEngine(const CaptureEngine&) = delete;
	CaptureEngine& operator=(const CaptureEngine&) = delete;

	/** `news` is called by the engine's thread when there is something to take(), once until somebody does. */
	void start(std::function<void ()> news);
	/** End the thread. With a log, what is still in the queue is written to it first. */
	void stop();

	void configure(const Settings& settings);
	/** Take one event. With a full queue it waits for room, a second at most, and not again until there was some. */
	void write(CaptureEvent event);
	/** The host had to drop events before they got here. */
	void addHostDrops(uint64_t events);

	Batch take();
	/** Forget everything captured so far, and count from zero again. The log still gets what was in the queue. */
	void clear();

private:
	struct Pending {
		CaptureEvent event;
		std::chrono::system_clock::time_point arrival;
		// For the age of what the payload tracker remembers: the other clock can be set back.
		std::chrono::steady_clock::time_point observed;
		uint64_t generation = 0;
		std::size_t bytes = 0;
	};

	void run() noexcept;
	CapturedMessage analyzeOne(const Pending& pending, const Settings& now);

	std::mutex mutex;
	/** For the thread: there is something to do. For write(): there is room in the queue. */
	std::condition_variable wake, room;
	std::thread thread;
	std::function<void ()> news;
	bool running = false, stopping = false;
	/** write() waits for room; it did so in vain. */
	bool crowded = false, stuck = false;

	Settings settings;
	std::deque<Pending> queue;
	std::size_t queuedBytes = 0;
	uint64_t generation = 0;
	/** What waits for take(), and its size. */
	Batch ready;
	std::size_t readyBytes = 0;
	/** There is something to tell about; it was told. */
	bool changed = false, told = false;

	// Of the engine's thread alone.
	PayloadTracker tracker;
	uint64_t number = 0;
	uint64_t numberedGeneration = 0;
};

/** What the program did to a line, for the inspector ("truncated by the host (original size 70000 bytes); ..."). */
std::string captureNote(const CaptureEvent& event);

} // namespace protocol_analyzer

#endif

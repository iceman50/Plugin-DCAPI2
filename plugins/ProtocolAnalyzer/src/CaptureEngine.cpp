/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "CaptureEngine.h"
#include "LogFile.h"
#include "TextConv.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace protocol_analyzer {

namespace {

// (The capture layer keeps to these already. This is the last gate before the queue, and it does not rely on who calls.)
constexpr std::size_t MAX_MESSAGE_BYTES = 64 * 1024;
constexpr std::size_t MAX_PEER_BYTES = 4096;
constexpr std::size_t MAX_ADDRESS_BYTES = 512;
constexpr std::size_t MAX_PROTOCOL_BYTES = 32;

/** How many messages are analyzed in one go, before the results are handed over. */
constexpr std::size_t BATCH_MESSAGES = 256;
/** How long the thread waits for more messages before it starts: the log is opened, and the window told, once for all of them. */
constexpr auto GATHER_TIME = std::chrono::milliseconds(100);
/** How long write() waits for room in the queue. The host gives a plugin that stops five seconds to come back from it. */
constexpr auto ROOM_PATIENCE = std::chrono::seconds(1);
/** How much text is written to the log at a time: well below the size at which a new file is started. */
constexpr std::size_t LOG_PIECE_BYTES = 1024 * 1024;

template<class T> void addSaturated(T& target, T value) noexcept {
	target = value > std::numeric_limits<T>::max() - target ? std::numeric_limits<T>::max() : target + value;
}

std::size_t sizeOf(const CaptureEvent& event) noexcept {
	return sizeof(CaptureEvent) + 96 + event.protocol.size() + event.ip.size() + event.peer.size() + event.message.size();
}

std::string logLine(const CapturedMessage& message) {
	return escapeForLog(message.timestamp) + " " + std::to_string(message.number) + (message.outgoing ? " [Out] [" : " [In] [") +
		escapeForLog(message.protocol) + "] " + escapeForLog(message.ip) + ":" + std::to_string(message.port) +
		" (" + escapeForLog(message.peer) + "): " + escapeForLog(message.message).append(LOG_LINE_END);
}

} // unnamed namespace

std::size_t CapturedMessage::bytes() const noexcept {
	return sizeof(CapturedMessage) + timestamp.size() + protocol.size() + command.size() + category.size() + ip.size() +
		peer.size() + summary.size() + message.size() + details.size() + validation.size() + note.size();
}

std::string captureNote(const CaptureEvent& event) {
	std::string note;
	const auto add = [&note](const std::string& text) {
		if(!note.empty()) note += "; ";
		note += text;
	};
	if(event.truncated) add("truncated by the host (original size " + std::to_string(event.originalBytes) + " bytes)");
	if(event.redacted) add("credentials removed by the host (the plugin does not hold net.tap.credentials)");
	if(event.tls) add("encrypted transport (TLS)");
	return note;
}

CaptureEngine::~CaptureEngine() {
	stop();
}

void CaptureEngine::start(std::function<void ()> onNews) {
	if(thread.joinable()) return;
	news = std::move(onNews);
	{
		std::lock_guard<std::mutex> lock(mutex);
		stopping = stuck = false;
	}
	thread = std::thread([this] { run(); });
	std::lock_guard<std::mutex> lock(mutex);
	running = true;
}

void CaptureEngine::stop() {
	if(!thread.joinable()) return;
	{
		std::lock_guard<std::mutex> lock(mutex);
		stopping = true;
		running = false;
		if(settings.logPath.empty()) {
			queue.clear();
			queuedBytes = 0;
		}
	}
	wake.notify_all();
	room.notify_all();
	thread.join();
}

void CaptureEngine::configure(const Settings& next) {
	std::lock_guard<std::mutex> lock(mutex);
	settings = next;
	room.notify_all();
}

void CaptureEngine::write(CaptureEvent event) {
	truncateUtf8(event.protocol, MAX_PROTOCOL_BYTES);
	truncateUtf8(event.ip, MAX_ADDRESS_BYTES);
	truncateUtf8(event.peer, MAX_PEER_BYTES);
	truncateUtf8(event.message, MAX_MESSAGE_BYTES);
	// Of a binary payload only the size is kept, so that its bytes can get neither into a conversion nor on the screen.
	if(event.binary) event.message.clear();

	Pending pending;
	pending.bytes = sizeOf(event);
	pending.event = std::move(event);
	pending.arrival = std::chrono::system_clock::now();
	pending.observed = std::chrono::steady_clock::now();

	std::unique_lock<std::mutex> lock(mutex);
	const auto fits = [this, &pending] {
		return queue.size() < settings.queueMessages && pending.bytes <= settings.queueBytes && queuedBytes <= settings.queueBytes - pending.bytes;
	};
	if(running && !stuck && pending.bytes <= settings.queueBytes && !fits()) {
		crowded = true;
		wake.notify_one();
		stuck = !room.wait_for(lock, ROOM_PATIENCE, [this, &fits] { return stopping || fits(); });
		crowded = false;
	}
	if(stopping) return;
	if(fits()) {
		pending.generation = generation;
		queuedBytes += pending.bytes;
		queue.push_back(std::move(pending));
	} else {
		addSaturated<uint64_t>(ready.dropped, 1);
		addSaturated<uint64_t>(ready.droppedBytes, pending.bytes);
		changed = true;
	}
	wake.notify_one();
}

void CaptureEngine::addHostDrops(uint64_t events) {
	std::lock_guard<std::mutex> lock(mutex);
	addSaturated(ready.dropped, events);
	changed = true;
	wake.notify_one();
}

CaptureEngine::Batch CaptureEngine::take() {
	std::lock_guard<std::mutex> lock(mutex);
	Batch result;
	result.messages.swap(ready.messages);
	result.dropped = ready.dropped;
	result.droppedBytes = ready.droppedBytes;
	result.evicted = ready.evicted;
	result.logProblem = ready.logProblem;
	readyBytes = 0;
	// Whatever changed is in the result.
	changed = told = false;
	return result;
}

void CaptureEngine::clear() {
	std::lock_guard<std::mutex> lock(mutex);
	++generation;
	auto problem = std::move(ready.logProblem);
	ready = Batch();
	ready.logProblem = std::move(problem);
	readyBytes = 0;
}

void CaptureEngine::run() noexcept {
	std::unique_lock<std::mutex> lock(mutex);
	for(;;) {
		wake.wait(lock, [this] { return stopping || !queue.empty() || (changed && !told); });
		if(stopping && queue.empty()) return;
		if(!stopping) wake.wait_for(lock, GATHER_TIME, [this] { return stopping || crowded || queue.size() >= BATCH_MESSAGES; });

		std::deque<Pending> batch;
		while(!queue.empty() && batch.size() < BATCH_MESSAGES) {
			queuedBytes -= std::min(queuedBytes, queue.front().bytes);
			batch.push_back(std::move(queue.front()));
			queue.pop_front();
		}
		stuck = false;
		room.notify_all();
		const auto now = settings;
		const auto wanted = generation;
		lock.unlock();

		std::deque<std::pair<uint64_t, CapturedMessage>> results;
		std::string forLog, problem;
		bool logged = false;
		uint64_t lost = 0;
		const auto writeLog = [&] {
			if(forLog.empty() || !problem.empty()) return;
			logged = true;
			problem = appendToLog(now.logPath, forLog);
			forLog.clear();
		};
		for(const auto& pending : batch) {
			// (Cleared before its turn came: only the log still wants it.)
			if(pending.generation != wanted && now.logPath.empty()) continue;
			try {
				auto message = analyzeOne(pending, now);
				if(!now.logPath.empty()) {
					forLog += logLine(message);
					if(forLog.size() >= LOG_PIECE_BYTES) writeLog();
				}
				results.emplace_back(pending.generation, std::move(message));
			} catch(...) {
				++lost;     // no memory for it
			}
		}
		try {
			writeLog();
		} catch(...) {
			lost += batch.size();
		}
		batch.clear();

		lock.lock();
		for(auto& [from, message] : results) {
			if(from != generation) continue;
			try {
				const auto bytes = message.bytes();
				ready.messages.push_back(std::move(message));
				readyBytes += bytes;
			} catch(...) {
				++lost;
			}
			while(ready.messages.size() > HISTORY_MESSAGES || (readyBytes > HISTORY_BYTES && ready.messages.size() > 1)) {
				readyBytes -= std::min(readyBytes, ready.messages.front().bytes());
				ready.messages.pop_front();
				addSaturated<uint64_t>(ready.evicted, 1);
			}
			changed = true;
		}
		addSaturated(ready.dropped, lost);
		// (Nothing to write says nothing about the file.)
		if((logged || now.logPath.empty()) && ready.logProblem != problem) {
			ready.logProblem.swap(problem);
			changed = true;
		}
		if(changed && !told && news) {
			changed = false;
			told = true;
			lock.unlock();
			news();
			lock.lock();
		}
	}
}

CapturedMessage CaptureEngine::analyzeOne(const Pending& pending, const Settings& now) {
	const auto& event = pending.event;
	if(pending.generation != numberedGeneration) {
		// The first message after a clear().
		numberedGeneration = pending.generation;
		number = 0;
		tracker.reset();
	}

	CapturedMessage result;
	result.timestamp = formatTimestamp(pending.arrival, now.timestampFormat);
	result.number = number++;
	result.outgoing = event.sending;
	result.protocol = event.protocol;
	result.ip = event.ip;
	result.port = event.port;
	result.peer = event.peer;
	result.note = captureNote(event);

	try {
		Result analysis;
		if(event.binary) {
			// The host says that these bytes are no line, so they are never read as one. On the connection of a hub they can be a Bloom
			// filter that an HSND announced a moment ago; the tracker says so when they are.
			analysis = event.hub ?
				tracker.analyzePayload(event.hub, event.sending, event.protocol, event.originalBytes, pending.observed) :
				analyzeBinaryTransfer(event.protocol, event.originalBytes);
		} else {
			AnalysisOptions options;
			options.redactSensitiveValues = now.redact;
			analysis = analyze(event.protocol, event.message, options);
			if(event.hub) tracker.observeCommand(event.hub, event.sending, analysis, pending.observed);
		}
		result.details = formatDetails(analysis);
		result.command = std::move(analysis.command);
		result.category = std::move(analysis.category);
		result.summary = std::move(analysis.summary);
		result.message = std::move(analysis.safeMessage);
		result.validation = statusName(analysis.status);
	} catch(...) {
		// What the line was is not known, so what has to be hidden in it is not either.
		result.command = "AnalysisError";
		result.category = "Malformed";
		result.summary = "Analysis unavailable; raw data withheld from output";
		result.message = "[analysis unavailable; raw message withheld]";
		result.details = "Analysis unavailable. Raw message was not retained.";
		result.validation = statusName(Status::Invalid);
	}
	return result;
}

} // namespace protocol_analyzer

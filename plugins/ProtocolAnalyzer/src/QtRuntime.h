/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_QT_RUNTIME_H
#define PROTOCOL_ANALYZER_QT_RUNTIME_H

#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace protocol_analyzer {

/**
 * The thread that the plugin's windows live on.
 *
 * Joined: the program is made with Qt and shares its Qt libraries with the plugin (NoxDC++ on Linux). A process has one
 * QApplication, so the windows live on the program's interface thread, beside the program's own.
 *
 * Own (Windows only): the plugin has a Qt of its own inside, which knows nothing of the one in the program. It gets a QApplication of
 * its own, on a thread of its own. Qt remembers the first thread that uses it as its main thread and does not work on
 * another one later. So this thread stays when the plugin stops, asleep and without a QApplication, and the next start uses it again.
 *
 * start() and stop() are called by whoever starts and stops the plugin; post() by any thread. Nothing that runs here may
 * open a nested event loop (QDialog::exec, QMenu::exec): stop() would delete the window below it.
 */
class QtRuntime {
public:
	using Task = std::function<void ()>;
	enum class Mode { None, Joined, Own };

	QtRuntime() = default;
	~QtRuntime();
	QtRuntime(const QtRuntime&) = delete;
	QtRuntime& operator=(const QtRuntime&) = delete;

	/** Get a thread for windows. Returns false, with the reason, when there is none to be had. */
	bool start(std::string& error);

	/** Run a task on that thread, later. Tasks run in order; once stop() has begun, new ones are dropped. */
	void post(Task task);

	/** Run `last` there (it takes the windows away), then give everything back. Returns false when the thread did not answer
	in time; `last` may still run later then, so nothing that it uses may be freed. */
	bool stop(Task last, std::chrono::milliseconds patience);

	Mode mode() const noexcept { return running; }

private:
	struct Shared;

	Mode running = Mode::None;
	// (post() is called by any thread, also while stop() takes this away.)
	std::mutex guard;
	std::shared_ptr<Shared> shared;
};

} // namespace protocol_analyzer

#endif

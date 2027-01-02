/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "QtRuntime.h"

#include <QApplication>
#include <QMetaObject>
#include <QObject>
#include <QThread>

#include <condition_variable>
#include <mutex>
#include <utility>

#ifdef _WIN32
#include <QtPlugin>

#include <cstdlib>
#include <cstring>
#include <thread>

// The platforms of the Qt inside the plugin: Windows, and one without a screen for the tests.
Q_IMPORT_PLUGIN(QWindowsIntegrationPlugin)
Q_IMPORT_PLUGIN(QOffscreenIntegrationPlugin)
#endif

namespace protocol_analyzer {

/** What the threads share for one run, from start() to stop(). It lives as long as any of them needs it. */
struct QtRuntime::Shared {
	std::mutex mutex;
	std::condition_variable changed;
	/** Lives on the interface thread; tasks are events for it. Null before the thread is ready and once it is done. */
	QObject* relay = nullptr;
	bool stopping = false;
	bool done = false;
};

namespace {

/** Nothing may be thrown through the event loop. */
void runTask(const QtRuntime::Task& task) noexcept {
	try {
		if(task) task();
	} catch(...) {
	}
}

#ifdef _WIN32

/** The thread for the QApplication of our own. There is one for the life of the process, and it is never freed: threads that still
run when a process ends are ended by Windows, after which nobody can clean up after them. */
class OwnThread {
public:
	using Job = std::function<void ()>;

	static OwnThread& instance() {
		static OwnThread& thread = *new OwnThread();
		return thread;
	}

	/** Give the thread something to do, and something to call once it is free again. Returns false while it still has something
	else (a run that did not end in time). */
	bool run(Job next, Job whenFree) {
		std::lock_guard<std::mutex> lock(mutex);
		if(busy) return false;
		if(!started) {
			std::thread([this] { loop(); }).detach();
			started = true;
		}
		job = std::move(next);
		finished = std::move(whenFree);
		busy = true;
		wake.notify_one();
		return true;
	}

private:
	void loop() noexcept {
		for(;;) {
			Job now, then;
			{
				std::unique_lock<std::mutex> lock(mutex);
				wake.wait(lock, [this] { return static_cast<bool>(job); });
				now = std::exchange(job, {});
				then = std::exchange(finished, {});
			}
			runTask(now);
			now = {};
			{
				std::lock_guard<std::mutex> lock(mutex);
				busy = false;
			}
			runTask(then);
		}
	}

	std::mutex mutex;
	std::condition_variable wake;
	Job job, finished;
	bool started = false;
	bool busy = false;
};

#endif

} // unnamed namespace

QtRuntime::~QtRuntime() {
	stop({}, std::chrono::seconds(10));
}

bool QtRuntime::start(std::string& error) {
	if(running != Mode::None) {
		error = "it runs already";
		return false;
	}
	auto state = std::make_shared<Shared>();
#ifdef _WIN32
	// (No Qt here: the first thread that uses it is its main thread from then on.)
	const bool given = OwnThread::instance().run([state] {
		// What the process was set to stays as it is (how it deals with the scale of the screen).
		QCoreApplication::setAttribute(Qt::AA_PluginApplication);
		// The platform is always named: Qt ends the whole process when it is asked, by the environment, for one that it does not have.
		const char* asked = std::getenv("QT_QPA_PLATFORM");
		const bool offscreen = asked && std::strncmp(asked, "offscreen", 9) == 0;
		char name[] = "ProtocolAnalyzer", option[] = "-platform", windows[] = "windows", hidden[] = "offscreen";
		char* arguments[] = { name, option, offscreen ? hidden : windows, nullptr };
		int count = 3;
		QApplication app(count, arguments);
		app.setQuitOnLastWindowClosed(false);
		QObject relay;
		{
			std::lock_guard<std::mutex> lock(state->mutex);
			state->relay = &relay;
		}
		state->changed.notify_all();
		// Only stop() ends this. Qt leaves the loop by itself, too, when the user logs off, and that can still be called off.
		for(;;) {
			app.exec();
			std::lock_guard<std::mutex> lock(state->mutex);
			if(state->stopping) {
				state->relay = nullptr;
				break;
			}
		}
	}, [state] {
		{
			std::lock_guard<std::mutex> lock(state->mutex);
			state->relay = nullptr;
			state->done = true;
		}
		state->changed.notify_all();
	});
	if(!given) {
		error = "the window of the last run has not closed yet";
		return false;
	}
	std::unique_lock<std::mutex> lock(state->mutex);
	state->changed.wait(lock, [&state] { return state->relay || state->done; });
	if(state->done) {
		error = "Qt could not be started";
		return false;
	}
	running = Mode::Own;
#else
	auto* app = qobject_cast<QApplication*>(QCoreApplication::instance());
	if(!app) {
		error = "the program has no Qt application with windows";
		return false;
	}
	state->relay = new QObject();
	state->relay->moveToThread(app->thread());
	running = Mode::Joined;
#endif
	std::lock_guard<std::mutex> lockShared(guard);
	shared = std::move(state);
	return true;
}

void QtRuntime::post(Task task) {
	std::shared_ptr<Shared> state;
	{
		std::lock_guard<std::mutex> lock(guard);
		state = shared;
	}
	if(!state) return;
	std::lock_guard<std::mutex> lock(state->mutex);
	if(!state->relay || state->stopping) return;
	QMetaObject::invokeMethod(state->relay, [task = std::move(task)] { runTask(task); }, Qt::QueuedConnection);
}

bool QtRuntime::stop(Task last, std::chrono::milliseconds patience) {
	if(running == Mode::None) return true;
	const auto deadline = std::chrono::steady_clock::now() + patience;
	std::shared_ptr<Shared> state;
	{
		std::lock_guard<std::mutex> lock(guard);
		state.swap(shared);
	}
	const bool own = std::exchange(running, Mode::None) == Mode::Own;

	std::unique_lock<std::mutex> lock(state->mutex);
	state->stopping = true;
	if(!own && state->relay->thread() == QThread::currentThread()) {
		lock.unlock();
		runTask(last);
		// (The tasks that still wait go with it.)
		delete state->relay;
		return true;
	}
	if(state->relay) {
		QMetaObject::invokeMethod(state->relay, [state, own, last = std::move(last)] {
			runTask(last);
			if(own) {
				QCoreApplication::exit();
				return;
			}
			{
				std::lock_guard<std::mutex> lock(state->mutex);
				state->relay->deleteLater();
				state->relay = nullptr;
				state->done = true;
			}
			state->changed.notify_all();
		}, Qt::QueuedConnection);
	}
	return state->changed.wait_until(lock, deadline, [&state] { return state->done; });
}

} // namespace protocol_analyzer

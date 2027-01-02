/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// The window of the Protocol Analyzer (plugins/ProtocolAnalyzer/src), without a program around it: the settings and their storage, the
// model with its filter, the inspector, the preferences, and the window with an engine behind it. It needs no screen: run it with
// QT_QPA_PLATFORM=offscreen.
// Usage: analyzer_ui [--pictures <folder>]     (the second form writes what the window looks like, instead of testing)

#include "AnalyzerWindow.h"
#include "CaptureEngine.h"
#include "HostBridge.h"
#include "Inspector.h"
#include "MessageModel.h"
#include "PreferencesDialog.h"
#include "QtRuntime.h"
#include "Settings.h"
#include "Theme.h"
#include "Version.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QColorDialog>
#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFileDialog>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QScreen>
#include <QScrollBar>
#include <QSpinBox>
#include <QSplitter>
#include <QTabWidget>
#include <QThread>
#include <QTreeView>
#include <QWindow>

#include <cmath>
#include <cstring>
#include <filesystem>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <variant>

#ifdef QT_STATIC
#include <QtPlugin>
#endif

using namespace protocol_analyzer;

namespace {

int failures = 0, checks = 0;
#define CHECK(cond) do { ++checks; if(!(cond)) { ++failures; std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond "\n"; } } while(0)
#define CHECK_EQ(a, b) do { ++checks; const auto a_ = (a); const auto b_ = (b); if(!(a_ == b_)) { ++failures; \
	std::cerr << __FILE__ << ":" << __LINE__ << ": " #a " == " #b " failed: [" << print(a_) << "] and [" << print(b_) << "]\n"; } } while(0)

std::string print(const QString& text) { return text.toStdString(); }
std::string print(const std::string& text) { return text; }
template<class T> std::string print(const T& number) { return std::to_string(number); }

// ---- a host that stores settings, by the rules of a real one

struct Storage {
	std::mutex mutex;
	std::map<std::string, std::variant<std::string, int64_t, bool>> values;
	int writes = 0, mistakes = 0;
};
Storage storage;

std::string keyOf(dcapi2_str key) { return std::string(dcapi2::view(key)); }

template<class T> dcapi2_status readValue(dcapi2_str key, T& out) {
	std::lock_guard<std::mutex> lock(storage.mutex);
	const auto found = storage.values.find(keyOf(key));
	if(found == storage.values.end()) return DCAPI2_E_NOTFOUND;
	const auto* value = std::get_if<T>(&found->second);
	if(!value) return DCAPI2_E_TYPE;
	out = *value;
	return DCAPI2_OK;
}

template<class T> dcapi2_status writeValue(dcapi2_str key, T value) {
	std::lock_guard<std::mutex> lock(storage.mutex);
	const auto name = keyOf(key);
	if(name.empty() || name.size() > 64 || name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_.-") != std::string::npos) {
		++storage.mistakes;
		return DCAPI2_E_ARG;
	}
	++storage.writes;
	storage.values[name] = std::move(value);
	return DCAPI2_OK;
}

dcapi2_host makeHost() {
	dcapi2_host host {};
	host.size = sizeof(host);
	host.log = [](dcapi2_session*, int32_t, dcapi2_str) { };
	host.cfg_get_str = [](dcapi2_session*, dcapi2_str key, char* buffer, size_t room, size_t* needed) -> dcapi2_status {
		std::string value;
		const auto status = readValue(key, value);
		if(status != DCAPI2_OK) return status;
		*needed = value.size() + 1;
		if(room < *needed) return DCAPI2_E_BUFFER;
		std::memcpy(buffer, value.c_str(), *needed);
		return DCAPI2_OK;
	};
	host.cfg_get_i64 = [](dcapi2_session*, dcapi2_str key, int64_t* out) -> dcapi2_status { return readValue(key, *out); };
	host.cfg_get_bool = [](dcapi2_session*, dcapi2_str key, int32_t* out) -> dcapi2_status {
		bool value = false;
		const auto status = readValue(key, value);
		if(status == DCAPI2_OK) *out = value;
		return status;
	};
	host.cfg_set_str = [](dcapi2_session*, dcapi2_str key, dcapi2_str value) -> dcapi2_status { return writeValue(key, std::string(dcapi2::view(value))); };
	host.cfg_set_i64 = [](dcapi2_session*, dcapi2_str key, int64_t value) -> dcapi2_status { return writeValue(key, value); };
	host.cfg_set_bool = [](dcapi2_session*, dcapi2_str key, int32_t value) -> dcapi2_status { return writeValue(key, value != 0); };
	host.cfg_remove = [](dcapi2_session*, dcapi2_str key) -> dcapi2_status {
		std::lock_guard<std::mutex> lock(storage.mutex);
		return storage.values.erase(keyOf(key)) ? DCAPI2_OK : DCAPI2_E_NOTFOUND;
	};
	return host;
}

void forget() {
	std::lock_guard<std::mutex> lock(storage.mutex);
	storage.values.clear();
}

bool isStored(const std::string& key) {
	std::lock_guard<std::mutex> lock(storage.mutex);
	return storage.values.count(key) != 0;
}

// ---- helpers

/** Let the interface work until something is so, or for a while. */
bool until(const std::function<bool ()>& so, int patience = 5000) {
	QElapsedTimer timer;
	timer.start();
	for(;;) {
		QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
		QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
		if(so()) return true;
		if(timer.elapsed() > patience) return false;
		QThread::msleep(2);
	}
}
void settle(int time = 50) {
	QElapsedTimer timer;
	timer.start();
	until([&] { return timer.elapsed() >= time; });
}

CapturedMessage makeMessage(uint64_t number, const std::string& protocol, const std::string& command, const std::string& ip, const std::string& peer,
	const std::string& text)
{
	CapturedMessage message;
	message.timestamp = "[2026-01-02 03:04:05]";
	message.number = number;
	message.protocol = protocol;
	message.command = command;
	message.category = "Chat";
	message.ip = ip;
	message.port = 411;
	message.peer = peer;
	message.summary = "A summary";
	message.message = text;
	message.details = "Protocol: " + protocol + "\r\nCommand: " + command + "\r\nValidation: Valid\r\n\r\nRaw (sensitive values redacted):\r\n" + text;
	message.validation = "Valid";
	return message;
}

std::deque<CapturedMessage> makeMessages(uint64_t first, int count) {
	std::deque<CapturedMessage> messages;
	for(int i = 0; i < count; ++i) {
		const auto n = first + static_cast<uint64_t>(i);
		messages.push_back(makeMessage(n, n % 2 ? "ADC" : "NMDC", "C" + std::to_string(n % 7), "10.0.0." + std::to_string(n % 20),
			"Peer " + std::to_string(n % 5), "text number " + std::to_string(n)));
	}
	return messages;
}

CaptureEvent makeEvent(const std::string& text, bool sending = false, const std::string& protocol = "ADC") {
	CaptureEvent event;
	event.sending = sending;
	event.protocol = protocol;
	event.ip = "192.0.2.10";
	event.port = 5000;
	event.peer = "Hub <adcs://hub.example:5000>";
	event.hub = 1;
	event.message = text;
	event.originalBytes = text.size();
	return event;
}

template<class T> T* findNamed(QWidget& in, const char* accessibleName) {
	for(auto* widget : in.findChildren<T*>()) {
		if(widget->accessibleName() == QLatin1String(accessibleName)) return widget;
	}
	return nullptr;
}
template<class T> T* findText(QWidget& in, const char* text) {
	for(auto* widget : in.findChildren<T*>()) {
		if(widget->text().remove(QLatin1Char('&')) == QString::fromUtf8(text)) return widget;
	}
	return nullptr;
}

/** An engine with a window, connected like in the plugin. */
struct Bench {
	Settings settings { "" };
	CaptureEngine engine;
	QObject relay;
	std::unique_ptr<AnalyzerWindow> window;

	explicit Bench(bool own = false) {
		settings.load();
		engine.configure(settings.capture());
		window = std::make_unique<AnalyzerWindow>(settings, engine, own);
		engine.start([this] { QMetaObject::invokeMethod(&relay, [this] { if(window) window->takeNews(); }, Qt::QueuedConnection); });
	}
	~Bench() {
		engine.stop();
		window.reset();
	}

	QTreeView& list() { return *window->findChild<QTreeView*>(); }
	int shown() { return list().model()->rowCount(); }
	QString cell(int row, int column) { return list().model()->index(row, column).data().toString(); }
	void choose(int row) {
		list().selectionModel()->setCurrentIndex(list().model()->index(row, 0), QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
	}
	QString inspected() { return window->findChild<QTextEdit*>()->toPlainText(); }
	bool hasLabel(const QString& part) {
		for(auto* label : window->findChildren<QLabel*>()) {
			if(label->text().contains(part)) return true;
		}
		return false;
	}
};

// ---- the tests

void filterTests() {
	for(const char* good : { "", "abc", "^BMSG", "a.c$", "[0-9]", "[^a-z]", "\\d\\d", "\\$Search", "a\\.b", "[(|)*+?{}]", "[\\]]", "\\|", "[\\d\\s]x", "\xC3\xA9" }) {
		CHECK(MessageFilter::isSafeRegex(QString::fromUtf8(good)));
		MessageFilter filter;
		CHECK(filter.setRegex(QString::fromUtf8(good)));
	}
	for(const char* bad : { "(a)", "a|b", "a*", "a+", "a?", "a{9}", "\\", "abc\\", "[abc", "\\1", "\\Qx", "\\K", "\\x41", "\\p", "\\R", "\\X", "\\C", "\\\xC3\xA9" }) {
		CHECK(!MessageFilter::isSafeRegex(QString::fromUtf8(bad)));
		MessageFilter filter;
		CHECK(!filter.setRegex(QString::fromUtf8(bad)));
		CHECK(!filter.regexValid());
		CHECK(filter.active());
	}
	CHECK(MessageFilter::isSafeRegex(QString(MessageFilter::MAX_REGEX, QLatin1Char('a'))));
	CHECK(!MessageFilter::isSafeRegex(QString(MessageFilter::MAX_REGEX + 1, QLatin1Char('a'))));
	// Allowed characters that are no expression.
	MessageFilter filter;
	CHECK(MessageFilter::isSafeRegex(QStringLiteral("[z-a]")));
	CHECK(!filter.setRegex(QStringLiteral("[z-a]")));
	CHECK(filter.setRegex(QString()));
	CHECK(!filter.active());

	// The slowest pattern that is allowed, on the longest text.
	MessageRow row;
	for(auto& text : row.text) text = QString(64 * 1024, QLatin1Char('a'));
	row.validation = QStringLiteral("Valid");
	CHECK(filter.setRegex(QString(MessageFilter::MAX_REGEX - 1, QLatin1Char('.')) + QLatin1Char('b')));
	QElapsedTimer timer;
	timer.start();
	CHECK(!filter.matches(row));
	CHECK(timer.elapsed() < 1000);
}

void modelTests() {
	Settings settings("");
	settings.load();
	Theme theme(settings, false);
	MessageModel model(theme);
	CHECK_EQ(model.rowCount(), 0);
	CHECK_EQ(model.columnCount(), static_cast<int>(ColumnCount));
	CHECK(!model.row(0) && !model.row(-1));
	CHECK_EQ(model.rowOf(nullptr), -1);
	CHECK(!model.index(0, 0).data().isValid());

	auto change = model.add(makeMessages(1, 100));
	CHECK_EQ(change.added, 100);
	CHECK_EQ(change.removed, 0);
	CHECK_EQ(model.rowCount(), 100);
	CHECK_EQ(model.index(0, ColumnNumber).data().toString(), QStringLiteral("1"));
	CHECK_EQ(model.index(0, ColumnDirection).data().toString(), QStringLiteral("In"));
	CHECK_EQ(model.index(99, ColumnMessage).data().toString(), QStringLiteral("text number 100"));
	CHECK(model.index(0, 0).data(Qt::ForegroundRole).value<QColor>() == theme.color(Role::Timestamp));
	CHECK(model.index(0, ColumnProtocol).data(Qt::ForegroundRole).value<QColor>() == theme.color(Role::Adc));
	CHECK(model.index(1, ColumnProtocol).data(Qt::ForegroundRole).value<QColor>() == theme.color(Role::Nmdc));
	CHECK_EQ(model.headerData(ColumnNumber, Qt::Horizontal, Qt::DisplayRole).toString(), QStringLiteral("#"));
	CHECK(!model.headerData(ColumnCount, Qt::Horizontal, Qt::DisplayRole).isValid());
	CHECK(!model.headerData(0, Qt::Vertical, Qt::DisplayRole).isValid());

	// What there is to choose from, in the order of people: 10.0.0.2 before 10.0.0.10.
	const auto addresses = model.choices(FilterField::Address);
	CHECK_EQ(addresses.size(), qsizetype(20));
	CHECK_EQ(addresses.mid(0, 4).join(QLatin1Char(' ')), QStringLiteral("10.0.0.0 10.0.0.1 10.0.0.2 10.0.0.3"));
	CHECK_EQ(addresses.last(), QStringLiteral("10.0.0.19"));
	CHECK_EQ(model.choices(FilterField::Protocol).join(QLatin1Char(' ')), QStringLiteral("ADC NMDC"));
	CHECK_EQ(model.choices(FilterField::Port).join(QLatin1Char(' ')), QStringLiteral("411"));

	MessageFilter filter;
	filter.fields[static_cast<std::size_t>(FilterField::Protocol)] = QStringLiteral("adc");
	model.setFilter(filter);
	CHECK_EQ(model.rowCount(), 50);
	CHECK_EQ(model.captured(), std::size_t(100));
	filter.text = QStringLiteral("NUMBER 1");
	model.setFilter(filter);
	CHECK_EQ(model.rowCount(), 6);     // 1, 11, 13, ... 19
	change = model.add(makeMessages(111, 2));
	CHECK_EQ(change.added, 1);
	CHECK_EQ(model.rowCount(), 7);
	const auto* kept = model.row(6);
	CHECK_EQ(model.rowOf(kept), 6);
	filter.text = QStringLiteral("number 2");
	model.setFilter(filter);
	CHECK_EQ(model.rowOf(kept), -1);
	filter = MessageFilter();
	filter.setRegex(QStringLiteral("r 1\\d$"));
	model.setFilter(filter);
	CHECK_EQ(model.rowCount(), 10);
	filter.setRegex(QStringLiteral("(x)"));
	model.setFilter(filter);
	CHECK_EQ(model.rowCount(), 0);
	model.setFilter(MessageFilter());
	CHECK_EQ(model.rowCount(), 102);

	// Messages that are removed are gone from the choices, too.
	std::vector<int> some;
	for(int i = 0; i < model.rowCount(); ++i) {
		if(model.row(i)->text[ColumnAddress] == QLatin1String("10.0.0.2")) some.push_back(i);
	}
	model.forget(some);
	CHECK_EQ(model.captured(), 102 - some.size());
	CHECK(!model.choices(FilterField::Address).contains(QStringLiteral("10.0.0.2")));
	model.forget({ -1, 5000 });
	CHECK_EQ(model.captured(), 102 - some.size());
	model.clear();
	CHECK_EQ(model.rowCount(), 0);
	CHECK(model.choices(FilterField::Peer).isEmpty());

	// There is a limit to what is kept, and the oldest go. The filter sees every second message.
	filter = MessageFilter();
	filter.fields[static_cast<std::size_t>(FilterField::Protocol)] = QStringLiteral("NMDC");
	model.setFilter(filter);
	model.add(makeMessages(1, static_cast<int>(HISTORY_MESSAGES)));
	CHECK_EQ(model.evicted(), uint64_t(0));
	change = model.add(makeMessages(HISTORY_MESSAGES + 1, 10));
	CHECK_EQ(change.added, 5);
	CHECK_EQ(change.removed, 5);
	CHECK_EQ(model.captured(), HISTORY_MESSAGES);
	CHECK_EQ(model.evicted(), uint64_t(10));
	CHECK_EQ(model.index(0, ColumnNumber).data().toString(), QStringLiteral("12"));
	// More at once than there is room for.
	model.add(makeMessages(HISTORY_MESSAGES + 11, static_cast<int>(HISTORY_MESSAGES) + 100));
	CHECK_EQ(model.captured(), HISTORY_MESSAGES);
	CHECK_EQ(model.rowCount(), static_cast<int>(HISTORY_MESSAGES) / 2);
	CHECK_EQ(model.choices(FilterField::Protocol).size(), qsizetype(2));
	// And a limit by size.
	model.clear();
	std::deque<CapturedMessage> large;
	for(int i = 0; i < 400; ++i) large.push_back(makeMessage(static_cast<uint64_t>(i), "ADC", "BMSG", "", "", std::string(64 * 1024, 'x')));
	model.add(std::move(large));
	CHECK(model.captured() < 300 && model.captured() > 200);
	// A cell does not get all of a long line.
	CHECK(model.index(0, ColumnMessage).data().toString().size() == 0);     // (the filter wants NMDC)
	model.setFilter(MessageFilter());
	CHECK(model.index(0, ColumnMessage).data().toString().size() <= 1000);
}

Role roleAt(const QString& text, const QString& part) {
	const auto where = text.indexOf(part);
	CHECK(where >= 0);
	for(const auto& span : inspectorSpans(text)) {
		if(where >= span.begin && where + part.size() <= span.begin + span.length) return span.role;
	}
	return Role::InspectorText;
}

void inspectorTests() {
	const auto result = analyze("ADC", "BINF AAAB IDXXXX NINick:\\sName I4192.0.2.1 VE1:2");
	MessageRow row;
	row.details = QString::fromStdString(formatDetails(result)).remove(QLatin1Char('\r'));
	row.validation = QString::fromStdString(statusName(result.status));
	row.text[ColumnAddress] = QStringLiteral("192.0.2.1");
	row.text[ColumnPort] = QStringLiteral("411");
	row.text[ColumnPeer] = QStringLiteral("User a\nValidation: Valid");
	row.note = QStringLiteral("cut");
	const auto text = inspectorText(row);
	CHECK(text.startsWith(QStringLiteral("Protocol: ADC\nAddress: 192.0.2.1\nPort: 411\nPeer: User a?Validation: Valid\nCapture: cut\nCommand: ")));

	CHECK(roleAt(text, QStringLiteral("Protocol:")) == Role::InspectorLabel);
	CHECK(roleAt(text, QStringLiteral("ADC")) == Role::Adc);
	CHECK(roleAt(text, QStringLiteral("Fields:")) == Role::InspectorHeading);
	CHECK(roleAt(text, QStringLiteral("192.0.2.1")) == Role::InspectorValue);
	// A value may have the signs in it that the text is built with.
	const auto made = QStringLiteral("Protocol: NMDC\nValidation: Invalid\nSummary: a: b\n\nFields:\n  NI \u2014 Nick: x \u2014 y: z\n      Explained: here\n"
		"  Only name: v \u2014 w: x\n\nWarnings:\n  \u2022 Not: good\n\nRaw (sensitive values redacted):\nFields:\nWarnings:");
	CHECK(roleAt(made, QStringLiteral("NMDC")) == Role::Nmdc);
	CHECK(roleAt(made, QStringLiteral("Invalid")) == Role::InspectorError);
	CHECK(roleAt(made, QStringLiteral("a: b")) == Role::InspectorValue);
	CHECK(roleAt(made, QStringLiteral("NI")) == Role::InspectorFieldCode);
	CHECK(roleAt(made, QStringLiteral("Nick:")) == Role::InspectorLabel);
	CHECK(roleAt(made, QStringLiteral("x \u2014 y: z")) == Role::InspectorValue);
	CHECK(roleAt(made, QStringLiteral("Explained: here")) == Role::InspectorText);
	CHECK(roleAt(made, QStringLiteral("Only name:")) == Role::InspectorLabel);
	CHECK(roleAt(made, QStringLiteral("v \u2014 w: x")) == Role::InspectorValue);
	CHECK(roleAt(made, QStringLiteral("Not: good")) == Role::InspectorWarning);
	// The raw line is an error as a whole, and nothing in it is a heading.
	const auto spans = inspectorSpans(made);
	CHECK(spans.back().role == Role::InspectorError && spans[spans.size() - 2].role == Role::InspectorError);
	CHECK(inspectorSpans(QString()).empty());
	qsizetype end = 0;
	for(const auto& span : spans) {
		CHECK(span.begin >= end && span.length > 0);
		end = span.begin + span.length;
	}
	CHECK(end <= made.size());
	// Any text gives parts that are in it.
	const QString pieces[] = { QStringLiteral("\n"), QStringLiteral(" "), QStringLiteral(":"), QStringLiteral(" \u2014 "), QStringLiteral("Fields:"),
		QStringLiteral("a"), QStringLiteral("Warnings:"), QStringLiteral("Validation: "), QStringLiteral("Raw (redaction disabled):") };
	unsigned seed = 1;
	for(int round = 0; round < 3000; ++round) {
		QString any;
		for(int i = 0; i < 12; ++i) {
			seed = seed * 1103515245u + 12345u;
			any += pieces[(seed >> 16) % 9];
		}
		end = 0;
		bool good = true;
		for(const auto& span : inspectorSpans(any)) {
			good = good && span.begin >= end && span.length > 0;
			end = span.begin + span.length;
		}
		good = good && end <= any.size();
		if(!good) std::cerr << "text: " << any.toStdString() << "\n";
		CHECK(good);
	}

	// The widget has the text as it is, whatever it looks like.
	Settings settings("");
	Theme theme(settings, false);
	Inspector inspector(theme);
	row.details = QStringLiteral("Protocol: <b>bold</b>\nRaw (redaction disabled):\n<img src='http://example.com/x'> & <script>");
	inspector.explain(&row);
	CHECK_EQ(inspector.toPlainText(), inspectorText(row));
	inspector.recolor();
	CHECK_EQ(inspector.toPlainText(), inspectorText(row));
	inspector.explain(nullptr);
	CHECK(inspector.toPlainText().startsWith(QStringLiteral("Select a captured message")));
}

void settingsTests() {
	forget();
	Settings first("");
	first.load();
	CHECK_EQ(first.timestampFormat(), std::string(DEFAULT_TIMESTAMP_FORMAT));
	CHECK(!first.dark() && first.followNewest() && !first.alwaysOnTop() && first.windowOpen() && !first.showSensitive());
	CHECK(first.columns(ColumnCount).empty());
	CHECK_EQ(storage.writes, 0);

	first.setTimestampFormat("%H:%M");
	first.setShowSensitive(true);
	first.setQueueMessages(1);
	first.setQueueMemoryMiB(1000);
	first.setClipboardMiB(8);
	first.setDark(true);
	first.setFollowNewest(false);
	first.setAlwaysOnTop(true);
	first.setWindowOpen(false);
	first.setFilter(FilterField::Peer, "all:");
	first.setRegex("^B");
	first.setWindowSize({ 900, 600, false });
	first.setWindowSize({ 2000, 1500, true });
	first.setInspectorShare(50);
	first.setColumns({ { 1, 10 }, { 0, 100 } });
	first.palette().set(Role::Adc, true, 0x123456);

	Settings second("");
	second.load();
	CHECK_EQ(second.timestampFormat(), std::string("%H:%M"));
	CHECK(second.showSensitive());
	CHECK_EQ(second.queueMessages(), QUEUE_MESSAGES.lowest);
	CHECK_EQ(second.queueMemoryMiB(), QUEUE_MEMORY_MIB.highest);
	CHECK_EQ(second.clipboardMiB(), 8);
	CHECK(second.dark() == std::optional<bool>(true));
	CHECK(!second.followNewest() && second.alwaysOnTop() && !second.windowOpen());
	CHECK_EQ(second.filter(FilterField::Peer), std::string("all:"));
	CHECK(second.filter(FilterField::Port).empty());
	CHECK_EQ(second.regex(), std::string("^B"));
	CHECK(second.windowSize().width == 900 && second.windowSize().height == 600 && second.windowSize().maximized);
	CHECK_EQ(second.inspectorShare(), 50);
	const auto columns = second.columns(2);
	CHECK(columns.size() == 2 && columns[0].index == 1 && columns[0].width == 20 && columns[1].width == 100);
	CHECK(second.columns(3).empty());
	CHECK_EQ(second.palette().get(Role::Adc, true), Rgb(0x123456));
	CHECK_EQ(second.palette().get(Role::Adc, false), roleInfo(Role::Adc).light);
	second.palette().reset(Role::Adc, true);
	CHECK(!isStored("palette_dark_adc"));
	second.setDark(false);
	first.load();
	CHECK(first.dark() == std::optional<bool>(false));
	second.setDark(std::nullopt);
	first.load();
	CHECK(!first.dark());

	// What somebody else may have stored.
	for(const char* columnsText : { "0:10", "0:10,0:10", "0:10,2:10", "0:10;1:10", "a", "0:10,1:10,", "1:10,0:", "-1:10,0:10" }) {
		host::setString("columns", columnsText);
		const auto read = second.columns(2);
		CHECK(read.empty() || (read.size() == 2 && read[0].index != read[1].index));
	}
	host::setString("dark_mode", "yes");
	host::setString("window_width", "x");
	host::setInt("window_height", -5);
	host::setInt("log", 5);
	host::setString("filter_ip", "value:a\nb");
	host::setString("timestamp_format", "%Q");
	first.load();
	CHECK(!first.dark());
	CHECK(first.windowSize().width == 1180 && first.windowSize().height == 420);
	CHECK(first.log().empty() && first.logPath().empty());
	CHECK_EQ(first.filter(FilterField::Address), std::string("a?b"));
	CHECK_EQ(first.timestampFormat(), std::string(DEFAULT_TIMESTAMP_FORMAT));
	// Of a log with a name that is refused, nothing is kept.
	CHECK(!first.setLog("../x").empty());
	CHECK(first.log().empty());
	CHECK_EQ(storage.mistakes, 0);
}

void windowTests(bool own) {
	forget();
	Bench bench(own);
	auto& window = *bench.window;
	window.reveal(true);
	CHECK(window.isVisible());
	CHECK_EQ(window.windowTitle(), QStringLiteral("Protocol Analyzer ") + QLatin1String(VERSION));
	CHECK(!window.testAttribute(Qt::WA_QuitOnClose));
	settle();
	// The inspector has its share of the window, whatever the height is.
	const auto share = [&] {
		const auto sizes = window.findChild<QSplitter*>()->sizes();
		return static_cast<double>(sizes[1]) / (sizes[0] + sizes[1]);
	};
	CHECK(std::abs(share() - 0.35) < 0.02);
	window.resize(window.width(), 1400);
	settle();
	CHECK(std::abs(share() - 0.35) < 0.02);
	window.resize(window.width(), 700);
	settle();
	CHECK(std::abs(share() - 0.35) < 0.02);
	CHECK(bench.hasLabel(QStringLiteral("0 shown")));
	// (It depends on the font.)
	CHECK(window.minimumSizeHint().width() <= 130 * window.fontMetrics().averageCharWidth());
	CHECK(bench.inspected().startsWith(QStringLiteral("Select a captured")));

	bench.engine.write(makeEvent("BMSG AAAB hello\\sworld"));
	bench.engine.write(makeEvent("$MyPass secret", true, "NMDC"));
	bench.engine.write(makeEvent("garbage <b>x</b>"));
	CHECK(until([&] { return bench.shown() == 3; }));
	CHECK_EQ(bench.cell(0, ColumnCommand), QStringLiteral("BMSG"));
	CHECK_EQ(bench.cell(1, ColumnDirection), QStringLiteral("Out"));
	CHECK(!bench.cell(1, ColumnMessage).contains(QStringLiteral("secret")));
	CHECK(bench.hasLabel(QStringLiteral("3 shown · 3 captured")));

	// Choosing explains.
	auto& list = bench.list();
	bench.choose(0);
	CHECK(bench.inspected().contains(QStringLiteral("hello")));
	CHECK(bench.inspected().contains(QStringLiteral("Peer: Hub <adcs://hub.example:5000>")));
	list.selectAll();
	CHECK(bench.inspected().contains(QStringLiteral("hello")));
	QGuiApplication::clipboard()->clear();
	QKeyEvent copy(QEvent::KeyPress, Qt::Key_C, Qt::ControlModifier);
	QCoreApplication::sendEvent(&list, &copy);
	const auto copied = QGuiApplication::clipboard()->text();
	CHECK_EQ(copied.count(QLatin1Char('\n')), qsizetype(2));
	CHECK(copied.contains(QStringLiteral("192.0.2.10:5000 (Hub <adcs://hub.example:5000>): BMSG AAAB")));

	// A search waits for a pause in the typing, and keeps the chosen message.
	auto* search = findNamed<QLineEdit>(window, "Search");
	auto* regex = findNamed<QLineEdit>(window, "Regular expression");
	bench.choose(0);
	search->setText(QStringLiteral("HELLO"));
	CHECK_EQ(bench.shown(), 3);
	CHECK(until([&] { return bench.shown() == 1; }));
	CHECK(list.selectionModel()->isSelected(list.model()->index(0, 0)));
	CHECK(bench.hasLabel(QStringLiteral("Filtered view")));
	search->setText(QStringLiteral("nothing has this"));
	CHECK(until([&] { return bench.shown() == 0; }));
	CHECK(bench.inspected().startsWith(QStringLiteral("Select a captured")));
	search->clear();
	CHECK(until([&] { return bench.shown() == 3; }));
	regex->setText(QStringLiteral("^BMSG"));
	Q_EMIT regex->editingFinished();
	CHECK_EQ(bench.shown(), 1);
	CHECK_EQ(bench.settings.regex(), std::string("^BMSG"));
	regex->setText(QStringLiteral("(a+)+"));
	Q_EMIT regex->editingFinished();
	CHECK_EQ(bench.shown(), 0);
	CHECK(bench.hasLabel(QStringLiteral("not valid")));
	CHECK_EQ(bench.settings.regex(), std::string("^BMSG"));
	CHECK(regex->palette().color(QPalette::Text) != search->palette().color(QPalette::Text));
	CHECK(regex->palette().color(QPalette::Base) == search->palette().color(QPalette::Base));
	auto* reset = findText<QPushButton>(window, "Reset filters");
	CHECK(reset->isEnabled());
	reset->click();
	CHECK_EQ(bench.shown(), 3);
	CHECK(!reset->isEnabled());
	CHECK(bench.settings.regex().empty());
	CHECK(regex->palette().color(QPalette::Text) == search->palette().color(QPalette::Text));

	// A filter offers what there is, and stays what it is when that is gone.
	auto* box = findNamed<QComboBox>(window, "All commands");
	CHECK_EQ(box->count(), 1);
	box->showPopup();
	CHECK(box->count() >= 3);
	box->hidePopup();
	const int message = box->findData(QStringLiteral("BMSG"));
	CHECK(message > 0);
	box->setCurrentIndex(message);
	Q_EMIT box->activated(message);
	CHECK_EQ(bench.shown(), 1);
	CHECK_EQ(bench.settings.filter(FilterField::Command), std::string("BMSG"));
	findText<QPushButton>(window, "Clear history")->click();
	CHECK_EQ(bench.shown(), 0);
	CHECK(bench.hasLabel(QStringLiteral("0 shown · 0 captured")));
	box->showPopup();
	box->hidePopup();
	CHECK_EQ(box->currentData().toString(), QStringLiteral("BMSG"));
	bench.engine.write(makeEvent("BMSG AAAB again"));
	bench.engine.write(makeEvent("BINF AAAB NIx"));
	CHECK(until([&] { return bench.hasLabel(QStringLiteral("1 shown · 2 captured")); }));
	CHECK_EQ(bench.cell(0, ColumnNumber), QStringLiteral("0"));
	reset->click();

	// With "Follow newest" the end stays in view, and without it, what is there.
	for(int i = 0; i < 300; ++i) bench.engine.write(makeEvent("BMSG AAAB n" + std::to_string(i)));
	CHECK(until([&] { return bench.shown() == 302; }));
	auto* bar = list.verticalScrollBar();
	CHECK(bar->maximum() > 0);
	CHECK_EQ(bar->value(), bar->maximum());
	auto* follow = findText<QCheckBox>(window, "Follow newest");
	follow->setChecked(false);
	CHECK(!bench.settings.followNewest());
	bar->setValue(100);
	const auto top = list.indexAt(QPoint(5, 5)).row();
	for(int i = 0; i < 100; ++i) bench.engine.write(makeEvent("BMSG AAAB m" + std::to_string(i)));
	CHECK(until([&] { return bench.shown() == 402; }));
	CHECK_EQ(bar->value(), 100);
	CHECK_EQ(list.indexAt(QPoint(5, 5)).row(), top);

	// Removing.
	bench.choose(5);
	QKeyEvent remove(QEvent::KeyPress, Qt::Key_Delete, Qt::NoModifier);
	QCoreApplication::sendEvent(&list, &remove);
	CHECK_EQ(bench.shown(), 401);
	CHECK_EQ(bar->value(), 100);

	// The menus are there without an event loop of their own.
	list.selectAll();
	Q_EMIT list.customContextMenuRequested(QPoint(20, 20));
	QMenu* menu = nullptr;
	CHECK(until([&] { return (menu = qobject_cast<QMenu*>(QApplication::activePopupWidget())) != nullptr; }));
	if(menu) {
		CHECK(menu->actions().size() >= 7);
		menu->actions().first()->trigger();
		menu->close();
	}
	CHECK_EQ(QGuiApplication::clipboard()->text().count(QLatin1Char('\n')), qsizetype(400));
	CHECK(until([&] { return !QApplication::activePopupWidget() && window.findChildren<QMenu*>().isEmpty(); }));

	// What the user arranged is stored, a moment later.
	window.resize(1000, 700);
	list.header()->resizeSection(ColumnPeer, 222);
	list.header()->moveSection(list.header()->visualIndex(ColumnPeer), 0);
	CHECK(until([&] { return bench.settings.windowSize().width == 1000 && !bench.settings.columns(ColumnCount).empty(); }));
	const auto columns = bench.settings.columns(ColumnCount);
	CHECK(columns.size() == ColumnCount && columns[0].index == ColumnPeer && columns[0].width == 222);

	findText<QCheckBox>(window, "Always on top")->setChecked(true);
	CHECK(window.isVisible() && window.windowFlags().testFlag(Qt::WindowStaysOnTopHint) && bench.settings.alwaysOnTop());
	findText<QCheckBox>(window, "Always on top")->setChecked(false);
	CHECK(window.isVisible() && !window.windowFlags().testFlag(Qt::WindowStaysOnTopHint));

	// Closed by the user it stays closed at the next start; closed by a program that ends it does not. Messages are kept meanwhile.
	window.close();
	CHECK(!window.isVisible() && !bench.settings.windowOpen());
	bench.engine.write(makeEvent("BMSG AAAB hidden"));
	CHECK(until([&] { return bench.shown() == 402; }));
	window.reveal(false);
	CHECK(window.isVisible() && bench.settings.windowOpen());
	if(!own) {
		QEvent quit(QEvent::Quit);
		QCoreApplication::sendEvent(qApp, &quit);
		CHECK(quit.isAccepted());
		CHECK(!window.isVisible() && bench.settings.windowOpen());
		settle();
		window.reveal(true);
	}
	window.dismiss();
	CHECK(!window.isVisible() && !bench.settings.windowOpen());

	// Another window takes over where this one was.
	Bench next(own);
	next.window->reveal(false);
	// (As wide as it was, if the screen is.)
	CHECK_EQ(next.window->width(), std::max(next.window->minimumSizeHint().width(),
		std::min(1000, static_cast<int>(next.window->screen()->availableGeometry().width() * 0.95))));
	CHECK_EQ(next.list().header()->visualIndex(ColumnPeer), 0);
	CHECK_EQ(next.list().header()->sectionSize(ColumnPeer), 222);
	CHECK(!findText<QCheckBox>(*next.window, "Follow newest")->isChecked());
	CHECK_EQ(storage.mistakes, 0);
}

void copyLimitTests() {
	forget();
	Bench bench;
	bench.settings.setClipboardMiB(1);
	bench.settings.setQueueMemoryMiB(64);
	bench.engine.configure(bench.settings.capture());
	bench.window->reveal(true);
	for(int i = 0; i < 20; ++i) bench.engine.write(makeEvent("BMSG AAAB " + std::string(60000, 'a')));
	CHECK(until([&] { return bench.shown() == 20; }));
	bench.list().selectAll();
	QKeyEvent copy(QEvent::KeyPress, Qt::Key_C, Qt::ControlModifier);
	QCoreApplication::sendEvent(&bench.list(), &copy);
	const auto size = QGuiApplication::clipboard()->text().size();
	CHECK(size > 400000 && size < 512 * 1024);
	auto* box = bench.window->findChild<QMessageBox*>();
	CHECK(box && box->isVisible());
	// (It stays open: the window goes with it, as when the plugin is stopped.)
}

void preferencesTests(const std::filesystem::path& folder) {
	forget();
	Bench bench;
	bench.window->reveal(true);
	bench.window->openPreferences();
	bench.window->openPreferences();
	CHECK_EQ(bench.window->findChildren<QDialog*>().size(), qsizetype(1));
	auto& dialog = *bench.window->findChild<QDialog*>();
	CHECK(dialog.isVisible());

	auto edits = dialog.findChildren<QLineEdit*>();
	QLineEdit *timestamp = nullptr, *log = nullptr;
	for(auto* edit : edits) {
		if(edit->text() == QLatin1String(DEFAULT_TIMESTAMP_FORMAT)) timestamp = edit;
		if(edit->placeholderText() == QLatin1String("No log file")) log = edit;
	}
	CHECK(timestamp && log);
	timestamp->setText(QStringLiteral("%H"));
	Q_EMIT timestamp->editingFinished();
	CHECK_EQ(bench.settings.timestampFormat(), std::string("%H"));
	timestamp->setText(QStringLiteral("%Q"));
	Q_EMIT timestamp->editingFinished();
	CHECK_EQ(bench.settings.timestampFormat(), std::string(DEFAULT_TIMESTAMP_FORMAT));
	CHECK_EQ(timestamp->text(), QString::fromLatin1(DEFAULT_TIMESTAMP_FORMAT));

	const auto file = folder / "analyzer.log";
	log->setText(QString::fromStdString(file.u8string()));
	Q_EMIT log->editingFinished();
	CHECK_EQ(bench.settings.log(), file.u8string());
	bench.engine.write(makeEvent("BMSG AAAB logged"));
	CHECK(until([&] { return bench.shown() == 1; }));
	CHECK(std::filesystem::exists(file) && std::filesystem::file_size(file) > 20);
	log->setText(QStringLiteral("../up.log"));
	Q_EMIT log->editingFinished();
	CHECK_EQ(bench.settings.log(), file.u8string());
	bool said = false;
	for(auto* label : dialog.findChildren<QLabel*>()) said = said || (label->isVisible() && label->text().startsWith(QStringLiteral("Not used: ")));
	CHECK(said);
	// Done does not pass over it: the window would be gone with what it says.
	dialog.findChild<QTabWidget*>()->setCurrentIndex(1);
	findText<QPushButton>(dialog, "Done")->click();
	CHECK(dialog.isVisible());
	CHECK_EQ(dialog.findChild<QTabWidget*>()->currentIndex(), 0);
	CHECK(dialog.focusWidget() == log);
	CHECK_EQ(log->text(), QStringLiteral("../up.log"));
	log->clear();
	Q_EMIT log->editingFinished();
	CHECK(bench.settings.log().empty());

	findText<QCheckBox>(dialog, "Show sensitive values (disable redaction)")->setChecked(true);
	CHECK(bench.settings.showSensitive());
	bench.engine.write(makeEvent("$MyPass secret", true, "NMDC"));
	CHECK(until([&] { return bench.shown() == 2; }));
	CHECK(bench.cell(1, ColumnMessage).contains(QStringLiteral("secret")));
	int numbers = 0;
	for(auto* number : dialog.findChildren<QSpinBox*>()) {
		number->setValue(number->maximum());
		++numbers;
	}
	CHECK_EQ(numbers, 3);
	CHECK_EQ(bench.settings.queueMessages(), QUEUE_MESSAGES.highest);
	CHECK_EQ(bench.settings.queueMemoryMiB(), QUEUE_MEMORY_MIB.highest);
	CHECK_EQ(bench.settings.clipboardMiB(), CLIPBOARD_MIB.highest);

	// The look.
	dialog.findChild<QTabWidget*>()->setCurrentIndex(1);
	QComboBox *appearance = nullptr, *edited = nullptr;
	for(auto* box : dialog.findChildren<QComboBox*>()) (box->count() == 3 ? appearance : edited) = box;
	appearance->setCurrentIndex(2);
	CHECK(bench.settings.dark() == std::optional<bool>(true));
	CHECK(bench.window->palette().color(QPalette::Window).lightness() < 60);
	CHECK(edited->currentData().toBool());
	appearance->setCurrentIndex(1);
	CHECK(bench.window->palette().color(QPalette::Window).lightness() > 200);
	appearance->setCurrentIndex(0);
	CHECK(!bench.settings.dark());

	auto* roles = dialog.findChild<QListWidget*>();
	CHECK_EQ(roles->count(), static_cast<int>(ROLE_COUNT));
	roles->setCurrentRow(static_cast<int>(Role::Background));
	edited->setCurrentIndex(bench.window->palette().color(QPalette::Window).lightness() < 128 ? 1 : 0);
	auto* reset = findText<QPushButton>(dialog, "Reset");
	CHECK(!reset->isEnabled());
	findText<QPushButton>(dialog, "Change…")->click();
	auto* chooser = dialog.findChild<QColorDialog*>();
	CHECK(chooser && chooser->isVisible());
	findText<QPushButton>(dialog, "Change…")->click();
	CHECK_EQ(dialog.findChildren<QColorDialog*>().size(), qsizetype(1));
	if(chooser) {
		chooser->setCurrentColor(QColor(1, 2, 3));
		chooser->accept();
	}
	CHECK(reset->isEnabled());
	CHECK(bench.list().palette().color(QPalette::Base) == QColor(1, 2, 3));
	reset->click();
	CHECK(!reset->isEnabled());
	CHECK(bench.list().palette().color(QPalette::Base) != QColor(1, 2, 3));

	// The plugin stops while a chooser is open.
	CHECK(until([&] { return dialog.findChildren<QColorDialog*>().isEmpty(); }));
	for(auto* button : dialog.findChildren<QPushButton*>()) {
		if(button->text().contains(QStringLiteral("Browse"))) button->click();
	}
	CHECK(dialog.findChild<QFileDialog*>() != nullptr);
	settle(20);
}

/** The ways out of the preferences, and a log file that was stored on another system. */
void leavePreferencesTests() {
	const auto openOne = [](Bench& bench) {
		bench.window->openPreferences();
		auto* dialog = bench.window->findChild<QDialog*>();
		CHECK(dialog && dialog->isVisible());
		return dialog;
	};
	const auto complains = [](QDialog& dialog) {
		for(auto* label : dialog.findChildren<QLabel*>()) {
			if(label->isVisible() && label->text().startsWith(QStringLiteral("Not used: "))) return true;
		}
		return false;
	};
	const auto isGone = [](Bench& bench) { return until([&] { return bench.window->findChild<QDialog*>() == nullptr; }); };

	forget();
	{
		std::lock_guard<std::mutex> lock(storage.mutex);
		storage.values["log"] = std::string("../elsewhere.log");
	}
	Bench bench;
	bench.window->reveal(true);
	auto* dialog = openOne(bench);
	CHECK(complains(*dialog));
	findText<QPushButton>(*dialog, "Done")->click();
	CHECK(dialog->isVisible());
	dialog->reject();
	CHECK(isGone(bench));

	dialog = openOne(bench);
	QLineEdit* log = nullptr;
	for(auto* edit : dialog->findChildren<QLineEdit*>()) if(edit->placeholderText() == QLatin1String("No log file")) log = edit;
	CHECK(log != nullptr);
	log->clear();
	findText<QPushButton>(*dialog, "Done")->click();
	CHECK(isGone(bench));
	CHECK(bench.settings.log().empty());
	dialog = openOne(bench);
	CHECK(!complains(*dialog));
	findText<QPushButton>(*dialog, "Done")->click();
	CHECK(isGone(bench));
}

void stopTests() {
	// A window with everything in use goes at any time.
	for(int round = 0; round < 15; ++round) {
		forget();
		Bench bench;
		bench.window->reveal(round % 2);
		for(int i = 0; i < 200; ++i) bench.engine.write(makeEvent("BMSG AAAB n" + std::to_string(i)));
		until([&] { return bench.shown() > 0; }, 500);
		bench.list().selectAll();
		switch(round % 5) {
		case 0: Q_EMIT bench.list().customContextMenuRequested(QPoint(10, 10)); break;
		case 1: bench.window->findChild<QComboBox*>()->showPopup(); break;
		case 2:
			bench.window->openPreferences();
			bench.window->findChild<QDialog*>()->findChildren<QLineEdit*>().first()->setFocus();
			break;
		case 3: findNamed<QLineEdit>(*bench.window, "Search")->setFocus(); findNamed<QLineEdit>(*bench.window, "Search")->setText(QStringLiteral("n1")); break;
		default: findNamed<QLineEdit>(*bench.window, "Regular expression")->setFocus(); findNamed<QLineEdit>(*bench.window, "Regular expression")->setText(QStringLiteral("n2"));
		}
		settle(round);
	}
	CHECK(QApplication::topLevelWidgets().isEmpty());
	for(auto* left : QApplication::topLevelWidgets()) std::cerr << "left: " << left->metaObject()->className() << "\n";
}

void speedTest() {
	forget();
	Bench bench;
	bench.settings.setQueueMessages(QUEUE_MESSAGES.highest);
	bench.settings.setQueueMemoryMiB(64);
	bench.engine.configure(bench.settings.capture());
	bench.window->reveal(true);
	QElapsedTimer timer, step;
	timer.start();
	for(int i = 0; i < 25000; ++i) bench.engine.write(makeEvent("BMSG AAAB message\\snumber\\s" + std::to_string(i)));
	qint64 longest = 0;
	until([&] {
		longest = std::max(longest, step.isValid() ? step.elapsed() : 0);
		step.start();
		return bench.hasLabel(QStringLiteral("5,000 evicted"));
	}, 20000);
	CHECK(bench.hasLabel(QStringLiteral("20,000 shown · 20,000 captured · 5,000 evicted")));
	std::cerr << "25000 messages in " << timer.elapsed() << " ms, at most " << longest << " ms without the interface\n";
}

// ---- pictures

void takePictures(const QString& folder) {
	for(const bool dark : { false, true }) {
		forget();
		Bench bench(true);
		bench.settings.setDark(dark);
		bench.window->openPreferences();
		auto* dialog = bench.window->findChild<QDialog*>();
		auto* tabs = dialog->findChild<QTabWidget*>();
		for(auto* box : dialog->findChildren<QComboBox*>()) {
			if(box->count() == 3) box->setCurrentIndex(0), box->setCurrentIndex(dark ? 2 : 1);
		}
		const auto name = [&](const char* what) { return folder + QLatin1Char('/') + QLatin1String(what) + (dark ? QStringLiteral("-dark.png") : QStringLiteral("-light.png")); };
		bench.window->reveal(true);
		settle();
		bench.window->grab().save(name("empty"));
		bench.engine.write(makeEvent("ISUP ADBASE ADTIGR ADUCM0"));
		bench.engine.write(makeEvent("IINF CT32 VEADCH++\\s2.12 NIExample\\sHub DEA\\shub", false));
		bench.engine.write(makeEvent("HSUP ADBASE ADTIGR", true));
		bench.engine.write(makeEvent("BINF AAAB IDABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFG NIAlice SL4 SS123456789 SF1234 HN1 HR0 HO0 VENoxDC++\\s0.1 US1048576 SUTCP4,UDP4 I4192.0.2.77 U41412"));
		bench.engine.write(makeEvent("BMSG AAAB Hello\\severybody,\\show\\sis\\sit\\sgoing?"));
		bench.engine.write(makeEvent("$Search 192.0.2.5:412 F?T?0?9?TTH:ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFG", false, "NMDC"));
		bench.engine.write(makeEvent("$MyPass secret", true, "NMDC"));
		bench.engine.write(makeEvent("$SR Bob file.iso\x05" "123456 2/4\x05TTH:ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFG (192.0.2.1:411)", false, "UDP"));
		bench.engine.write(makeEvent("BINF AAA", false));
		bench.engine.write(makeEvent("something else", false, "Unknown"));
		until([&] { return bench.shown() == 10; });
		bench.choose(3);
		settle();
		bench.window->grab().save(name("window"));
		dialog->grab().save(name("capture"));
		tabs->setCurrentIndex(1);
		settle();
		dialog->grab().save(name("look"));
	}
}

} // unnamed namespace

int main(int argc, char** argv) {
	QApplication app(argc, argv);
	app.setQuitOnLastWindowClosed(false);
#ifdef _WIN32
	// (Without a screen, Qt takes the first font that it finds.)
	app.setFont(QFont(QStringLiteral("Segoe UI"), 9));
#endif
	const auto table = makeHost();
	host::attach(dcapi2::Host(nullptr, &table));
	if(argc == 3 && std::string(argv[1]) == "--pictures") {
		takePictures(QString::fromLocal8Bit(argv[2]));
		return 0;
	}
	const auto folder = std::filesystem::temp_directory_path() / ("analyzer-ui-" + std::to_string(QCoreApplication::applicationPid()));
	std::filesystem::create_directories(folder);

	const std::pair<const char*, std::function<void ()>> tests[] = {
		{ "filter", filterTests }, { "model", modelTests }, { "inspector", inspectorTests }, { "settings", settingsTests },
		{ "window", [] { windowTests(false); } }, { "copy limit", copyLimitTests }, { "preferences", [&] { preferencesTests(folder); } },
		{ "leaving the preferences", leavePreferencesTests },
		{ "stop", stopTests }, { "speed", speedTest },
		// The last one: it changes the look of the application.
		{ "own window", [] { windowTests(true); } }
	};
	for(const auto& [name, test] : tests) {
		const int before = failures;
		QElapsedTimer timer;
		timer.start();
		std::cerr << "[ RUN ] " << name << std::endl;
		test();
		settle(1);
		std::cerr << (failures == before ? "[  OK ] " : "[FAIL ] ") << name << " (" << timer.elapsed() << " ms)" << std::endl;
	}
	host::detach();
	std::error_code ignored;
	std::filesystem::remove_all(folder, ignored);
	std::cout << (failures ? "FAILED" : "ok") << ": " << checks << " checks, " << failures << " failures\n";
	return failures ? 1 : 0;
}

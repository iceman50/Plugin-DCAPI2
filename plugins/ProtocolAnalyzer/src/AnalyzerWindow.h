/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * What the window does goes back to the DevPlugin example of DC++, Copyright (C) 2012 Jacek Sieka, GPL-2.0-or-later.
 */

#ifndef PROTOCOL_ANALYZER_ANALYZER_WINDOW_H
#define PROTOCOL_ANALYZER_ANALYZER_WINDOW_H

#include "MessageModel.h"
#include "Settings.h"
#include "Theme.h"

#include <QPointer>
#include <QTimer>
#include <QWidget>

#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QSplitter;

namespace protocol_analyzer {

class CaptureEngine;
class FilterBox;
class Inspector;
class MessageList;
class PreferencesDialog;

/**
 * The window: the captured messages, what they are narrowed down by, and the explanation of the chosen one.
 *
 * It takes its messages from the engine whenever takeNews() is called, also while it is hidden. Nothing in here
 * opens a nested event loop, because the plugin can be stopped at any time (see QtRuntime.h).
 */
class AnalyzerWindow : public QWidget {
public:
	/** `ownApplication`: see Theme. */
	AnalyzerWindow(Settings& settings, CaptureEngine& engine, bool ownApplication);
	~AnalyzerWindow() override;

	/** Show it. `activate`: the user asked for it, so it also comes to the front. */
	void reveal(bool activate);
	/** Close it. It stays closed at the next start, as when the user closes it. */
	void dismiss();
	void openPreferences();
	/** The engine has something new. */
	void takeNews();

protected:
	bool event(QEvent* event) override;
	bool eventFilter(QObject* watched, QEvent* event) override;
	void closeEvent(QCloseEvent* event) override;
	void resizeEvent(QResizeEvent* event) override;

private:
	QWidget* filterBar();
	QWidget* statusBar();
	void setUpColumns(bool stored);

	void applyFilter();
	void applyRegex();
	void resetFilters();

	/** The message that the inspector explains, or null. */
	const MessageRow* chosen() const;
	std::vector<int> selectedRows() const;
	void showChosen();

	void copyMessages();
	void copyColumn(int column);
	void copyDetails();
	void copyRows(const std::vector<int>& rows, const std::function<QString (const MessageRow&)>& line);
	void forgetSelected();
	void clearHistory();
	void openDocumentation();
	void showMenu(const QPoint& where);
	void showHeaderMenu(const QPoint& where);

	void setOnTop(bool on);
	void retheme();
	void updateStatus();
	void saveLayout();

	Settings& settings;
	CaptureEngine& engine;
	const bool ownApplication;
	Theme theme;
	MessageModel model;

	std::array<FilterBox*, FILTER_FIELDS> boxes {};
	QLineEdit* search = nullptr;
	QLineEdit* regex = nullptr;
	QPushButton* reset = nullptr;
	QSplitter* splitter = nullptr;
	MessageList* list = nullptr;
	Inspector* inspector = nullptr;
	QLabel* status = nullptr;
	QPointer<PreferencesDialog> preferences;

	QTimer searchDelay, saveDelay, themeDelay;
	bool placed = false, programEnds = false;
	uint64_t dropped = 0, droppedBytes = 0, evictedBefore = 0;
	std::string logProblem;
};

} // namespace protocol_analyzer

#endif

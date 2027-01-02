/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_PREFERENCES_DIALOG_H
#define PROTOCOL_ANALYZER_PREFERENCES_DIALOG_H

#include "Settings.h"

#include <QDialog>
#include <QPointer>

#include <functional>
#include <string>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QTabWidget;

namespace protocol_analyzer {

class Theme;

/** The settings of the plugin. What is changed here holds right away. */
class PreferencesDialog : public QDialog {
public:
	struct Changed {
		/** Something that the capture engine has to know. */
		std::function<void ()> capture;
		/** Something that one sees. */
		std::function<void ()> look;
	};

	PreferencesDialog(Settings& settings, const Theme& theme, Changed changed, QWidget* parent = nullptr);
	~PreferencesDialog() override;

	/** The colors around are others. */
	void retheme();

protected:
	/** With a log file that cannot be used it stays open, and says so. */
	void accept() override;
	void done(int result) override;

private:
	QWidget* capturePage();
	QWidget* colorsPage();

	void applyTimestamp();
	void applyLog();
	void showLogProblem(const std::string& problem);
	void showTimestamp();
	void browse();

	bool editsDark() const;
	Role chosenRole() const;
	void showColors();
	void changeColor();

	Settings& settings;
	const Theme& theme;
	const Changed changed;

	QTabWidget* tabs = nullptr;
	QLineEdit* timestamp = nullptr;
	QLabel* timestampExample = nullptr;
	QLineEdit* log = nullptr;
	QLabel* logProblem = nullptr;
	QComboBox* appearance = nullptr;
	QComboBox* edited = nullptr;
	QListWidget* roles = nullptr;
	QPushButton* change = nullptr;
	QPushButton* reset = nullptr;
	QPushButton* resetAll = nullptr;
	// At most one of them is open: the chooser of a color, or of a file.
	QPointer<QDialog> chooser;
};

} // namespace protocol_analyzer

#endif

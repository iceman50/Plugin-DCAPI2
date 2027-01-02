/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_THEME_H
#define PROTOCOL_ANALYZER_THEME_H

#include "Settings.h"

#include <QColor>
#include <QPalette>

class QWidget;

namespace protocol_analyzer {

/**
 * The colors of the window: the user's palette for the messages, and a light and a dark look for everything around them.
 *
 * With a high contrast set up in Windows, every color is the system's.
 */
class Theme {
public:
	/** `ownApplication`: the QApplication is the plugin's, so its style and its palette are the plugin's to set. In the program's own
	QApplication only the plugin's windows are touched. */
	Theme(const Settings& settings, bool ownApplication);

	/** Look again at the settings and at the system. Returns whether anything is different. */
	bool refresh();

	bool dark() const noexcept { return isDark; }
	QColor color(Role role) const;
	const QPalette& palette() const noexcept { return around; }
	QColor muted() const { return around.color(QPalette::PlaceholderText); }
	QColor good() const;
	QColor bad() const;

	/** The palettes of the list, its header and the inspector. */
	QPalette listPalette() const;
	QPalette headerPalette() const;
	QPalette inspectorPalette() const;

private:
	bool systemIsDark() const;

	const Settings& settings;
	const bool ownApplication;
	bool isDark = false, highContrast = false;
	QPalette around;
	// What color() gave the last time, to see a change of one color.
	QList<QRgb> known;
};

} // namespace protocol_analyzer

#endif

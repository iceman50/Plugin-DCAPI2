/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "Theme.h"

#include <QApplication>
#include <QStyleFactory>
#include <QStyleHints>

#ifdef _WIN32
#include <windows.h>
#endif

namespace protocol_analyzer {

namespace {

QColor mixed(const QColor& a, const QColor& b, int percentOfB) {
	const auto mix = [percentOfB](int x, int y) { return x + (y - x) * percentOfB / 100; };
	return QColor(mix(a.red(), b.red()), mix(a.green(), b.green()), mix(a.blue(), b.blue()));
}

struct Look {
	QRgb window, panel, text, muted, accent, border, alternate;
};
constexpr Look LIGHT { 0xfff6f8fb, 0xffffffff, 0xff1e293b, 0xff64748b, 0xff2563eb, 0xffcbd5e1, 0xfff8fafc };
constexpr Look DARK { 0xff0f172a, 0xff1e293b, 0xffe2e8f0, 0xff94a3b8, 0xff2563eb, 0xff475569, 0xff182235 };

QPalette paletteOf(const Look& look) {
	const QColor window(look.window), panel(look.panel), text(look.text), muted(look.muted), accent(look.accent), border(look.border);
	QPalette palette;
	palette.setColor(QPalette::Window, window);
	palette.setColor(QPalette::WindowText, text);
	palette.setColor(QPalette::Base, panel);
	palette.setColor(QPalette::AlternateBase, QColor(look.alternate));
	palette.setColor(QPalette::Text, text);
	palette.setColor(QPalette::PlaceholderText, muted);
	palette.setColor(QPalette::Button, panel);
	palette.setColor(QPalette::ButtonText, text);
	palette.setColor(QPalette::BrightText, Qt::white);
	palette.setColor(QPalette::ToolTipBase, panel);
	palette.setColor(QPalette::ToolTipText, text);
	palette.setColor(QPalette::Highlight, accent);
	palette.setColor(QPalette::HighlightedText, Qt::white);
	palette.setColor(QPalette::Link, mixed(accent, text, 20));
	palette.setColor(QPalette::Light, mixed(panel, Qt::white, 12));
	palette.setColor(QPalette::Midlight, mixed(panel, border, 30));
	palette.setColor(QPalette::Mid, border);
	palette.setColor(QPalette::Dark, mixed(border, Qt::black, 30));
	palette.setColor(QPalette::Shadow, Qt::black);
	for(const auto role : { QPalette::WindowText, QPalette::Text, QPalette::ButtonText }) {
		palette.setColor(QPalette::Disabled, role, mixed(text, window, 55));
	}
	palette.setColor(QPalette::Disabled, QPalette::Highlight, border);
	return palette;
}

#ifdef _WIN32

bool contrastWanted() {
	HIGHCONTRASTW contrast {};
	contrast.cbSize = sizeof(contrast);
	return ::SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(contrast), &contrast, 0) && (contrast.dwFlags & HCF_HIGHCONTRASTON);
}

QColor systemColor(int index) {
	const auto value = ::GetSysColor(index);
	return QColor(GetRValue(value), GetGValue(value), GetBValue(value));
}

QPalette contrastPalette() {
	const auto window = systemColor(COLOR_WINDOW), text = systemColor(COLOR_WINDOWTEXT), gray = systemColor(COLOR_GRAYTEXT);
	QPalette palette(systemColor(COLOR_BTNTEXT), systemColor(COLOR_BTNFACE), text, text, text, text, text, window, window);
	palette.setColor(QPalette::AlternateBase, window);
	palette.setColor(QPalette::ToolTipBase, window);
	palette.setColor(QPalette::ToolTipText, text);
	palette.setColor(QPalette::PlaceholderText, gray);
	palette.setColor(QPalette::Highlight, systemColor(COLOR_HIGHLIGHT));
	palette.setColor(QPalette::HighlightedText, systemColor(COLOR_HIGHLIGHTTEXT));
	palette.setColor(QPalette::Link, systemColor(COLOR_HOTLIGHT));
	for(const auto role : { QPalette::WindowText, QPalette::Text, QPalette::ButtonText }) palette.setColor(QPalette::Disabled, role, gray);
	return palette;
}

#else

// (Linux desktops have no such switch that Qt tells of. Their high contrast is a theme, and the user's own colors are there for the rest.)
bool contrastWanted() { return false; }
QPalette contrastPalette() { return QPalette(); }

#endif

} // unnamed namespace

Theme::Theme(const Settings& from, bool own) : settings(from), ownApplication(own) {
	if(ownApplication) {
		if(auto* fusion = QStyleFactory::create(QStringLiteral("Fusion"))) QApplication::setStyle(fusion);
	}
	refresh();
}

bool Theme::systemIsDark() const {
	// The program's windows look as the user wants them in the program; without any, the desktop says it.
	return ownApplication ? QGuiApplication::styleHints()->colorScheme() == Qt::ColorScheme::Dark :
		QApplication::palette().color(QPalette::Window).lightness() < 128;
}

bool Theme::refresh() {
	const auto before = around;
	const auto colorsBefore = known;
	const bool wasDark = isDark;

	highContrast = contrastWanted();
	const auto wanted = settings.dark();
	if(ownApplication) {
		// The title bar goes by this.
		auto* hints = QGuiApplication::styleHints();
		if(wanted && !highContrast) hints->setColorScheme(*wanted ? Qt::ColorScheme::Dark : Qt::ColorScheme::Light);
		else hints->unsetColorScheme();
	}
	isDark = wanted ? *wanted : systemIsDark();
	around = highContrast ? contrastPalette() : paletteOf(isDark ? DARK : LIGHT);
	known.clear();
	for(const auto& info : paletteRoles()) known.append(color(info.role).rgb());
	if(around == before && known == colorsBefore && isDark == wasDark) return false;
	if(ownApplication) QApplication::setPalette(around);
	return true;
}

QColor Theme::color(Role role) const {
	if(!highContrast) return QColor(static_cast<QRgb>(0xff000000 | settings.palette().get(role, isDark)));
	switch(role) {
	case Role::Background: case Role::AlternateBackground: case Role::InspectorBackground: return around.color(QPalette::Base);
	case Role::SelectionBackground: return around.color(QPalette::Highlight);
	case Role::SelectionText: return around.color(QPalette::HighlightedText);
	case Role::HeaderBackground: return around.color(QPalette::Button);
	case Role::HeaderText: return around.color(QPalette::ButtonText);
	default: return around.color(QPalette::Text);
	}
}

QColor Theme::good() const { return color(Role::InspectorValid); }
QColor Theme::bad() const { return color(Role::InspectorError); }

QPalette Theme::listPalette() const {
	auto palette = around;
	palette.setColor(QPalette::Base, color(Role::Background));
	palette.setColor(QPalette::AlternateBase, color(Role::AlternateBackground));
	palette.setColor(QPalette::Text, color(Role::Text));
	palette.setColor(QPalette::Highlight, color(Role::SelectionBackground));
	palette.setColor(QPalette::HighlightedText, color(Role::SelectionText));
	return palette;
}

QPalette Theme::headerPalette() const {
	auto palette = around;
	palette.setColor(QPalette::Button, color(Role::HeaderBackground));
	palette.setColor(QPalette::Window, color(Role::HeaderBackground));
	palette.setColor(QPalette::ButtonText, color(Role::HeaderText));
	palette.setColor(QPalette::WindowText, color(Role::HeaderText));
	return palette;
}

QPalette Theme::inspectorPalette() const {
	auto palette = around;
	palette.setColor(QPalette::Base, color(Role::InspectorBackground));
	palette.setColor(QPalette::Text, color(Role::InspectorText));
	palette.setColor(QPalette::Highlight, color(Role::SelectionBackground));
	palette.setColor(QPalette::HighlightedText, color(Role::SelectionText));
	return palette;
}

} // namespace protocol_analyzer

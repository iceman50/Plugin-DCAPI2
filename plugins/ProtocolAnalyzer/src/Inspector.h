/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_INSPECTOR_H
#define PROTOCOL_ANALYZER_INSPECTOR_H

#include "MessageModel.h"

#include <QString>
#include <QTextEdit>

#include <vector>

namespace protocol_analyzer {

/** What the inspector says about a message: the analysis, and where the message came from. */
QString inspectorText(const MessageRow& row);

/** A part of that text with a color of its own. */
struct InspectorSpan {
	qsizetype begin = 0, length = 0;
	Role role = Role::InspectorText;
	bool bold = false;
};
/** The parts in their order. What is between them has the color of plain text. */
std::vector<InspectorSpan> inspectorSpans(const QString& text);

/** The explanation of one message. */
class Inspector : public QTextEdit {
public:
	explicit Inspector(const Theme& theme, QWidget* parent = nullptr);

	/** Null: nothing is selected. */
	void explain(const MessageRow* row);
	/** The colors are others. */
	void recolor();

protected:
	void mousePressEvent(QMouseEvent* event) override;

private:
	void render();

	const Theme& theme;
	QString text;
};

} // namespace protocol_analyzer

#endif

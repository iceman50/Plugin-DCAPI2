/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "Inspector.h"
#include "TextConv.h"
#include "Theme.h"

#include <QFont>
#include <QMouseEvent>
#include <QScrollBar>
#include <QTextCursor>
#include <QTextDocument>

#include <algorithm>

namespace protocol_analyzer {

namespace {

constexpr std::size_t MAX_METADATA_BYTES = 4096;

/** What came with a message from outside, such as the name of a peer, as a part of one line: it cannot make itself look like another
line of the analysis. */
QString oneLine(const QString& value) {
	return QString::fromStdString(sanitizeDisplayText(value.toStdString(), MAX_METADATA_BYTES));
}

Role validationRole(QStringView value) {
	return value == QLatin1String("Valid") ? Role::InspectorValid : value == QLatin1String("Invalid") ? Role::InspectorError : Role::InspectorWarning;
}

} // unnamed namespace

QString inspectorText(const MessageRow& row) {
	auto text = row.details.isEmpty() ? QStringLiteral("Analysis unavailable.") : row.details;
	auto origin = QStringLiteral("\nAddress: ") + oneLine(row.text[ColumnAddress]) + QStringLiteral("\nPort: ") + oneLine(row.text[ColumnPort]) +
		QStringLiteral("\nPeer: ") + oneLine(row.text[ColumnPeer]);
	if(!row.note.isEmpty()) origin += QStringLiteral("\nCapture: ") + oneLine(row.note);
	// The protocol stays the first line, and the rest of the analysis comes below.
	const auto firstEnd = text.indexOf(QLatin1Char('\n'));
	text.insert(firstEnd < 0 ? text.size() : firstEnd, origin);
	return text;
}

std::vector<InspectorSpan> inspectorSpans(const QString& text) {
	enum class Section { Metadata, Fields, Warnings, Raw };
	std::vector<InspectorSpan> spans;
	auto section = Section::Metadata;
	auto raw = Role::InspectorRaw;
	const auto add = [&spans](qsizetype begin, qsizetype end, Role role, bool bold) {
		if(begin < end) spans.push_back({ begin, end - begin, role, bold });
	};

	for(qsizetype begin = 0; begin < text.size();) {
		auto end = text.indexOf(QLatin1Char('\n'), begin);
		if(end < 0) end = text.size();
		const auto line = QStringView(text).mid(begin, end - begin);
		if(section != Section::Raw && line == QLatin1String("Fields:")) {
			add(begin, end, Role::InspectorHeading, true);
			section = Section::Fields;
		} else if(section != Section::Raw && line == QLatin1String("Warnings:")) {
			add(begin, end, Role::InspectorWarning, true);
			section = Section::Warnings;
		} else if(section != Section::Raw && (line == QLatin1String("Raw (sensitive values redacted):") || line == QLatin1String("Raw (redaction disabled):"))) {
			add(begin, end, Role::InspectorHeading, true);
			section = Section::Raw;
		} else if(section == Section::Raw) {
			add(begin, end, raw, false);
		} else if(section == Section::Warnings) {
			add(begin, end, Role::InspectorWarning, false);
		} else {
			// "  CODE — name: value" among the fields, with an explanation that is indented more below it, and "name: value" above them.
			auto name = begin;
			while(name < end && text[name].isSpace()) ++name;
			const bool explanation = section == Section::Fields && name - begin > 2;
			const auto colon = explanation ? -1 : line.indexOf(QLatin1Char(':'), name - begin);
			if(colon >= 0 && section == Section::Fields) {
				const auto dash = line.indexOf(QStringView(u" \u2014 "), name - begin);
				if(dash >= 0 && dash < colon) {
					add(name, begin + dash, Role::InspectorFieldCode, true);
					name = begin + dash + 3;
				}
			}
			if(colon >= 0) {
				const auto afterColon = begin + colon + 1;
				const auto value = std::min(end, afterColon + (afterColon < end && text[afterColon] == QLatin1Char(' ') ? 1 : 0));
				add(name, afterColon, Role::InspectorLabel, true);
				const auto label = QStringView(text).mid(name, begin + colon - name), content = QStringView(text).mid(value, end - value);
				auto role = Role::InspectorValue;
				if(section == Section::Metadata && label == QLatin1String("Validation")) {
					role = validationRole(content);
					raw = rawRole(content, Role::InspectorRaw);
				} else if(section == Section::Metadata && label == QLatin1String("Protocol")) {
					role = protocolRole(content, Role::InspectorValue);
				}
				add(value, end, role, role != Role::InspectorValue);
			}
		}
		begin = end + 1;
	}
	return spans;
}

Inspector::Inspector(const Theme& colors, QWidget* parent) : QTextEdit(parent), theme(colors) {
	setReadOnly(true);
	setAcceptRichText(false);
	setUndoRedoEnabled(false);
	setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
	setWordWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
	document()->setDocumentMargin(8);
	setAccessibleName(QStringLiteral("Inspector"));
	explain(nullptr);
}

void Inspector::explain(const MessageRow* row) {
	auto next = row ? inspectorText(*row) : QStringLiteral("Select a captured message to decode its fields.");
	if(next == text) return;
	text = std::move(next);
	render();
}

void Inspector::recolor() {
	const auto position = verticalScrollBar()->value();
	render();
	verticalScrollBar()->setValue(position);
}

void Inspector::render() {
	setPalette(theme.inspectorPalette());
	const auto format = [this](Role role, bool bold) {
		QTextCharFormat result;
		result.setForeground(theme.color(role));
		if(bold) result.setFontWeight(QFont::DemiBold);
		return result;
	};
	const auto plain = format(Role::InspectorText, false);
	// (Text with formats, never HTML: the text is what somebody else sent.)
	clear();
	QTextCursor cursor(document());
	cursor.beginEditBlock();
	qsizetype done = 0;
	for(const auto& span : inspectorSpans(text)) {
		if(span.begin > done) cursor.insertText(text.mid(done, span.begin - done), plain);
		cursor.insertText(text.mid(span.begin, span.length), format(span.role, span.bold));
		done = span.begin + span.length;
	}
	if(done < text.size()) cursor.insertText(text.mid(done), plain);
	cursor.endEditBlock();
	moveCursor(QTextCursor::Start);
	verticalScrollBar()->setValue(0);
}

void Inspector::mousePressEvent(QMouseEvent* event) {
	// Selected text could be dragged away from here. Dragging runs an event loop of its own, and nothing here may (see QtRuntime.h), so a
	// press on a selection begins a new one.
	if(event->button() == Qt::LeftButton && !(event->modifiers() & Qt::ShiftModifier)) {
		auto cursor = textCursor();
		if(cursor.hasSelection()) {
			cursor.clearSelection();
			setTextCursor(cursor);
		}
	}
	QTextEdit::mousePressEvent(event);
}

} // namespace protocol_analyzer

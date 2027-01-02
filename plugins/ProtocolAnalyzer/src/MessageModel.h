/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_MESSAGE_MODEL_H
#define PROTOCOL_ANALYZER_MESSAGE_MODEL_H

#include "CaptureEngine.h"
#include "Settings.h"

#include <QAbstractTableModel>
#include <QHash>
#include <QRegularExpression>
#include <QString>
#include <QStringList>

#include <array>
#include <cstdint>
#include <deque>
#include <memory>
#include <vector>

namespace protocol_analyzer {

class Theme;

enum Column {
	ColumnTime,
	ColumnNumber,
	ColumnDirection,
	ColumnProtocol,
	ColumnCommand,
	ColumnCategory,
	ColumnAddress,
	ColumnPort,
	ColumnPeer,
	ColumnSummary,
	ColumnMessage,
	ColumnCount
};

struct ColumnInfo {
	const char* title;
	int width;
};
const ColumnInfo& columnInfo(int column) noexcept;

/** The color of a protocol by its name. */
Role protocolRole(QStringView protocol, Role other);
/** The color of a line as it came, by what the analysis says of it. */
Role rawRole(QStringView validation, Role valid);

/** One message as the window shows it. */
struct MessageRow {
	std::array<QString, ColumnCount> text;
	QString details, validation, note;
	bool outgoing = false;
	std::size_t bytes = 0;
};

/** What the user wants to see. Everything has to fit: each field that has a value, the text, and the regular expression. */
class MessageFilter {
public:
	static constexpr int MAX_TEXT = 512;
	static constexpr int MAX_REGEX = 256;

	/** Empty: any value. */
	std::array<QString, FILTER_FIELDS> fields;
	/** Somewhere in a column, in any case. */
	QString text;

	/** Returns false when the pattern is not one that is allowed; nothing matches then. An empty one is none. */
	bool setRegex(const QString& pattern);
	const QString& regex() const noexcept { return pattern; }
	bool regexValid() const noexcept { return valid; }

	bool active() const;
	bool matches(const MessageRow& row) const;

	/** Whether a pattern is in the part of the syntax that always matches quickly: characters, ".", classes, "^" and "$", and the usual
	escapes. Without repetition, groups and alternatives there is nothing to try again and again in a line that somebody made for that. */
	static bool isSafeRegex(const QString& pattern);

private:
	QString pattern;
	QRegularExpression expression;
	bool valid = true;
};

/** The captured messages, of which the view sees those that match the filter. */
class MessageModel : public QAbstractTableModel {
public:
	explicit MessageModel(const Theme& theme, QObject* parent = nullptr);

	int rowCount(const QModelIndex& parent = QModelIndex()) const override;
	int columnCount(const QModelIndex& parent = QModelIndex()) const override;
	QVariant data(const QModelIndex& index, int role) const override;
	QVariant headerData(int section, Qt::Orientation orientation, int role) const override;

	/** What add() did to the rows that the view sees: how many came at the end, and how many went at the start. */
	struct Change {
		int added = 0, removed = 0;
	};
	Change add(std::deque<CapturedMessage> messages);
	void clear();
	/** Forget the messages in these rows of the view. */
	void forget(const std::vector<int>& rows);

	const MessageFilter& filter() const noexcept { return wanted; }
	void setFilter(const MessageFilter& filter);

	/** The message of a row that the view sees, or null. */
	const MessageRow* row(int number) const;
	/** The row of a message, or -1 when the view does not see it. */
	int rowOf(const MessageRow* message) const;

	std::size_t captured() const noexcept { return history.size(); }
	uint64_t evicted() const noexcept { return thrownAway; }
	/** The values of a field that the messages have, sorted. */
	QStringList choices(FilterField field) const;
	/** The colors are others. */
	void recolor();

private:
	Role roleOf(const MessageRow& row, int column) const;
	void count(const MessageRow& row, int by);
	void rebuild();

	const Theme& theme;
	MessageFilter wanted;
	std::deque<std::unique_ptr<MessageRow>> history;
	std::deque<MessageRow*> visible;
	std::size_t historyBytes = 0;
	uint64_t thrownAway = 0;
	std::array<QHash<QString, int>, FILTER_FIELDS> seen;
};

} // namespace protocol_analyzer

#endif

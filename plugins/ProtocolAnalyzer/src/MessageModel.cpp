/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "MessageModel.h"
#include "Theme.h"

#include <algorithm>
#include <unordered_set>
#include <utility>

namespace protocol_analyzer {

namespace {

constexpr ColumnInfo COLUMNS[] = {
	{ "Timestamp", 135 },
	{ "#", 55 },
	{ "Direction", 62 },
	{ "Protocol", 62 },
	{ "Command", 88 },
	{ "Category", 96 },
	{ "Address", 115 },
	{ "Port", 52 },
	{ "Peer", 150 },
	{ "Summary", 250 },
	{ "Raw", 360 }
};
static_assert(sizeof(COLUMNS) / sizeof(COLUMNS[0]) == ColumnCount, "every column has a title");

// The column with the value of each filter.
constexpr Column FILTER_COLUMNS[] = { ColumnProtocol, ColumnAddress, ColumnPort, ColumnPeer, ColumnCommand, ColumnCategory };
static_assert(sizeof(FILTER_COLUMNS) / sizeof(FILTER_COLUMNS[0]) == FILTER_FIELDS, "every filter has a column");

/** More than fits in a cell. A line can have 64 KiB, and laying all of it out for every repaint takes its time. */
constexpr int CELL_TEXT = 1000;
/** How much of a text the regular expression looks at. */
constexpr int REGEX_TEXT = 4096;

QString text(const std::string& utf8) { return QString::fromUtf8(utf8.data(), static_cast<qsizetype>(utf8.size())); }

std::unique_ptr<MessageRow> makeRow(const CapturedMessage& message) {
	auto row = std::make_unique<MessageRow>();
	row->text[ColumnTime] = text(message.timestamp);
	row->text[ColumnNumber] = QString::number(message.number);
	row->text[ColumnDirection] = message.outgoing ? QStringLiteral("Out") : QStringLiteral("In");
	row->text[ColumnProtocol] = text(message.protocol);
	row->text[ColumnCommand] = text(message.command);
	row->text[ColumnCategory] = text(message.category);
	row->text[ColumnAddress] = text(message.ip);
	row->text[ColumnPort] = QString::number(message.port);
	row->text[ColumnPeer] = text(message.peer);
	row->text[ColumnSummary] = text(message.summary);
	row->text[ColumnMessage] = text(message.message);
	row->details = text(message.details);
	row->details.remove(QLatin1Char('\r'));
	row->validation = text(message.validation);
	row->note = text(message.note);
	row->outgoing = message.outgoing;
	qsizetype characters = row->details.size() + row->validation.size() + row->note.size();
	for(const auto& cell : row->text) characters += cell.size();
	row->bytes = sizeof(MessageRow) + static_cast<std::size_t>(characters) * sizeof(QChar) + (ColumnCount + 3) * 24;
	return row;
}

/** Whether a comes before b for somebody who looks for it in a list: "a10" after "a9", and "B" beside "b". */
bool comesBefore(const QString& a, const QString& b) {
	const auto isDigit = [](QChar c) { return c >= QLatin1Char('0') && c <= QLatin1Char('9'); };
	qsizetype i = 0, j = 0;
	while(i < a.size() && j < b.size()) {
		if(isDigit(a[i]) && isDigit(b[j])) {
			// Without the zeros before them, the longer number is the larger one.
			while(i < a.size() && a[i] == QLatin1Char('0')) ++i;
			while(j < b.size() && b[j] == QLatin1Char('0')) ++j;
			auto endOfA = i, endOfB = j;
			while(endOfA < a.size() && isDigit(a[endOfA])) ++endOfA;
			while(endOfB < b.size() && isDigit(b[endOfB])) ++endOfB;
			if(endOfA - i != endOfB - j) return endOfA - i < endOfB - j;
			if(const auto compared = QStringView(a).mid(i, endOfA - i).compare(QStringView(b).mid(j, endOfB - j))) return compared < 0;
			i = endOfA;
			j = endOfB;
		} else {
			const auto x = a[i++].toCaseFolded(), y = b[j++].toCaseFolded();
			if(x != y) return x < y;
		}
	}
	if(a.size() - i != b.size() - j) return a.size() - i < b.size() - j;
	return a < b;
}

} // unnamed namespace

const ColumnInfo& columnInfo(int column) noexcept { return COLUMNS[column]; }

Role protocolRole(QStringView protocol, Role other) {
	return protocol == QLatin1String("ADC") ? Role::Adc : protocol == QLatin1String("NMDC") ? Role::Nmdc :
		protocol == QLatin1String("UDP") ? Role::Udp : other;
}

Role rawRole(QStringView validation, Role valid) {
	return validation == QLatin1String("Invalid") ? Role::InspectorError :
		validation == QLatin1String("Warning") ? Role::InspectorWarning : valid;
}

// ---- the filter

bool MessageFilter::isSafeRegex(const QString& pattern) {
	if(pattern.size() > MAX_REGEX) return false;
	// (The names of classes and the characters that a letter cannot say by itself. Everything else with a letter or a digit, such as \1, \Q
	// and \K, is refused: what it does to the rest of the pattern is not followed here.)
	static const QString letters = QStringLiteral("dDwWsSbBtnrfv");
	bool inClass = false;
	for(qsizetype i = 0; i < pattern.size(); ++i) {
		const auto c = pattern[i];
		if(c == QLatin1Char('\\')) {
			if(++i >= pattern.size()) return false;
			const auto escaped = pattern[i];
			if(escaped.unicode() >= 0x80 || (escaped.isLetterOrNumber() && !letters.contains(escaped))) return false;
		} else if(inClass) {
			if(c == QLatin1Char(']')) inClass = false;
		} else if(c == QLatin1Char('[')) {
			inClass = true;
		} else if(QStringLiteral("()|{}*+?").contains(c)) {
			return false;
		}
	}
	return !inClass;
}

bool MessageFilter::setRegex(const QString& next) {
	pattern = next;
	valid = isSafeRegex(next);
	expression = QRegularExpression();
	if(valid && !next.isEmpty()) {
		expression.setPattern(next);
		valid = expression.isValid();
		if(valid) expression.optimize();
	}
	return valid;
}

bool MessageFilter::active() const {
	return !text.isEmpty() || !pattern.isEmpty() || std::any_of(fields.begin(), fields.end(), [](const QString& value) { return !value.isEmpty(); });
}

bool MessageFilter::matches(const MessageRow& row) const {
	for(std::size_t i = 0; i < FILTER_FIELDS; ++i) {
		if(!fields[i].isEmpty() && fields[i].compare(row.text[FILTER_COLUMNS[i]], Qt::CaseInsensitive) != 0) return false;
	}
	if(!valid) return false;
	const auto anywhere = [&row](auto&& fits) { return fits(row.validation) || std::any_of(row.text.begin(), row.text.end(), fits); };
	if(!text.isEmpty() && !anywhere([this](const QString& value) { return value.contains(text, Qt::CaseInsensitive); })) return false;
	return pattern.isEmpty() || anywhere([this](const QString& value) {
		return expression.matchView(QStringView(value).left(REGEX_TEXT)).hasMatch();
	});
}

// ---- the model

MessageModel::MessageModel(const Theme& colors, QObject* parent) : QAbstractTableModel(parent), theme(colors) { }

int MessageModel::rowCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : static_cast<int>(visible.size()); }

int MessageModel::columnCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : ColumnCount; }

const MessageRow* MessageModel::row(int number) const {
	return number >= 0 && number < static_cast<int>(visible.size()) ? visible[static_cast<std::size_t>(number)] : nullptr;
}

int MessageModel::rowOf(const MessageRow* message) const {
	const auto found = std::find(visible.begin(), visible.end(), message);
	return message && found != visible.end() ? static_cast<int>(found - visible.begin()) : -1;
}

Role MessageModel::roleOf(const MessageRow& row, int column) const {
	switch(column) {
	case ColumnTime: return Role::Timestamp;
	case ColumnNumber: return Role::Counter;
	case ColumnDirection: return row.outgoing ? Role::Outgoing : Role::Incoming;
	case ColumnProtocol: return protocolRole(row.text[ColumnProtocol], Role::Unknown);
	case ColumnAddress: return Role::Address;
	case ColumnPort: return Role::Port;
	case ColumnPeer: return Role::Peer;
	case ColumnSummary: return Role::Message;
	case ColumnMessage: return rawRole(row.validation, Role::Message);
	default: return Role::Text;
	}
}

QVariant MessageModel::data(const QModelIndex& index, int role) const {
	const auto* message = index.isValid() && index.column() < ColumnCount ? row(index.row()) : nullptr;
	if(!message) return QVariant();
	switch(role) {
	case Qt::DisplayRole: return message->text[static_cast<std::size_t>(index.column())].left(CELL_TEXT);
	case Qt::ForegroundRole: return theme.color(roleOf(*message, index.column()));
	default: return QVariant();
	}
}

QVariant MessageModel::headerData(int section, Qt::Orientation orientation, int role) const {
	if(orientation != Qt::Horizontal || section < 0 || section >= ColumnCount) return QVariant();
	if(role == Qt::DisplayRole) return QString::fromLatin1(columnInfo(section).title);
	if(role == Qt::TextAlignmentRole) return int(Qt::AlignVCenter | Qt::AlignLeft);
	return QVariant();
}

void MessageModel::count(const MessageRow& row, int by) {
	for(std::size_t i = 0; i < FILTER_FIELDS; ++i) {
		const auto& value = row.text[FILTER_COLUMNS[i]];
		if(value.isEmpty()) continue;
		auto& number = seen[i][value];
		number += by;
		if(number <= 0) seen[i].remove(value);
	}
}

MessageModel::Change MessageModel::add(std::deque<CapturedMessage> messages) {
	Change change;
	std::vector<MessageRow*> shown;
	while(!messages.empty()) {
		auto row = makeRow(messages.front());
		messages.pop_front();
		historyBytes += row->bytes;
		count(*row, 1);
		if(wanted.matches(*row)) shown.push_back(row.get());
		history.push_back(std::move(row));
	}
	if(!shown.empty()) {
		change.added = static_cast<int>(shown.size());
		const auto first = static_cast<int>(visible.size());
		beginInsertRows(QModelIndex(), first, first + change.added - 1);
		visible.insert(visible.end(), shown.begin(), shown.end());
		endInsertRows();
	}

	// The oldest go. They are in the same order in both lists, so those that are seen are the first ones there, too.
	std::size_t old = 0, oldSeen = 0, bytes = historyBytes;
	while(old < history.size() && (history.size() - old > HISTORY_MESSAGES || bytes > HISTORY_BYTES)) {
		const auto& row = history[old++];
		bytes -= std::min(bytes, row->bytes);
		count(*row, -1);
		if(oldSeen < visible.size() && visible[oldSeen] == row.get()) ++oldSeen;
	}
	if(oldSeen) {
		change.removed = static_cast<int>(oldSeen);
		beginRemoveRows(QModelIndex(), 0, change.removed - 1);
		visible.erase(visible.begin(), visible.begin() + static_cast<std::ptrdiff_t>(oldSeen));
		endRemoveRows();
	}
	history.erase(history.begin(), history.begin() + static_cast<std::ptrdiff_t>(old));
	historyBytes = bytes;
	thrownAway += old;
	return change;
}

void MessageModel::clear() {
	beginResetModel();
	visible.clear();
	history.clear();
	historyBytes = 0;
	thrownAway = 0;
	for(auto& values : seen) values.clear();
	endResetModel();
}

void MessageModel::forget(const std::vector<int>& rows) {
	std::unordered_set<const MessageRow*> gone;
	for(const auto number : rows) {
		if(const auto* message = row(number)) gone.insert(message);
	}
	if(gone.empty()) return;
	beginResetModel();
	visible.clear();
	for(const auto& row : history) {
		if(!gone.count(row.get())) continue;
		historyBytes -= std::min(historyBytes, row->bytes);
		count(*row, -1);
	}
	history.erase(std::remove_if(history.begin(), history.end(),
		[&gone](const std::unique_ptr<MessageRow>& row) { return gone.count(row.get()) != 0; }), history.end());
	rebuild();
	endResetModel();
}

void MessageModel::setFilter(const MessageFilter& filter) {
	beginResetModel();
	wanted = filter;
	rebuild();
	endResetModel();
}

void MessageModel::rebuild() {
	visible.clear();
	for(const auto& row : history) {
		if(wanted.matches(*row)) visible.push_back(row.get());
	}
}

QStringList MessageModel::choices(FilterField field) const {
	auto values = seen[static_cast<std::size_t>(field)].keys();
	std::sort(values.begin(), values.end(), comesBefore);
	// (The filter does not look at the case either.)
	values.erase(std::unique(values.begin(), values.end(),
		[](const QString& a, const QString& b) { return a.compare(b, Qt::CaseInsensitive) == 0; }), values.end());
	return values;
}

void MessageModel::recolor() {
	if(!visible.empty()) Q_EMIT dataChanged(index(0, 0), index(rowCount() - 1, ColumnCount - 1), { Qt::ForegroundRole });
}

} // namespace protocol_analyzer

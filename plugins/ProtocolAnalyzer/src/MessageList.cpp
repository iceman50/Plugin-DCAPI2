/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "MessageList.h"
#include "MessageModel.h"

#include <QAbstractItemView>
#include <QHeaderView>
#include <QHelpEvent>
#include <QKeyEvent>
#include <QPainter>
#include <QStyledItemDelegate>
#include <QToolTip>
#include <QWheelEvent>

#include <algorithm>
#include <utility>

namespace protocol_analyzer {

namespace {

constexpr int TOOLTIP_TEXT = 600;

/** Rows with some room, and a tooltip for what does not fit. */
class CellDelegate : public QStyledItemDelegate {
public:
	using QStyledItemDelegate::QStyledItemDelegate;

	QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override {
		// (Every row is as high as the first, whatever its text is; the width is the user's.)
		return QSize(QStyledItemDelegate::sizeHint(option, index).width(), option.fontMetrics.height() + 8);
	}

	bool helpEvent(QHelpEvent* event, QAbstractItemView* view, const QStyleOptionViewItem& option, const QModelIndex& index) override {
		if(event->type() != QEvent::ToolTip) return QStyledItemDelegate::helpEvent(event, view, option, index);
		auto text = index.data(Qt::DisplayRole).toString();
		if(option.fontMetrics.horizontalAdvance(text) <= option.rect.width() - 6) {
			QToolTip::hideText();
			return true;
		}
		if(text.size() > TOOLTIP_TEXT) text = text.left(TOOLTIP_TEXT) + QStringLiteral("…");
		// Somebody else wrote this, so none of it may count as HTML. As HTML of ours it is broken into lines.
		QToolTip::showText(event->globalPos(), QStringLiteral("<p>") + text.toHtmlEscaped() + QStringLiteral("</p>"), view);
		return true;
	}
};

} // unnamed namespace

// ---- the list

MessageList::MessageList(QAbstractItemModel& messages, QWidget* parent) : QTreeView(parent) {
	setModel(&messages);
	setItemDelegate(new CellDelegate(this));
	setRootIsDecorated(false);
	setItemsExpandable(false);
	setUniformRowHeights(true);
	setAlternatingRowColors(true);
	setAllColumnsShowFocus(true);
	setSelectionBehavior(QAbstractItemView::SelectRows);
	setSelectionMode(QAbstractItemView::ExtendedSelection);
	setEditTriggers(QAbstractItemView::NoEditTriggers);
	setVerticalScrollMode(QAbstractItemView::ScrollPerItem);
	setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
	setAutoScroll(false);
	setTabKeyNavigation(false);
	setContextMenuPolicy(Qt::CustomContextMenu);
	setAccessibleName(QStringLiteral("Messages"));
	header()->setFirstSectionMovable(true);
	header()->setSectionsMovable(true);
	header()->setMinimumSectionSize(28);
	header()->setHighlightSections(false);
	header()->setContextMenuPolicy(Qt::CustomContextMenu);
}

void MessageList::setEmptyText(const QString& text) {
	if(text == emptyText) return;
	emptyText = text;
	viewport()->update();
}

void MessageList::keyPressEvent(QKeyEvent* event) {
	const auto& act = event->matches(QKeySequence::Copy) ? onCopy : event->matches(QKeySequence::Delete) ? onDelete : std::function<void ()>();
	if(act) {
		act();
		event->accept();
		return;
	}
	QTreeView::keyPressEvent(event);
}

void MessageList::paintEvent(QPaintEvent* event) {
	QTreeView::paintEvent(event);
	if(emptyText.isEmpty() || model()->rowCount() > 0) return;
	QPainter painter(viewport());
	painter.setPen(palette().color(QPalette::PlaceholderText));
	painter.drawText(viewport()->rect().adjusted(16, 16, -16, -16), Qt::AlignCenter | Qt::TextWordWrap, emptyText);
}

// ---- a filter

FilterBox::FilterBox(const QString& anything, std::function<QStringList ()> values, QWidget* parent) : QComboBox(parent), all(anything),
	choices(std::move(values))
{
	setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
	setMinimumContentsLength(6);
	setMaxVisibleItems(20);
	view()->setTextElideMode(Qt::ElideMiddle);
	setAccessibleName(all);
	fill({}, QString());
}

QString FilterBox::value() const { return currentData().toString(); }

void FilterBox::setValue(const QString& value) { fill({}, value); }

void FilterBox::fill(const QStringList& values, const QString& chosen) {
	clear();
	addItem(all, QString());
	int current = 0;
	for(const auto& value : values) {
		if(!current && !chosen.isEmpty() && value.compare(chosen, Qt::CaseInsensitive) == 0) current = count();
		addItem(value, value);
	}
	if(!current && !chosen.isEmpty()) {
		// No message has it (any more). It is still what the list is filtered by.
		insertItem(1, chosen, chosen);
		current = 1;
	}
	setCurrentIndex(current);
	setToolTip(chosen.toHtmlEscaped());
}

void FilterBox::showPopup() {
	fill(choices(), value());
	// As wide as its texts, within reason.
	int widest = 0;
	for(int i = 0; i < std::min(count(), 500); ++i) widest = std::max(widest, fontMetrics().horizontalAdvance(itemText(i)));
	view()->setMinimumWidth(std::min(widest + 40, 480));
	QComboBox::showPopup();
}

void FilterBox::keyPressEvent(QKeyEvent* event) {
	// (The arrow keys and letters choose without opening the list.)
	if(event->modifiers() == Qt::NoModifier) fill(choices(), value());
	QComboBox::keyPressEvent(event);
}

void FilterBox::wheelEvent(QWheelEvent* event) {
	// Turning the wheel over a filter on the way to the list would change it.
	event->ignore();
}

} // namespace protocol_analyzer

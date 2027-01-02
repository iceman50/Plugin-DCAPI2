/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef PROTOCOL_ANALYZER_MESSAGE_LIST_H
#define PROTOCOL_ANALYZER_MESSAGE_LIST_H

#include <QComboBox>
#include <QString>
#include <QStringList>
#include <QTreeView>

#include <functional>

namespace protocol_analyzer {

/** The list of messages: a table of whole rows. */
class MessageList : public QTreeView {
public:
	explicit MessageList(QAbstractItemModel& model, QWidget* parent = nullptr);

	/** What is said while there is nothing to show. */
	void setEmptyText(const QString& text);

	/** The keys for copying and deleting. */
	std::function<void ()> onCopy, onDelete;

protected:
	void keyPressEvent(QKeyEvent* event) override;
	void paintEvent(QPaintEvent* event) override;

private:
	QString emptyText;
};

/** A choice among the values that the messages have in one column. They are only looked up when the user opens it. */
class FilterBox : public QComboBox {
public:
	/** `all` is the choice of any value. */
	FilterBox(const QString& all, std::function<QStringList ()> choices, QWidget* parent = nullptr);

	/** Empty for any value. */
	QString value() const;
	/** A value does not have to be one that a message has. */
	void setValue(const QString& value);

	void showPopup() override;

protected:
	void keyPressEvent(QKeyEvent* event) override;
	void wheelEvent(QWheelEvent* event) override;

private:
	void fill(const QStringList& values, const QString& chosen);

	const QString all;
	const std::function<QStringList ()> choices;
};

} // namespace protocol_analyzer

#endif

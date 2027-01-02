/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * What the window does goes back to the DevPlugin example of DC++, Copyright (C) 2012 Jacek Sieka, GPL-2.0-or-later.
 */

#include "AnalyzerWindow.h"
#include "CaptureEngine.h"
#include "Inspector.h"
#include "MessageList.h"
#include "PreferencesDialog.h"
#include "Version.h"

#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QDesktopServices>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QScreen>
#include <QScrollBar>
#include <QShortcut>
#include <QSplitter>
#include <QUrl>
#include <QVBoxLayout>
#include <QWindow>

#include <algorithm>
#include <utility>

namespace protocol_analyzer {

namespace {

constexpr const char* FILTER_LABELS[] = { "All protocols", "All addresses", "All ports", "All peers", "All commands", "All categories" };
static_assert(sizeof(FILTER_LABELS) / sizeof(FILTER_LABELS[0]) == FILTER_FIELDS, "every filter has a label");

QString number(uint64_t value) {
	return QLocale(QLocale::English, QLocale::UnitedStates).toString(static_cast<qulonglong>(value));
}

const char* documentationOf(const QString& protocol) {
	if(protocol == QLatin1String("ADC")) return "https://adc.sourceforge.io/ADC.html";
	if(protocol == QLatin1String("NMDC")) return "https://dc-protocols.github.io/NMDC.html";
	if(protocol == QLatin1String("UDP")) return "https://www.rfc-editor.org/rfc/rfc768.html";
	return "https://dc-protocols.github.io/";
}

} // unnamed namespace

AnalyzerWindow::AnalyzerWindow(Settings& values, CaptureEngine& source, bool own) : settings(values), engine(source), ownApplication(own),
	theme(values, own), model(theme)
{
	setWindowTitle(QStringLiteral("Protocol Analyzer %1").arg(QLatin1String(VERSION)));
	QIcon icon;
	for(const int size : { 16, 32 }) icon.addFile(QStringLiteral(":/protocol-analyzer/icon-%1.png").arg(size), QSize(size, size));
	setWindowIcon(icon);
	// The program does not go on because this window is open, and does not end because it closes.
	setAttribute(Qt::WA_QuitOnClose, false);
	setWindowFlag(Qt::WindowStaysOnTopHint, settings.alwaysOnTop());

	list = new MessageList(model);
	inspector = new Inspector(theme);
	splitter = new QSplitter(Qt::Vertical);
	splitter->addWidget(list);
	splitter->addWidget(inspector);
	splitter->setChildrenCollapsible(false);
	list->setMinimumHeight(80);
	inspector->setMinimumHeight(60);

	auto* layout = new QVBoxLayout(this);
	layout->setContentsMargins(8, 8, 8, 8);
	layout->setSpacing(6);
	layout->addWidget(filterBar());
	layout->addWidget(splitter, 1);
	layout->addWidget(statusBar());
	setUpColumns(true);

	connect(list->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] { showChosen(); });
	connect(list->selectionModel(), &QItemSelectionModel::currentChanged, this, [this] { showChosen(); });
	connect(list, &QWidget::customContextMenuRequested, this, [this](const QPoint& where) { showMenu(where); });
	list->onCopy = [this] { copyMessages(); };
	list->onDelete = [this] { forgetSelected(); };
	auto* header = list->header();
	connect(header, &QHeaderView::sectionResized, this, [this] { saveDelay.start(); });
	connect(header, &QHeaderView::sectionMoved, this, [this] { saveDelay.start(); });
	connect(header, &QWidget::customContextMenuRequested, this, [this](const QPoint& where) { showHeaderMenu(where); });
	connect(splitter, &QSplitter::splitterMoved, this, [this] { saveDelay.start(); });
	auto* find = new QShortcut(QKeySequence::Find, this);
	connect(find, &QShortcut::activated, this, [this] {
		search->setFocus(Qt::ShortcutFocusReason);
		search->selectAll();
	});

	searchDelay.setSingleShot(true);
	searchDelay.setInterval(250);
	connect(&searchDelay, &QTimer::timeout, this, [this] { applyFilter(); });
	saveDelay.setSingleShot(true);
	saveDelay.setInterval(500);
	connect(&saveDelay, &QTimer::timeout, this, [this] { saveLayout(); });
	themeDelay.setSingleShot(true);
	themeDelay.setInterval(0);
	connect(&themeDelay, &QTimer::timeout, this, [this] { if(theme.refresh()) retheme(); });

	// A program that ends closes the windows of its application, and the event for that looks like the user's.
	if(!ownApplication) QCoreApplication::instance()->installEventFilter(this);

	retheme();
	applyFilter();
	takeNews();
}

AnalyzerWindow::~AnalyzerWindow() {
	// Widgets that go lose the focus first, and tell. Nobody listens any more.
	for(auto* child : findChildren<QObject*>()) child->blockSignals(true);
	delete preferences;
	// (The list goes after the model otherwise, which is a member, and would still ask it.)
	delete splitter;
}

// ---- the parts

QWidget* AnalyzerWindow::filterBar() {
	auto* bar = new QWidget();
	auto* rows = new QVBoxLayout(bar);
	rows->setContentsMargins(0, 0, 0, 0);
	rows->setSpacing(6);

	auto* fields = new QHBoxLayout();
	for(std::size_t i = 0; i < FILTER_FIELDS; ++i) {
		const auto field = static_cast<FilterField>(i);
		auto* box = new FilterBox(QString::fromLatin1(FILTER_LABELS[i]), [this, field] { return model.choices(field); });
		box->setValue(QString::fromStdString(settings.filter(field)));
		connect(box, &QComboBox::activated, this, [this, field, box] {
			const auto value = box->value().toStdString();
			if(value == settings.filter(field)) return;
			settings.setFilter(field, value);
			applyFilter();
		});
		boxes[i] = box;
		fields->addWidget(box, field == FilterField::Peer ? 2 : 1);
	}
	rows->addLayout(fields);

	search = new QLineEdit();
	search->setPlaceholderText(QStringLiteral("Search in every column (%1)").arg(QKeySequence(QKeySequence::Find).toString(QKeySequence::NativeText)));
	search->setMaxLength(MessageFilter::MAX_TEXT);
	search->setClearButtonEnabled(true);
	search->setDragEnabled(false);
	search->setAccessibleName(QStringLiteral("Search"));
	connect(search, &QLineEdit::textChanged, this, [this] { searchDelay.start(); });
	connect(search, &QLineEdit::returnPressed, this, [this] { applyFilter(); });

	regex = new QLineEdit(QString::fromStdString(settings.regex()));
	regex->setPlaceholderText(QStringLiteral("Regular expression (Enter to apply)"));
	regex->setMaxLength(MessageFilter::MAX_REGEX);
	regex->setClearButtonEnabled(true);
	regex->setDragEnabled(false);
	regex->setAccessibleName(QStringLiteral("Regular expression"));
	regex->setToolTip(QStringLiteral("Characters, \".\", classes such as [0-9] and \\d, \"^\" and \"$\". Groups, alternatives and repetition are not "
		"allowed: they could take very long on a message that was made for it."));
	connect(regex, &QLineEdit::editingFinished, this, [this] { applyRegex(); });

	reset = new QPushButton(QStringLiteral("Reset filters"));
	connect(reset, &QPushButton::clicked, this, [this] { resetFilters(); });

	auto* texts = new QHBoxLayout();
	texts->addWidget(search, 3);
	texts->addWidget(regex, 2);
	texts->addWidget(reset);
	rows->addLayout(texts);
	return bar;
}

QWidget* AnalyzerWindow::statusBar() {
	auto* bar = new QWidget();
	auto* row = new QHBoxLayout(bar);
	row->setContentsMargins(0, 0, 0, 0);
	row->setSpacing(12);

	auto* follow = new QCheckBox(QStringLiteral("Follow newest"));
	follow->setToolTip(QStringLiteral("Scroll to the newest message when one arrives"));
	follow->setChecked(settings.followNewest());
	connect(follow, &QCheckBox::toggled, this, [this](bool on) {
		settings.setFollowNewest(on);
		if(on) list->scrollToBottom();
	});
	row->addWidget(follow);

	auto* onTop = new QCheckBox(QStringLiteral("Always on top"));
	onTop->setChecked(settings.alwaysOnTop());
	connect(onTop, &QCheckBox::toggled, this, [this](bool on) { setOnTop(on); });
	row->addWidget(onTop);

	status = new QLabel();
	status->setTextFormat(Qt::PlainText);
	// (It is cut in a narrow window. Its tooltip is not.)
	status->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
	row->addWidget(status, 1);

	auto* clear = new QPushButton(QStringLiteral("Clear history"));
	connect(clear, &QPushButton::clicked, this, [this] { clearHistory(); });
	row->addWidget(clear);
	auto* more = new QPushButton(QStringLiteral("Preferences…"));
	connect(more, &QPushButton::clicked, this, [this] { openPreferences(); });
	row->addWidget(more);
	return bar;
}

void AnalyzerWindow::setUpColumns(bool stored) {
	auto* header = list->header();
	auto columns = stored ? settings.columns(ColumnCount) : std::vector<Settings::Column>();
	if(columns.empty()) {
		for(int i = 0; i < ColumnCount; ++i) {
			const auto& info = columnInfo(i);
			columns.push_back({ i, std::max(info.width, header->fontMetrics().horizontalAdvance(QString::fromLatin1(info.title)) + 14) });
		}
	}
	for(int place = 0; place < ColumnCount; ++place) {
		const auto& column = columns[static_cast<std::size_t>(place)];
		header->moveSection(header->visualIndex(column.index), place);
		header->resizeSection(column.index, column.width);
	}
}

// ---- the window itself

void AnalyzerWindow::reveal(bool activate) {
	settings.setWindowOpen(true);
	if(!placed) {
		const auto& stored = settings.windowSize();
		QSize size(stored.width, stored.height);
		if(const auto* where = screen()) size = size.boundedTo(where->availableGeometry().size() * 0.95);
		resize(size);
		// (Without stretch factors, both keep their share at any height.)
		const int share = settings.inspectorShare();
		splitter->setSizes({ (100 - share) * 10, share * 10 });
		if(stored.maximized) setWindowState(windowState() | Qt::WindowMaximized);
		placed = true;
	}
	if(activate && isMinimized()) setWindowState(windowState() & ~Qt::WindowMinimized);
	setAttribute(Qt::WA_ShowWithoutActivating, !activate);
	show();
	if(activate) {
		raise();
		activateWindow();
	}
}

void AnalyzerWindow::dismiss() {
	settings.setWindowOpen(false);
	close();
}

bool AnalyzerWindow::eventFilter(QObject* watched, QEvent* event) {
	if(event->type() == QEvent::Quit && watched == QCoreApplication::instance()) {
		// All windows are closed now. One of them can refuse, and then the program goes on.
		programEnds = true;
		QTimer::singleShot(0, this, [this] { programEnds = false; });
	}
	return false;
}

void AnalyzerWindow::closeEvent(QCloseEvent* event) {
	// (When the program closes it on its way out, it is open again at the next start.)
	if(!programEnds) settings.setWindowOpen(false);
	if(preferences) preferences->close();
	// Always: the program could not end if its windows had a say in it.
	event->accept();
}

bool AnalyzerWindow::event(QEvent* event) {
	const bool result = QWidget::event(event);
	switch(event->type()) {
	case QEvent::ApplicationPaletteChange:
	case QEvent::ThemeChange:
		// (Not from in here: a new look for the application sends this again.)
		themeDelay.start();
		break;
	case QEvent::WindowStateChange:
		if(placed) saveDelay.start();
		break;
	default: break;
	}
	return result;
}

void AnalyzerWindow::resizeEvent(QResizeEvent* event) {
	QWidget::resizeEvent(event);
	if(placed && isVisible()) saveDelay.start();
}

void AnalyzerWindow::saveLayout() {
	if(!placed) return;
	if(!isMinimized() && !isFullScreen()) settings.setWindowSize({ width(), height(), isMaximized() });
	const auto sizes = splitter->sizes();
	const int total = sizes.value(0) + sizes.value(1);
	if(total > 0) settings.setInspectorShare((sizes.value(1) * 100 + total / 2) / total);
	std::vector<Settings::Column> columns;
	const auto* header = list->header();
	for(int place = 0; place < ColumnCount; ++place) {
		const int column = header->logicalIndex(place);
		// The last one is as wide as there is room.
		const bool last = place == ColumnCount - 1;
		columns.push_back({ column, last ? std::min(header->sectionSize(column), columnInfo(column).width) : header->sectionSize(column) });
	}
	settings.setColumns(columns);
}

void AnalyzerWindow::setOnTop(bool on) {
	settings.setAlwaysOnTop(on);
#ifdef _WIN32
	if(auto* window = windowHandle()) {
		// Without this, the window would be taken away and made again.
		overrideWindowFlags(windowFlags().setFlag(Qt::WindowStaysOnTopHint, on));
		window->setFlags(windowFlags());
		return;
	}
#endif
	const bool visible = isVisible();
	setWindowFlag(Qt::WindowStaysOnTopHint, on);
	if(visible) show();
}

void AnalyzerWindow::openPreferences() {
	if(!preferences) {
		preferences = new PreferencesDialog(settings, theme, {
			[this] { engine.configure(settings.capture()); },
			[this] { if(theme.refresh()) retheme(); }
		}, this);
		preferences->setAttribute(Qt::WA_DeleteOnClose);
	}
	preferences->show();
	preferences->raise();
	preferences->activateWindow();
}

void AnalyzerWindow::retheme() {
	setPalette(theme.palette());
	list->setPalette(theme.listPalette());
	list->header()->setPalette(theme.headerPalette());
	model.recolor();
	inspector->recolor();
	if(preferences) preferences->retheme();
	updateStatus();
}

// ---- messages

void AnalyzerWindow::takeNews() {
	auto batch = engine.take();
	dropped = batch.dropped;
	droppedBytes = batch.droppedBytes;
	evictedBefore = batch.evicted;
	logProblem = std::move(batch.logProblem);
	if(!batch.messages.empty()) {
		auto* bar = list->verticalScrollBar();
		const int top = bar->value();
		const auto change = model.add(std::move(batch.messages));
		if(change.added || change.removed) {
			list->doItemsLayout();
			if(settings.followNewest()) list->scrollToBottom();
			// The same messages stay in view when older ones above them go.
			else if(change.removed) bar->setValue(std::max(0, top - change.removed));
		}
	}
	updateStatus();
}

void AnalyzerWindow::applyFilter() {
	searchDelay.stop();
	MessageFilter next;
	for(std::size_t i = 0; i < FILTER_FIELDS; ++i) next.fields[i] = boxes[i]->value();
	next.text = search->text();
	next.setRegex(regex->text());

	const auto* message = chosen();
	model.setFilter(next);
	const int row = model.rowOf(message);
	if(row >= 0) {
		// (Said in full: the view's own way depends on the keys that are held down.)
		list->selectionModel()->setCurrentIndex(model.index(row, 0), QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
		list->scrollTo(model.index(row, 0), QAbstractItemView::PositionAtCenter);
	} else if(settings.followNewest()) {
		list->scrollToBottom();
	}
	showChosen();
	updateStatus();
}

void AnalyzerWindow::applyRegex() {
	if(regex->text() == model.filter().regex()) return;
	applyFilter();
	// (One that is not allowed is not there again at the next start.)
	if(model.filter().regexValid()) settings.setRegex(regex->text().toStdString());
}

void AnalyzerWindow::resetFilters() {
	for(std::size_t i = 0; i < FILTER_FIELDS; ++i) {
		boxes[i]->setValue(QString());
		if(!settings.filter(static_cast<FilterField>(i)).empty()) settings.setFilter(static_cast<FilterField>(i), std::string());
	}
	search->clear();
	regex->clear();
	if(!settings.regex().empty()) settings.setRegex(std::string());
	applyFilter();
}

std::vector<int> AnalyzerWindow::selectedRows() const {
	std::vector<int> rows;
	for(const auto& range : list->selectionModel()->selection()) {
		for(int row = range.top(); row <= range.bottom(); ++row) rows.push_back(row);
	}
	std::sort(rows.begin(), rows.end());
	rows.erase(std::unique(rows.begin(), rows.end()), rows.end());
	return rows;
}

const MessageRow* AnalyzerWindow::chosen() const {
	// The one with the focus, if it is selected, or the first that is.
	const auto* selection = list->selectionModel();
	const auto current = selection->currentIndex();
	if(current.isValid() && selection->isSelected(current)) return model.row(current.row());
	int first = -1;
	for(const auto& range : selection->selection()) {
		if(first < 0 || range.top() < first) first = range.top();
	}
	return model.row(first);
}

void AnalyzerWindow::showChosen() { inspector->explain(chosen()); }

void AnalyzerWindow::clearHistory() {
	engine.clear();
	model.clear();
	dropped = droppedBytes = evictedBefore = 0;
	showChosen();
	updateStatus();
}

void AnalyzerWindow::forgetSelected() {
	const auto rows = selectedRows();
	if(rows.empty()) return;
	const int top = list->verticalScrollBar()->value();
	model.forget(rows);
	list->doItemsLayout();
	list->verticalScrollBar()->setValue(top);
	showChosen();
	updateStatus();
}

// ---- copying

void AnalyzerWindow::copyRows(const std::vector<int>& rows, const std::function<QString (const MessageRow&)>& line) {
	// UTF-16, and a zero at the end.
	const auto limit = static_cast<qsizetype>(settings.clipboardMiB()) * 1024 * 1024 / 2 - 1;
	QString text;
	bool cut = false, any = false;
	for(const auto number : rows) {
		const auto* row = model.row(number);
		if(!row) continue;
		const auto next = line(*row);
		if(text.size() + next.size() + 1 > limit) {
			cut = true;
			break;
		}
		if(any) text += QLatin1Char('\n');
		text += next;
		any = true;
	}
	if(any) QGuiApplication::clipboard()->setText(text);
	if(!cut) return;
	auto* box = new QMessageBox(QMessageBox::Information, windowTitle(), QStringLiteral("The selection is larger than one copy may be (%1 MiB, "
		"see the preferences). Only the first messages were copied.").arg(settings.clipboardMiB()), QMessageBox::Ok, this);
	box->setAttribute(Qt::WA_DeleteOnClose);
	box->setTextFormat(Qt::PlainText);
	box->setPalette(theme.palette());
	box->open();
}

void AnalyzerWindow::copyMessages() {
	copyRows(selectedRows(), [](const MessageRow& row) {
		return QStringLiteral("%1 %2  [%3] [%4] [%5] %6:%7 (%8): ").arg(row.text[ColumnTime], row.text[ColumnNumber], row.text[ColumnDirection],
			row.text[ColumnProtocol], row.text[ColumnCommand], row.text[ColumnAddress], row.text[ColumnPort], row.text[ColumnPeer]) +
			row.text[ColumnMessage];
	});
}

void AnalyzerWindow::copyColumn(int column) {
	copyRows(selectedRows(), [column](const MessageRow& row) { return row.text[static_cast<std::size_t>(column)]; });
}

void AnalyzerWindow::copyDetails() {
	if(const auto* row = chosen()) QGuiApplication::clipboard()->setText(inspectorText(*row));
}

// ---- menus

void AnalyzerWindow::openDocumentation() {
	const auto* row = chosen();
	QDesktopServices::openUrl(QUrl(QString::fromLatin1(documentationOf(row ? row->text[ColumnProtocol] : QString()))));
}

void AnalyzerWindow::showMenu(const QPoint& where) {
	const bool any = list->selectionModel()->hasSelection();
	// (popup() returns at once; exec() would be an event loop of its own.)
	auto* menu = new QMenu(this);
	menu->setAttribute(Qt::WA_DeleteOnClose);
	menu->setPalette(theme.palette());
	auto* copy = menu->addAction(QStringLiteral("&Copy messages"), this, [this] { copyMessages(); });
	copy->setShortcut(QKeySequence::Copy);
	auto* columns = menu->addMenu(QStringLiteral("Copy c&olumn"));
	columns->setPalette(theme.palette());
	for(int i = 0; i < ColumnCount; ++i) columns->addAction(QString::fromLatin1(columnInfo(i).title), this, [this, i] { copyColumn(i); });
	auto* details = menu->addAction(QStringLiteral("Copy &analysis"), this, [this] { copyDetails(); });
	menu->addSeparator();
	auto* all = menu->addAction(QStringLiteral("&Select all"), list, [this] { list->selectAll(); });
	all->setShortcut(QKeySequence::SelectAll);
	auto* remove = menu->addAction(QStringLiteral("&Remove from the list"), this, [this] { forgetSelected(); });
	remove->setShortcut(QKeySequence::Delete);
	menu->addSeparator();
	auto* documentation = menu->addAction(QStringLiteral("Open protocol &documentation"), this, [this] { openDocumentation(); });
	menu->addAction(QStringLiteral("&Preferences…"), this, [this] { openPreferences(); });
	for(auto* action : { copy, columns->menuAction(), details, remove, documentation }) action->setEnabled(any);
	all->setEnabled(model.rowCount() > 0);
	menu->popup(list->viewport()->mapToGlobal(where));
}

void AnalyzerWindow::showHeaderMenu(const QPoint& where) {
	auto* menu = new QMenu(this);
	menu->setAttribute(Qt::WA_DeleteOnClose);
	menu->setPalette(theme.palette());
	menu->addAction(QStringLiteral("&Reset columns"), this, [this] { setUpColumns(false); });
	menu->popup(list->header()->mapToGlobal(where));
}

// ---- the line at the bottom

void AnalyzerWindow::updateStatus() {
	const auto& filter = model.filter();
	auto color = theme.muted();
	QString text;
	if(!logProblem.empty()) {
		text = QStringLiteral("Log file: ") + QString::fromStdString(logProblem);
		color = theme.bad();
	} else if(!filter.regexValid()) {
		text = QStringLiteral("This regular expression is not valid, or not allowed");
		color = theme.bad();
	} else {
		text = filter.active() ? QStringLiteral("Filtered view") : QStringLiteral("All traffic");
		if(dropped) color = theme.color(Role::InspectorWarning);
	}
	const auto add = [&text](uint64_t value, const QString& what) { text += QStringLiteral(" · ") + number(value) + what; };
	add(static_cast<uint64_t>(model.rowCount()), QStringLiteral(" shown"));
	add(model.captured(), QStringLiteral(" captured"));
	if(const auto evicted = evictedBefore + model.evicted()) add(evicted, QStringLiteral(" evicted"));
	if(dropped) add(dropped, QStringLiteral(" dropped (") + number((droppedBytes + 1023) / 1024) + QStringLiteral(" KiB)"));

	auto palette = theme.palette();
	palette.setColor(QPalette::WindowText, color);
	if(status->palette() != palette) status->setPalette(palette);
	palette = theme.palette();
	if(!filter.regexValid()) palette.setColor(QPalette::Text, theme.bad());
	if(regex->palette() != palette) regex->setPalette(palette);
	status->setText(text);
	status->setToolTip(QStringLiteral("<p>%1</p><p>The %2 newest messages are kept, or fewer if they take more than %3 MiB; older ones are evicted. Messages that "
		"come faster than they can be analyzed are dropped.</p>").arg(text.toHtmlEscaped(), number(HISTORY_MESSAGES), number(HISTORY_BYTES / (1024 * 1024))));
	reset->setEnabled(filter.active());
	list->setEmptyText(model.captured() ? QStringLiteral("No captured message matches the filters.") : QStringLiteral("Waiting for protocol traffic…"));
}

} // namespace protocol_analyzer

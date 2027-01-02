/*
 * Copyright (C) 2026 iceman50
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "PreferencesDialog.h"
#include "LogFile.h"
#include "Theme.h"
#include "TimestampFormat.h"

#include <QCheckBox>
#include <QColorDialog>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPainter>
#include <QPixmap>
#include <QPushButton>
#include <QSpinBox>
#include <QTabWidget>
#include <QVBoxLayout>

#include <chrono>
#include <utility>

namespace protocol_analyzer {

namespace {

QLabel* makeHint(const QString& text) {
	auto* label = new QLabel(text);
	label->setTextFormat(Qt::PlainText);
	label->setWordWrap(true);
	label->setForegroundRole(QPalette::PlaceholderText);
	return label;
}

/** A number that is stored when the user is done with it, not at every digit. */
QSpinBox* makeNumber(const Range& range, int value, const QString& unit) {
	auto* box = new QSpinBox();
	box->setRange(range.lowest, range.highest);
	box->setValue(value);
	box->setSuffix(unit);
	box->setKeyboardTracking(false);
	box->setGroupSeparatorShown(true);
	box->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
	box->setToolTip(QStringLiteral("%1 to %2").arg(range.lowest).arg(range.highest));
	return box;
}

QIcon makeSwatch(const QColor& color, const QColor& frame) {
	QPixmap pixmap(28, 16);
	pixmap.fill(frame);
	QPainter painter(&pixmap);
	painter.fillRect(pixmap.rect().adjusted(1, 1, -1, -1), color);
	QIcon icon(pixmap);
	// (Otherwise the color is another one in the chosen row.)
	icon.addPixmap(pixmap, QIcon::Selected);
	return icon;
}

QColor toColor(Rgb rgb) { return QColor(static_cast<QRgb>(0xff000000 | rgb)); }

} // unnamed namespace

PreferencesDialog::PreferencesDialog(Settings& values, const Theme& colors, Changed whenChanged, QWidget* parent) : QDialog(parent), settings(values),
	theme(colors), changed(std::move(whenChanged))
{
	setWindowTitle(QStringLiteral("Protocol Analyzer Preferences"));
	setAttribute(Qt::WA_QuitOnClose, false);

	tabs = new QTabWidget();
	tabs->addTab(capturePage(), QStringLiteral("Capture"));
	tabs->addTab(colorsPage(), QStringLiteral("Appearance"));

	auto* buttons = new QDialogButtonBox();
	auto* close = buttons->addButton(QStringLiteral("Done"), QDialogButtonBox::AcceptRole);
	close->setDefault(true);
	connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);

	auto* bottom = new QHBoxLayout();
	bottom->addWidget(makeHint(QStringLiteral("Changes are saved and applied immediately.")), 1);
	bottom->addWidget(buttons);

	auto* layout = new QVBoxLayout(this);
	layout->addWidget(tabs, 1);
	layout->addLayout(bottom);

	retheme();
	resize(560, 500);
}

PreferencesDialog::~PreferencesDialog() {
	// Widgets that go lose the focus first, and tell. Nobody listens any more.
	for(auto* child : findChildren<QObject*>()) child->blockSignals(true);
	delete chooser;
}

void PreferencesDialog::accept() {
	applyLog();
	if(!logProblem->isHidden()) {
		// It would be gone with the window before anybody has read it.
		tabs->setCurrentIndex(0);
		log->setFocus(Qt::OtherFocusReason);
		log->selectAll();
		return;
	}
	QDialog::accept();
}

void PreferencesDialog::done(int result) {
	applyTimestamp();
	applyLog();
	QDialog::done(result);
}

void PreferencesDialog::retheme() {
	setPalette(theme.palette());
	auto problem = theme.palette();
	problem.setColor(QPalette::WindowText, theme.bad());
	logProblem->setPalette(problem);
	showColors();
}

// ---- what is captured

QWidget* PreferencesDialog::capturePage() {
	auto* page = new QWidget();
	auto* form = new QFormLayout(page);
	form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
	form->setRowWrapPolicy(QFormLayout::DontWrapRows);

	timestamp = new QLineEdit(QString::fromStdString(settings.timestampFormat()));
	timestamp->setMaxLength(static_cast<int>(MAX_TIMESTAMP_FORMAT_CODE_POINTS));
	timestamp->setDragEnabled(false);
	timestampExample = makeHint(QString());
	connect(timestamp, &QLineEdit::editingFinished, this, [this] { applyTimestamp(); });
	connect(timestamp, &QLineEdit::textEdited, this, [this] { showTimestamp(); });
	form->addRow(QStringLiteral("&Timestamp format:"), timestamp);
	form->addRow(QString(), timestampExample);
	showTimestamp();

	log = new QLineEdit(QString::fromStdString(settings.log()));
	log->setPlaceholderText(QStringLiteral("No log file"));
	log->setMaxLength(1024);
	log->setDragEnabled(false);
	connect(log, &QLineEdit::editingFinished, this, [this] { applyLog(); });
	auto* browseButton = new QPushButton(QStringLiteral("&Browse…"));
	browseButton->setAutoDefault(false);
	connect(browseButton, &QPushButton::clicked, this, [this] { browse(); });
	auto* logRow = new QHBoxLayout();
	logRow->addWidget(log, 1);
	logRow->addWidget(browseButton);
	form->addRow(QStringLiteral("&Log file:"), logRow);
	qobject_cast<QLabel*>(form->labelForField(logRow))->setBuddy(log);
	form->addRow(QString(), makeHint(QStringLiteral("Every captured message is appended to this file. A name without a folder is a file in the "
		"plugin's own folder. At %1 MiB the file is renamed and a new one begun; the last %2 are kept.")
			.arg(MAX_LOG_FILE_BYTES / (1024 * 1024)).arg(LOG_BACKUPS)));
	logProblem = makeHint(QString());
	logProblem->setForegroundRole(QPalette::WindowText);
	form->addRow(QString(), logProblem);
	showLogProblem(settings.logProblem());

	auto* sensitive = new QCheckBox(QStringLiteral("&Show sensitive values (disable redaction)"));
	sensitive->setChecked(settings.showSensitive());
	connect(sensitive, &QCheckBox::toggled, this, [this](bool on) {
		settings.setShowSensitive(on);
		changed.capture();
	});
	form->addRow(QString(), sensitive);
	form->addRow(QString(), makeHint(QStringLiteral("For diagnosis only. Messages captured from now on show password-like values in the window and "
		"in the log file. What the program itself removed before the plugin saw it stays removed.")));

	auto* messages = makeNumber(QUEUE_MESSAGES, settings.queueMessages(), QString());
	connect(messages, &QSpinBox::valueChanged, this, [this](int value) {
		settings.setQueueMessages(value);
		changed.capture();
	});
	form->addRow(QStringLiteral("&Pending messages, at most:"), messages);
	auto* memory = makeNumber(QUEUE_MEMORY_MIB, settings.queueMemoryMiB(), QStringLiteral(" MiB"));
	connect(memory, &QSpinBox::valueChanged, this, [this](int value) {
		settings.setQueueMemoryMiB(value);
		changed.capture();
	});
	form->addRow(QStringLiteral("Their &memory, at most:"), memory);
	auto* clipboard = makeNumber(CLIPBOARD_MIB, settings.clipboardMiB(), QStringLiteral(" MiB"));
	connect(clipboard, &QSpinBox::valueChanged, this, [this](int value) { settings.setClipboardMiB(value); });
	form->addRow(QStringLiteral("One &copy, at most:"), clipboard);
	return page;
}

void PreferencesDialog::showTimestamp() {
	const auto typed = timestamp->text().toStdString();
	const auto now = std::chrono::system_clock::now();
	timestampExample->setText(typed.empty() || hasSupportedTimestampSpecifiers(typed) ?
		QStringLiteral("Now: %1").arg(QString::fromStdString(formatTimestamp(now, normalizeTimestampFormat(typed)))) :
		QStringLiteral("This format is not supported. It is written as for strftime, for example %1").arg(QLatin1String(DEFAULT_TIMESTAMP_FORMAT)));
}

void PreferencesDialog::applyTimestamp() {
	const auto typed = timestamp->text().toStdString();
	if(typed != settings.timestampFormat()) {
		settings.setTimestampFormat(typed);
		changed.capture();
	}
	// (What it was made to when it was none.)
	timestamp->setText(QString::fromStdString(settings.timestampFormat()));
	showTimestamp();
}

void PreferencesDialog::applyLog() {
	const auto typed = log->text().trimmed().toStdString();
	const auto problem = settings.setLog(typed);
	showLogProblem(problem);
	if(problem.empty()) changed.capture();
}

void PreferencesDialog::showLogProblem(const std::string& problem) {
	logProblem->setText(problem.empty() ? QString() : QStringLiteral("Not used: %1").arg(QString::fromStdString(problem)));
	logProblem->setVisible(!problem.empty());
}

void PreferencesDialog::browse() {
	if(chooser) return;
	auto* dialog = new QFileDialog(this, QStringLiteral("Protocol Analyzer Log File"));
	dialog->setAttribute(Qt::WA_DeleteOnClose);
	dialog->setAcceptMode(QFileDialog::AcceptSave);
	dialog->setFileMode(QFileDialog::AnyFile);
	// The log is added to an existing file, which is not overwritten. (And the question would be asked in an event loop of its own.)
	dialog->setOption(QFileDialog::DontConfirmOverwrite);
#ifdef _WIN32
	// Qt's own dialog: the one of Windows runs in a thread that Qt leaves behind when the plugin stops before the dialog has come up.
	dialog->setOption(QFileDialog::DontUseNativeDialog);
#endif
	dialog->setNameFilters({ QStringLiteral("Log files (*.log *.txt)"), QStringLiteral("All files (*)") });
	dialog->setDefaultSuffix(QStringLiteral("log"));
	const auto now = settings.logPath();
	if(!now.empty()) dialog->selectFile(QString::fromStdString(now));
	connect(dialog, &QFileDialog::fileSelected, this, [this](const QString& file) {
		log->setText(QDir::toNativeSeparators(file));
		applyLog();
	});
	chooser = dialog;
	dialog->open();
}

// ---- how it looks

QWidget* PreferencesDialog::colorsPage() {
	auto* page = new QWidget();
	auto* layout = new QVBoxLayout(page);

	appearance = new QComboBox();
	appearance->addItem(QStringLiteral("Like the desktop"));
	appearance->addItem(QStringLiteral("Light"), false);
	appearance->addItem(QStringLiteral("Dark"), true);
	appearance->setCurrentIndex(!settings.dark() ? 0 : *settings.dark() ? 2 : 1);

	edited = new QComboBox();
	edited->addItem(QStringLiteral("Light"), false);
	edited->addItem(QStringLiteral("Dark"), true);
	edited->setCurrentIndex(theme.dark() ? 1 : 0);

	auto* form = new QFormLayout();
	form->addRow(QStringLiteral("&Appearance:"), appearance);
	form->addRow(QStringLiteral("Colors of the &list and the inspector:"), edited);
	layout->addLayout(form);

	roles = new QListWidget();
	roles->setIconSize(QSize(28, 16));
	roles->setUniformItemSizes(true);
	roles->setAccessibleName(QStringLiteral("Colors"));
	for(const auto& info : paletteRoles()) {
		auto* item = new QListWidgetItem(QString::fromLatin1(info.label), roles);
		item->setData(Qt::UserRole, static_cast<int>(info.role));
	}
	roles->setCurrentRow(0);
	layout->addWidget(roles, 1);

	change = new QPushButton(QStringLiteral("C&hange…"));
	reset = new QPushButton(QStringLiteral("&Reset"));
	resetAll = new QPushButton(QStringLiteral("Reset A&ll"));
	auto* row = new QHBoxLayout();
	for(auto* button : { change, reset, resetAll }) {
		button->setAutoDefault(false);
		row->addWidget(button);
	}
	row->addStretch(1);
	layout->addLayout(row);

	connect(appearance, &QComboBox::currentIndexChanged, this, [this](int) {
		const auto value = appearance->currentData();
		settings.setDark(value.isValid() ? std::optional<bool>(value.toBool()) : std::nullopt);
		changed.look();
		edited->setCurrentIndex(theme.dark() ? 1 : 0);
	});
	connect(edited, &QComboBox::currentIndexChanged, this, [this](int) { showColors(); });
	connect(roles, &QListWidget::currentRowChanged, this, [this](int) { showColors(); });
	connect(roles, &QListWidget::itemActivated, this, [this] { changeColor(); });
	connect(change, &QPushButton::clicked, this, [this] { changeColor(); });
	connect(reset, &QPushButton::clicked, this, [this] {
		settings.palette().reset(chosenRole(), editsDark());
		changed.look();
		showColors();
	});
	connect(resetAll, &QPushButton::clicked, this, [this] {
		settings.palette().reset(editsDark());
		changed.look();
		showColors();
	});
	return page;
}

bool PreferencesDialog::editsDark() const { return edited->currentData().toBool(); }

Role PreferencesDialog::chosenRole() const {
	const auto* item = roles->currentItem();
	return static_cast<Role>(item ? item->data(Qt::UserRole).toInt() : 0);
}

void PreferencesDialog::showColors() {
	const bool dark = editsDark();
	const auto frame = theme.palette().color(QPalette::PlaceholderText);
	bool any = false, chosen = false;
	for(int i = 0; i < roles->count(); ++i) {
		auto* item = roles->item(i);
		const auto& info = roleInfo(static_cast<Role>(item->data(Qt::UserRole).toInt()));
		const auto color = settings.palette().get(info.role, dark);
		const bool own = color != (dark ? info.dark : info.light);
		item->setIcon(makeSwatch(toColor(color), frame));
		item->setText(QString::fromLatin1(info.label) + (own ? QStringLiteral(" (changed)") : QString()));
		any = any || own;
		chosen = chosen || (own && i == roles->currentRow());
	}
	reset->setEnabled(chosen);
	resetAll->setEnabled(any);
}

void PreferencesDialog::changeColor() {
	if(chooser) return;
	const auto role = chosenRole();
	const bool dark = editsDark();
	// (Qt's own dialog: the one of Windows has an event loop of its own.)
	auto* dialog = new QColorDialog(toColor(settings.palette().get(role, dark)), this);
	dialog->setOption(QColorDialog::DontUseNativeDialog);
	dialog->setAttribute(Qt::WA_DeleteOnClose);
	dialog->setWindowTitle(QString::fromLatin1(roleInfo(role).label));
	connect(dialog, &QColorDialog::colorSelected, this, [this, role, dark](const QColor& color) {
		if(!color.isValid()) return;
		settings.palette().set(role, dark, color.rgb() & 0xffffff);
		changed.look();
		showColors();
	});
	chooser = dialog;
	dialog->open();
}

} // namespace protocol_analyzer

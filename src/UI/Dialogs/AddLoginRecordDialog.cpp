#include "UI/Dialogs/AddLoginRecordDialog.h"

#include "Managers/LogManager.h"

#include <QComboBox>
#include <QDate>
#include <QDateEdit>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTime>
#include <QTimeEdit>
#include <QVBoxLayout>

namespace CyberShield {

AddLoginRecordDialog::AddLoginRecordDialog(QWidget* parent)
    : QDialog(parent) {
    setObjectName(QStringLiteral("cyberDialog"));
    setWindowTitle(QStringLiteral("Add Login Record"));
    setMinimumWidth(460);
    setModal(true);
    setupUi();
}

void AddLoginRecordDialog::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 22, 24, 22);
    root->setSpacing(14);

    auto* heading = new QLabel(QStringLiteral("Add Login Record"), this);
    heading->setObjectName(QStringLiteral("sectionTitle"));
    root->addWidget(heading);

    auto* note = new QLabel(
        QStringLiteral("Record a simulated authentication event in local storage (data/logins.txt)."),
        this);
    note->setObjectName(QStringLiteral("mutedText"));
    note->setWordWrap(true);
    root->addWidget(note);

    auto* divider = new QFrame(this);
    divider->setObjectName(QStringLiteral("divider"));
    divider->setFrameShape(QFrame::HLine);
    root->addWidget(divider);

    auto* form = new QFormLayout();
    form->setHorizontalSpacing(18);
    form->setVerticalSpacing(12);

    m_usernameEdit = new QLineEdit(this);
    m_usernameEdit->setObjectName(QStringLiteral("addRecordUsername"));
    m_usernameEdit->setPlaceholderText(QStringLiteral("e.g., ali.khan"));
    connect(m_usernameEdit, &QLineEdit::textChanged, this, &AddLoginRecordDialog::clearError);
    form->addRow(QStringLiteral("Username *:"), m_usernameEdit);

    m_dateEdit = new QDateEdit(QDate::currentDate(), this);
    m_dateEdit->setObjectName(QStringLiteral("addRecordDate"));
    m_dateEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    m_dateEdit->setCalendarPopup(true);
    form->addRow(QStringLiteral("Date *:"), m_dateEdit);

    m_timeEdit = new QTimeEdit(QTime::currentTime(), this);
    m_timeEdit->setObjectName(QStringLiteral("addRecordTime"));
    m_timeEdit->setDisplayFormat(QStringLiteral("hh:mm AP"));
    form->addRow(QStringLiteral("Time *:"), m_timeEdit);

    m_statusCombo = new QComboBox(this);
    m_statusCombo->setObjectName(QStringLiteral("addRecordStatus"));
    m_statusCombo->addItems({
        QStringLiteral("Select status..."),
        QStringLiteral("SUCCESS"),
        QStringLiteral("FAILED")
    });
    connect(m_statusCombo, &QComboBox::currentIndexChanged,
            this, &AddLoginRecordDialog::clearError);
    form->addRow(QStringLiteral("Login Status *:"), m_statusCombo);

    m_notesEdit = new QPlainTextEdit(this);
    m_notesEdit->setObjectName(QStringLiteral("addRecordNotes"));
    m_notesEdit->setPlaceholderText(QStringLiteral("Optional investigation notes..."));
    m_notesEdit->setMaximumHeight(84);
    form->addRow(QStringLiteral("Notes:"), m_notesEdit);

    root->addLayout(form);

    m_errorLabel = new QLabel(this);
    m_errorLabel->setObjectName(QStringLiteral("loginErrorLabel"));
    m_errorLabel->setWordWrap(true);
    m_errorLabel->setVisible(false);
    root->addWidget(m_errorLabel);

    auto* buttonRow = new QHBoxLayout();
    buttonRow->addStretch(1);

    auto* cancelBtn = new QPushButton(QStringLiteral("Cancel"), this);
    cancelBtn->setProperty("variant", QStringLiteral("secondary"));
    cancelBtn->setCursor(Qt::PointingHandCursor);
    connect(cancelBtn, &QPushButton::clicked, this, &QDialog::reject);
    buttonRow->addWidget(cancelBtn);

    auto* saveBtn = new QPushButton(QStringLiteral("Save Record"), this);
    saveBtn->setObjectName(QStringLiteral("saveRecordButton"));
    saveBtn->setCursor(Qt::PointingHandCursor);
    connect(saveBtn, &QPushButton::clicked, this, &AddLoginRecordDialog::handleSubmit);
    buttonRow->addWidget(saveBtn);

    root->addLayout(buttonRow);
}

void AddLoginRecordDialog::handleSubmit() {
    if (m_usernameEdit->text().trimmed().isEmpty()) {
        showError(QStringLiteral("Username is required."));
        m_usernameEdit->setFocus();
        return;
    }

    if (!m_dateEdit->date().isValid()) {
        showError(QStringLiteral("Please select a valid date."));
        return;
    }

    if (!m_timeEdit->time().isValid()) {
        showError(QStringLiteral("Please enter a valid time."));
        return;
    }

    if (m_statusCombo->currentIndex() <= 0) {
        showError(QStringLiteral("Please select a login status (SUCCESS or FAILED)."));
        m_statusCombo->setFocus();
        return;
    }

    LoginRecord candidate;
    candidate.username = m_usernameEdit->text().trimmed();
    candidate.date = m_dateEdit->date().toString(QStringLiteral("yyyy-MM-dd"));
    candidate.time = m_timeEdit->time().toString(QStringLiteral("hh:mm AP"));
    candidate.successful = (m_statusCombo->currentText() == QStringLiteral("SUCCESS"));
    candidate.notes = m_notesEdit->toPlainText().trimmed();

    QString validationError;
    if (!LogManager::validateRecord(candidate, &validationError)) {
        showError(validationError);
        return;
    }

    m_resultRecord = candidate;
    accept();
}

void AddLoginRecordDialog::showError(const QString& message) {
    m_errorLabel->setText(message);
    m_errorLabel->setVisible(true);
}

void AddLoginRecordDialog::clearError() {
    if (m_errorLabel->isVisible()) {
        m_errorLabel->clear();
        m_errorLabel->setVisible(false);
    }
}

LoginRecord AddLoginRecordDialog::record() const {
    return m_resultRecord;
}

} // namespace CyberShield

#include "UI/Dialogs/AlertDetailsDialog.h"

#include "UI/Dialogs/LoginRecordDetailsDialog.h"

#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStyle>
#include <QTextEdit>
#include <QVBoxLayout>

namespace CyberShield {

AlertDetailsDialog::AlertDetailsDialog(AlertManager* alertManager,
                                       LogManager* logManager,
                                       const QString& alertId,
                                       QWidget* parent)
    : QDialog(parent)
    , m_alertManager(alertManager)
    , m_logManager(logManager)
    , m_alertId(alertId) {
    setObjectName(QStringLiteral("cyberDialog"));
    setWindowTitle(QStringLiteral("Security Alert Investigation \u2014 %1").arg(alertId));
    setMinimumWidth(600);
    setModal(true);

    if (m_alertManager) {
        if (auto opt = m_alertManager->alertById(m_alertId); opt.has_value()) {
            m_alert = *opt;
        }
    }

    setupUi();
    refreshDisplay();
}

void AlertDetailsDialog::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 22, 24, 22);
    root->setSpacing(14);

    // Header
    auto* headerRow = new QHBoxLayout();
    auto* heading = new QLabel(QStringLiteral("Alert Investigation Details"), this);
    heading->setObjectName(QStringLiteral("sectionTitle"));
    headerRow->addWidget(heading);
    headerRow->addStretch(1);

    auto* riskBadge = new QLabel(m_alert.riskLevelText(), this);
    const QString riskType =
        (m_alert.riskLevel == RiskLevel::High) ? QStringLiteral("danger")
                                               : (m_alert.riskLevel == RiskLevel::Medium
                                                      ? QStringLiteral("warning")
                                                      : QStringLiteral("info"));
    riskBadge->setProperty("badge", riskType);
    headerRow->addWidget(riskBadge);

    m_statusBadge = new QLabel(this);
    m_statusBadge->setObjectName(QStringLiteral("alertDialogStatusBadge"));
    headerRow->addWidget(m_statusBadge);
    root->addLayout(headerRow);

    auto* divider = new QFrame(this);
    divider->setObjectName(QStringLiteral("divider"));
    divider->setFrameShape(QFrame::HLine);
    root->addWidget(divider);

    // Metadata Card
    auto* infoCard = new QFrame(this);
    infoCard->setProperty("card", true);
    auto* form = new QFormLayout(infoCard);
    form->setContentsMargins(18, 14, 18, 14);
    form->setHorizontalSpacing(22);
    form->setVerticalSpacing(9);

    auto addRow = [&](const QString& label, const QString& val, bool muted = false) {
        auto* lbl = new QLabel(val, infoCard);
        lbl->setWordWrap(true);
        lbl->setObjectName(muted ? QStringLiteral("mutedText") : QStringLiteral("profileName"));
        form->addRow(label, lbl);
    };

    addRow(QStringLiteral("Alert ID:"), m_alert.findingId);
    addRow(QStringLiteral("Username:"), m_alert.username);
    addRow(QStringLiteral("Detection Rule:"), m_alert.detectionRule);
    addRow(QStringLiteral("Description:"), m_alert.description);
    addRow(QStringLiteral("Detected At:"), m_alert.detectedAt);

    m_updatedAtLabel = new QLabel(infoCard);
    m_updatedAtLabel->setObjectName(QStringLiteral("mutedText"));
    form->addRow(QStringLiteral("Last Updated:"), m_updatedAtLabel);

    // Related Login Record row with View button
    auto* recordRow = new QHBoxLayout();
    const bool hasRecId = !m_alert.relatedRecordId.isEmpty();
    auto* recIdLabel = new QLabel(
        hasRecId ? m_alert.relatedRecordId : QStringLiteral("Not available"), infoCard);
    recIdLabel->setObjectName(hasRecId ? QStringLiteral("profileName")
                                       : QStringLiteral("mutedText"));
    recordRow->addWidget(recIdLabel);

    if (hasRecId) {
        auto* viewRecBtn = new QPushButton(QStringLiteral("View Related Login Record"), infoCard);
        viewRecBtn->setObjectName(QStringLiteral("viewRelatedRecordButton"));
        viewRecBtn->setProperty("variant", QStringLiteral("secondary"));
        viewRecBtn->setCursor(Qt::PointingHandCursor);
        connect(viewRecBtn, &QPushButton::clicked,
                this, &AlertDetailsDialog::handleViewRelatedRecord);
        recordRow->addWidget(viewRecBtn);
    }
    recordRow->addStretch(1);
    form->addRow(QStringLiteral("Related Record:"), recordRow);

    root->addWidget(infoCard);

    // Investigation Notes Card
    auto* notesCard = new QFrame(this);
    notesCard->setProperty("card", true);
    auto* notesLayout = new QVBoxLayout(notesCard);
    notesLayout->setContentsMargins(18, 14, 18, 14);
    notesLayout->setSpacing(10);

    auto* notesTitle = new QLabel(QStringLiteral("Investigation Notes"), notesCard);
    notesTitle->setObjectName(QStringLiteral("sectionTitle"));
    notesLayout->addWidget(notesTitle);

    m_notesHistory = new QTextEdit(notesCard);
    m_notesHistory->setObjectName(QStringLiteral("investigationNotesHistory"));
    m_notesHistory->setReadOnly(true);
    m_notesHistory->setMaximumHeight(115);
    notesLayout->addWidget(m_notesHistory);

    m_newNoteEdit = new QPlainTextEdit(notesCard);
    m_newNoteEdit->setObjectName(QStringLiteral("newInvestigationNoteInput"));
    m_newNoteEdit->setPlaceholderText(
        QStringLiteral("Add an investigation note explaining your review..."));
    m_newNoteEdit->setMaximumHeight(70);
    notesLayout->addWidget(m_newNoteEdit);

    m_noteErrorLabel = new QLabel(notesCard);
    m_noteErrorLabel->setObjectName(QStringLiteral("loginErrorLabel"));
    m_noteErrorLabel->setVisible(false);
    notesLayout->addWidget(m_noteErrorLabel);

    auto* addNoteRow = new QHBoxLayout();
    addNoteRow->addStretch(1);
    auto* addNoteBtn = new QPushButton(QStringLiteral("Add Note"), notesCard);
    addNoteBtn->setObjectName(QStringLiteral("addInvestigationNoteButton"));
    addNoteBtn->setProperty("variant", QStringLiteral("secondary"));
    addNoteBtn->setCursor(Qt::PointingHandCursor);
    connect(addNoteBtn, &QPushButton::clicked, this, &AlertDetailsDialog::handleAddNote);
    addNoteRow->addWidget(addNoteBtn);
    notesLayout->addLayout(addNoteRow);

    root->addWidget(notesCard);

    // Bottom Status Workflow + Close row
    auto* footerRow = new QHBoxLayout();
    footerRow->setSpacing(10);

    m_ackBtn = new QPushButton(QStringLiteral("Acknowledge"), this);
    m_ackBtn->setObjectName(QStringLiteral("dialogAcknowledgeButton"));
    m_ackBtn->setProperty("variant", QStringLiteral("secondary"));
    m_ackBtn->setCursor(Qt::PointingHandCursor);
    connect(m_ackBtn, &QPushButton::clicked, this, &AlertDetailsDialog::handleAcknowledge);
    footerRow->addWidget(m_ackBtn);

    m_resolveBtn = new QPushButton(QStringLiteral("Mark Resolved"), this);
    m_resolveBtn->setObjectName(QStringLiteral("dialogResolveButton"));
    m_resolveBtn->setCursor(Qt::PointingHandCursor);
    connect(m_resolveBtn, &QPushButton::clicked, this, &AlertDetailsDialog::handleResolve);
    footerRow->addWidget(m_resolveBtn);

    m_reopenBtn = new QPushButton(QStringLiteral("Reopen Alert"), this);
    m_reopenBtn->setObjectName(QStringLiteral("dialogReopenButton"));
    m_reopenBtn->setProperty("variant", QStringLiteral("secondary"));
    m_reopenBtn->setCursor(Qt::PointingHandCursor);
    connect(m_reopenBtn, &QPushButton::clicked, this, &AlertDetailsDialog::handleReopen);
    footerRow->addWidget(m_reopenBtn);

    footerRow->addStretch(1);

    auto* closeBtn = new QPushButton(QStringLiteral("Close"), this);
    closeBtn->setProperty("variant", QStringLiteral("secondary"));
    closeBtn->setCursor(Qt::PointingHandCursor);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    footerRow->addWidget(closeBtn);

    root->addLayout(footerRow);
}

void AlertDetailsDialog::refreshDisplay() {
    if (m_alertManager) {
        if (auto opt = m_alertManager->alertById(m_alertId); opt.has_value()) {
            m_alert = *opt;
        }
    }

    m_statusBadge->setText(m_alert.reviewStatusText());
    const QString statusBadgeType =
        (m_alert.reviewStatus == ReviewStatus::Resolved)
            ? QStringLiteral("success")
            : (m_alert.reviewStatus == ReviewStatus::Acknowledged
                   ? QStringLiteral("warning")
                   : QStringLiteral("info"));
    m_statusBadge->setProperty("badge", statusBadgeType);
    m_statusBadge->style()->unpolish(m_statusBadge);
    m_statusBadge->style()->polish(m_statusBadge);

    m_updatedAtLabel->setText(
        m_alert.updatedAt.isEmpty() ? m_alert.detectedAt : m_alert.updatedAt);

    // Status workflow button visibility
    m_ackBtn->setVisible(m_alert.reviewStatus == ReviewStatus::New);
    m_resolveBtn->setVisible(m_alert.reviewStatus != ReviewStatus::Resolved);
    m_reopenBtn->setVisible(m_alert.reviewStatus == ReviewStatus::Resolved);

    // Notes history
    if (m_alert.investigationNotes.empty()) {
        m_notesHistory->setPlainText(
            QStringLiteral("No investigation notes have been added yet."));
    } else {
        QStringList lines;
        for (const auto& n : m_alert.investigationNotes) {
            if (!n.timestamp.isEmpty()) {
                lines.append(QStringLiteral("[%1] %2").arg(n.timestamp, n.text));
            } else {
                lines.append(n.text);
            }
        }
        m_notesHistory->setPlainText(lines.join(QStringLiteral("\n\n")));
    }
}

void AlertDetailsDialog::handleAcknowledge() {
    if (!m_alertManager) {
        return;
    }
    QString err;
    if (!m_alertManager->acknowledgeAlert(m_alertId, &err)) {
        QMessageBox::warning(this, QStringLiteral("Update Failed"), err);
        return;
    }
    m_modified = true;
    refreshDisplay();
}

void AlertDetailsDialog::handleResolve() {
    if (!m_alertManager) {
        return;
    }
    QString err;
    if (!m_alertManager->resolveAlert(m_alertId, &err)) {
        QMessageBox::warning(this, QStringLiteral("Update Failed"), err);
        return;
    }
    m_modified = true;
    refreshDisplay();
}

void AlertDetailsDialog::handleReopen() {
    if (!m_alertManager) {
        return;
    }
    const auto reply = QMessageBox::question(
        this,
        QStringLiteral("Confirm Reopen Alert"),
        QStringLiteral("Reopen resolved alert %1 and mark its status as New?").arg(m_alertId),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (reply != QMessageBox::Yes) {
        return;
    }

    QString err;
    if (!m_alertManager->reopenAlert(m_alertId, &err)) {
        QMessageBox::warning(this, QStringLiteral("Reopen Failed"), err);
        return;
    }
    m_modified = true;
    refreshDisplay();
}

void AlertDetailsDialog::handleAddNote() {
    if (!m_alertManager) {
        return;
    }
    const QString text = m_newNoteEdit->toPlainText().trimmed();
    if (text.isEmpty()) {
        m_noteErrorLabel->setText(QStringLiteral("Please enter an investigation note before adding."));
        m_noteErrorLabel->setVisible(true);
        return;
    }

    QString err;
    if (!m_alertManager->addInvestigationNote(m_alertId, text, &err)) {
        m_noteErrorLabel->setText(err);
        m_noteErrorLabel->setVisible(true);
        return;
    }

    m_noteErrorLabel->setVisible(false);
    m_newNoteEdit->clear();
    m_modified = true;
    refreshDisplay();
}

void AlertDetailsDialog::handleViewRelatedRecord() {
    if (!m_logManager || m_alert.relatedRecordId.isEmpty()) {
        QMessageBox::information(
            this,
            QStringLiteral("Related Login Record"),
            QStringLiteral("No related login record ID is available for this alert."));
        return;
    }

    m_logManager->loadRecords();
    const auto recOpt = m_logManager->findById(m_alert.relatedRecordId);
    if (!recOpt.has_value()) {
        QMessageBox::information(
            this,
            QStringLiteral("Related Record Not Found"),
            QStringLiteral("Login record %1 could not be found in data/logins.txt.\n"
                           "It may have been removed from the local simulation file.")
                .arg(m_alert.relatedRecordId));
        return;
    }

    const auto linkedFindings =
        m_alertManager ? m_alertManager->alertsForRecord(recOpt->recordId)
                       : std::vector<SecurityFinding>{m_alert};
    LoginRecordDetailsDialog recDialog(*recOpt, linkedFindings, this);
    recDialog.exec();
}

bool AlertDetailsDialog::wasModified() const {
    return m_modified;
}

} // namespace CyberShield

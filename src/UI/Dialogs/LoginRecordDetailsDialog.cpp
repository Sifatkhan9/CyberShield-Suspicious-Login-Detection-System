#include "UI/Dialogs/LoginRecordDetailsDialog.h"

#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>

namespace CyberShield {

LoginRecordDetailsDialog::LoginRecordDetailsDialog(const LoginRecord& record,
                                                   const std::vector<SecurityFinding>& findings,
                                                   QWidget* parent)
    : QDialog(parent) {
    setObjectName(QStringLiteral("cyberDialog"));
    setWindowTitle(QStringLiteral("Login Record Details \u2014 %1").arg(record.recordId));
    setMinimumWidth(520);
    setModal(true);
    setupUi(record, findings);
}

void LoginRecordDetailsDialog::setupUi(const LoginRecord& record,
                                       const std::vector<SecurityFinding>& findings) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 22, 24, 22);
    root->setSpacing(14);

    auto* heading = new QLabel(QStringLiteral("Authentication Record Details"), this);
    heading->setObjectName(QStringLiteral("sectionTitle"));
    root->addWidget(heading);

    auto* divider = new QFrame(this);
    divider->setObjectName(QStringLiteral("divider"));
    divider->setFrameShape(QFrame::HLine);
    root->addWidget(divider);

    auto* infoCard = new QFrame(this);
    infoCard->setProperty("card", true);
    auto* form = new QFormLayout(infoCard);
    form->setContentsMargins(18, 16, 18, 16);
    form->setHorizontalSpacing(22);
    form->setVerticalSpacing(11);

    auto addRow = [&](const QString& label, const QString& value, bool muted = false) {
        auto* valLabel = new QLabel(value, infoCard);
        valLabel->setWordWrap(true);
        valLabel->setObjectName(muted ? QStringLiteral("mutedText")
                                      : QStringLiteral("profileName"));
        form->addRow(label, valLabel);
    };

    addRow(QStringLiteral("Record ID:"), record.recordId);
    addRow(QStringLiteral("Username:"), record.username);
    addRow(QStringLiteral("Date:"), record.date);
    addRow(QStringLiteral("Time:"), record.time);

    auto* statusBadge = new QLabel(record.statusText(), infoCard);
    statusBadge->setProperty("badge", record.successful ? QStringLiteral("success")
                                                        : QStringLiteral("danger"));
    form->addRow(QStringLiteral("Login Result:"), statusBadge);

    addRow(QStringLiteral("IP Address:"),
           record.ipAddress.isEmpty() ? QStringLiteral("Not Recorded") : record.ipAddress,
           record.ipAddress.isEmpty());

    addRow(QStringLiteral("Notes:"),
           record.notes.isEmpty() ? QStringLiteral("None") : record.notes,
           record.notes.isEmpty());

    root->addWidget(infoCard);

    // Detection Findings Section (supports zero, one, or multiple findings per record)
    auto* findingsCard = new QFrame(this);
    findingsCard->setProperty("card", true);
    auto* findingsLayout = new QVBoxLayout(findingsCard);
    findingsLayout->setContentsMargins(18, 14, 18, 14);
    findingsLayout->setSpacing(10);

    auto* findingsTitle = new QLabel(
        QStringLiteral("Detection Findings (%1)").arg(findings.size()), findingsCard);
    findingsTitle->setObjectName(QStringLiteral("sectionTitle"));
    findingsLayout->addWidget(findingsTitle);

    if (findings.empty()) {
        auto* noneLbl = new QLabel(
            QStringLiteral("No suspicious detection findings are linked to this record."),
            findingsCard);
        noneLbl->setObjectName(QStringLiteral("mutedText"));
        noneLbl->setWordWrap(true);
        findingsLayout->addWidget(noneLbl);
    } else {
        for (const auto& f : findings) {
            auto* itemRow = new QHBoxLayout();
            itemRow->setSpacing(10);

            auto* riskBadge = new QLabel(f.riskLevelText(), findingsCard);
            const QString badgeType =
                (f.riskLevel == RiskLevel::High) ? QStringLiteral("danger")
                                                 : (f.riskLevel == RiskLevel::Medium
                                                        ? QStringLiteral("warning")
                                                        : QStringLiteral("info"));
            riskBadge->setProperty("badge", badgeType);
            itemRow->addWidget(riskBadge, 0, Qt::AlignTop);

            auto* textBox = new QVBoxLayout();
            textBox->setSpacing(2);

            auto* ruleLbl = new QLabel(
                QStringLiteral("%1 (%2)").arg(f.detectionRule, f.findingId), findingsCard);
            ruleLbl->setObjectName(QStringLiteral("profileName"));
            textBox->addWidget(ruleLbl);

            auto* descLbl = new QLabel(f.description, findingsCard);
            descLbl->setObjectName(QStringLiteral("mutedText"));
            descLbl->setWordWrap(true);
            textBox->addWidget(descLbl);

            itemRow->addLayout(textBox, 1);
            findingsLayout->addLayout(itemRow);
        }
    }

    root->addWidget(findingsCard);

    auto* buttonRow = new QHBoxLayout();
    buttonRow->addStretch(1);

    auto* closeBtn = new QPushButton(QStringLiteral("Close"), this);
    closeBtn->setObjectName(QStringLiteral("closeDetailsButton"));
    closeBtn->setCursor(Qt::PointingHandCursor);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    buttonRow->addWidget(closeBtn);

    root->addLayout(buttonRow);
}

} // namespace CyberShield

#include "UI/Dialogs/UserDetailsDialog.h"

#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>

namespace CyberShield {

UserDetailsDialog::UserDetailsDialog(const User& user,
                                     const UserLoginStats& stats,
                                     QWidget* parent)
    : QDialog(parent) {
    setObjectName(QStringLiteral("cyberDialog"));
    setWindowTitle(QStringLiteral("User Details \u2014 %1").arg(user.username));
    setMinimumWidth(480);
    setModal(true);
    setupUi(user, stats);
}

void UserDetailsDialog::setupUi(const User& user, const UserLoginStats& stats) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 22, 24, 22);
    root->setSpacing(14);

    auto* heading = new QLabel(QStringLiteral("User Account Details"), this);
    heading->setObjectName(QStringLiteral("sectionTitle"));
    root->addWidget(heading);

    auto* divider = new QFrame(this);
    divider->setObjectName(QStringLiteral("divider"));
    divider->setFrameShape(QFrame::HLine);
    root->addWidget(divider);

    auto* card = new QFrame(this);
    card->setProperty("card", true);
    auto* form = new QFormLayout(card);
    form->setContentsMargins(18, 16, 18, 16);
    form->setHorizontalSpacing(22);
    form->setVerticalSpacing(11);

    auto addRow = [&](const QString& label, const QString& value, bool unavailable = false) {
        auto* val = new QLabel(unavailable ? QStringLiteral("Not available") : value, card);
        val->setWordWrap(true);
        val->setObjectName(unavailable ? QStringLiteral("mutedText")
                                       : QStringLiteral("profileName"));
        form->addRow(label, val);
    };

    addRow(QStringLiteral("User ID:"), user.userId);
    addRow(QStringLiteral("Username:"), user.username);
    addRow(QStringLiteral("Full Name:"), user.fullName, user.fullName.isEmpty());
    addRow(QStringLiteral("Email:"), user.email, user.email.isEmpty());

    auto* statusBadge = new QLabel(user.statusText(), card);
    statusBadge->setProperty("badge", user.active ? QStringLiteral("success")
                                                  : QStringLiteral("warning"));
    form->addRow(QStringLiteral("Account Status:"), statusBadge);

    addRow(QStringLiteral("Total Login Attempts:"), QString::number(stats.totalAttempts));
    addRow(QStringLiteral("Successful Login Attempts:"), QString::number(stats.successfulAttempts));
    addRow(QStringLiteral("Failed Login Attempts:"), QString::number(stats.failedAttempts));
    addRow(QStringLiteral("Last Login:"), stats.lastLogin, stats.lastLogin.isEmpty());
    addRow(QStringLiteral("Notes:"), user.notes, user.notes.isEmpty());

    root->addWidget(card);

    auto* buttonRow = new QHBoxLayout();
    buttonRow->addStretch(1);

    auto* closeBtn = new QPushButton(QStringLiteral("Close"), this);
    closeBtn->setObjectName(QStringLiteral("closeUserDetailsButton"));
    closeBtn->setCursor(Qt::PointingHandCursor);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    buttonRow->addWidget(closeBtn);

    root->addLayout(buttonRow);
}

} // namespace CyberShield

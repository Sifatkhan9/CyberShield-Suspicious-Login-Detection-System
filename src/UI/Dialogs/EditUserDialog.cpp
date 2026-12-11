#include "UI/Dialogs/EditUserDialog.h"

#include "Managers/UserManager.h"

#include <QComboBox>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>

namespace CyberShield {

EditUserDialog::EditUserDialog(const User& existingUser, QWidget* parent)
    : QDialog(parent)
    , m_user(existingUser) {
    setObjectName(QStringLiteral("cyberDialog"));
    setWindowTitle(QStringLiteral("Edit User \u2014 %1").arg(existingUser.username));
    setMinimumWidth(460);
    setModal(true);
    setupUi();
}

void EditUserDialog::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 22, 24, 22);
    root->setSpacing(14);

    auto* heading = new QLabel(QStringLiteral("Edit User Account"), this);
    heading->setObjectName(QStringLiteral("sectionTitle"));
    root->addWidget(heading);

    auto* subtitle = new QLabel(
        QStringLiteral("User ID and Username are preserved to keep historical login links consistent."),
        this);
    subtitle->setObjectName(QStringLiteral("mutedText"));
    subtitle->setWordWrap(true);
    root->addWidget(subtitle);

    auto* divider = new QFrame(this);
    divider->setObjectName(QStringLiteral("divider"));
    divider->setFrameShape(QFrame::HLine);
    root->addWidget(divider);

    auto* form = new QFormLayout();
    form->setHorizontalSpacing(18);
    form->setVerticalSpacing(12);

    auto* idLabel = new QLabel(m_user.userId, this);
    idLabel->setObjectName(QStringLiteral("mutedText"));
    form->addRow(QStringLiteral("User ID:"), idLabel);

    auto* usernameLabel = new QLabel(m_user.username, this);
    usernameLabel->setObjectName(QStringLiteral("profileName"));
    form->addRow(QStringLiteral("Username:"), usernameLabel);

    m_fullNameEdit = new QLineEdit(m_user.fullName, this);
    m_fullNameEdit->setObjectName(QStringLiteral("editUserFullName"));
    form->addRow(QStringLiteral("Full Name:"), m_fullNameEdit);

    m_emailEdit = new QLineEdit(m_user.email, this);
    m_emailEdit->setObjectName(QStringLiteral("editUserEmail"));
    connect(m_emailEdit, &QLineEdit::textChanged, this, &EditUserDialog::clearError);
    form->addRow(QStringLiteral("Email:"), m_emailEdit);

    m_statusCombo = new QComboBox(this);
    m_statusCombo->setObjectName(QStringLiteral("editUserStatus"));
    m_statusCombo->addItems({QStringLiteral("Active"), QStringLiteral("Inactive")});
    m_statusCombo->setCurrentIndex(m_user.active ? 0 : 1);
    form->addRow(QStringLiteral("Account Status:"), m_statusCombo);

    m_notesEdit = new QPlainTextEdit(m_user.notes, this);
    m_notesEdit->setObjectName(QStringLiteral("editUserNotes"));
    m_notesEdit->setMaximumHeight(80);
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

    auto* saveBtn = new QPushButton(QStringLiteral("Save Changes"), this);
    saveBtn->setObjectName(QStringLiteral("saveEditUserButton"));
    saveBtn->setCursor(Qt::PointingHandCursor);
    connect(saveBtn, &QPushButton::clicked, this, &EditUserDialog::handleSubmit);
    buttonRow->addWidget(saveBtn);

    root->addLayout(buttonRow);
}

void EditUserDialog::handleSubmit() {
    User candidate = m_user;
    candidate.fullName = m_fullNameEdit->text().trimmed();
    candidate.email = m_emailEdit->text().trimmed();
    candidate.active = (m_statusCombo->currentIndex() == 0);
    candidate.notes = m_notesEdit->toPlainText().trimmed();

    QString validationError;
    if (!UserManager::validateUser(candidate, &validationError)) {
        showError(validationError);
        return;
    }

    m_user = candidate;
    accept();
}

void EditUserDialog::showError(const QString& message) {
    m_errorLabel->setText(message);
    m_errorLabel->setVisible(true);
}

void EditUserDialog::clearError() {
    if (m_errorLabel->isVisible()) {
        m_errorLabel->clear();
        m_errorLabel->setVisible(false);
    }
}

User EditUserDialog::updatedUser() const {
    return m_user;
}

} // namespace CyberShield

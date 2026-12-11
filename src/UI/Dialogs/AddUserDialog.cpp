#include "UI/Dialogs/AddUserDialog.h"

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

AddUserDialog::AddUserDialog(const UserManager* userManager, QWidget* parent)
    : QDialog(parent)
    , m_userManager(userManager) {
    setObjectName(QStringLiteral("cyberDialog"));
    setWindowTitle(QStringLiteral("Add New User"));
    setMinimumWidth(460);
    setModal(true);
    setupUi();
}

void AddUserDialog::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 22, 24, 22);
    root->setSpacing(14);

    auto* heading = new QLabel(QStringLiteral("Add New User"), this);
    heading->setObjectName(QStringLiteral("sectionTitle"));
    root->addWidget(heading);

    auto* subtitle = new QLabel(
        QStringLiteral("Register a user account for monitoring in CyberShield."), this);
    subtitle->setObjectName(QStringLiteral("mutedText"));
    root->addWidget(subtitle);

    auto* divider = new QFrame(this);
    divider->setObjectName(QStringLiteral("divider"));
    divider->setFrameShape(QFrame::HLine);
    root->addWidget(divider);

    auto* form = new QFormLayout();
    form->setHorizontalSpacing(18);
    form->setVerticalSpacing(12);

    m_usernameEdit = new QLineEdit(this);
    m_usernameEdit->setObjectName(QStringLiteral("addUserUsername"));
    m_usernameEdit->setPlaceholderText(QStringLiteral("Unique username (e.g., ali.khan)"));
    connect(m_usernameEdit, &QLineEdit::textChanged, this, &AddUserDialog::clearError);
    form->addRow(QStringLiteral("Username *:"), m_usernameEdit);

    m_fullNameEdit = new QLineEdit(this);
    m_fullNameEdit->setObjectName(QStringLiteral("addUserFullName"));
    m_fullNameEdit->setPlaceholderText(QStringLiteral("Full name (optional)"));
    form->addRow(QStringLiteral("Full Name:"), m_fullNameEdit);

    m_emailEdit = new QLineEdit(this);
    m_emailEdit->setObjectName(QStringLiteral("addUserEmail"));
    m_emailEdit->setPlaceholderText(QStringLiteral("user@example.com (optional)"));
    connect(m_emailEdit, &QLineEdit::textChanged, this, &AddUserDialog::clearError);
    form->addRow(QStringLiteral("Email:"), m_emailEdit);

    m_statusCombo = new QComboBox(this);
    m_statusCombo->setObjectName(QStringLiteral("addUserStatus"));
    m_statusCombo->addItems({
        QStringLiteral("Select status..."),
        QStringLiteral("Active"),
        QStringLiteral("Inactive")
    });
    connect(m_statusCombo, &QComboBox::currentIndexChanged,
            this, &AddUserDialog::clearError);
    form->addRow(QStringLiteral("Account Status *:"), m_statusCombo);

    m_notesEdit = new QPlainTextEdit(this);
    m_notesEdit->setObjectName(QStringLiteral("addUserNotes"));
    m_notesEdit->setPlaceholderText(QStringLiteral("Optional administrative notes..."));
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

    auto* saveBtn = new QPushButton(QStringLiteral("Save User"), this);
    saveBtn->setObjectName(QStringLiteral("saveUserButton"));
    saveBtn->setCursor(Qt::PointingHandCursor);
    connect(saveBtn, &QPushButton::clicked, this, &AddUserDialog::handleSubmit);
    buttonRow->addWidget(saveBtn);

    root->addLayout(buttonRow);
}

void AddUserDialog::handleSubmit() {
    if (m_statusCombo->currentIndex() <= 0) {
        showError(QStringLiteral("Please select an account status (Active or Inactive)."));
        m_statusCombo->setFocus();
        return;
    }

    User candidate;
    candidate.username = m_usernameEdit->text().trimmed();
    candidate.fullName = m_fullNameEdit->text().trimmed();
    candidate.email = m_emailEdit->text().trimmed();
    candidate.active = (m_statusCombo->currentIndex() == 1);
    candidate.notes = m_notesEdit->toPlainText().trimmed();

    QString validationError;
    if (!UserManager::validateUser(candidate, &validationError)) {
        showError(validationError);
        return;
    }

    if (m_userManager && m_userManager->usernameExists(candidate.username)) {
        showError(QStringLiteral("Username \"%1\" is already registered. Choose another username.")
                      .arg(candidate.username));
        m_usernameEdit->setFocus();
        return;
    }

    m_resultUser = candidate;
    accept();
}

void AddUserDialog::showError(const QString& message) {
    m_errorLabel->setText(message);
    m_errorLabel->setVisible(true);
}

void AddUserDialog::clearError() {
    if (m_errorLabel->isVisible()) {
        m_errorLabel->clear();
        m_errorLabel->setVisible(false);
    }
}

User AddUserDialog::user() const {
    return m_resultUser;
}

} // namespace CyberShield

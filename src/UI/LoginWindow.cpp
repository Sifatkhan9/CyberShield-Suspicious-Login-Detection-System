#include "UI/LoginWindow.h"

#include "Core/AuthManager.h"
#include "UI/Components/UiHelpers.h"

#include <QColor>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSize>
#include <QVBoxLayout>

namespace CyberShield {

namespace {
constexpr int kInitialLoginWidth = 1060;
constexpr int kInitialLoginHeight = 680;
constexpr int kMinLoginWidth = 860;
constexpr int kMinLoginHeight = 560;
} // namespace

LoginWindow::LoginWindow(AuthManager* authManager, QWidget* parent)
    : QWidget(parent)
    , m_authManager(authManager) {
    configureWindow();
    setupUi();
}

void LoginWindow::configureWindow() {
    setObjectName(QStringLiteral("loginWindow"));
    setWindowTitle(QStringLiteral("CyberShield \u2014 Administrator Sign In"));
    resize(kInitialLoginWidth, kInitialLoginHeight);
    setMinimumSize(kMinLoginWidth, kMinLoginHeight);
    setWindowIcon(QIcon(UiHelpers::loadShieldLogo(64)));
    setAttribute(Qt::WA_StyledBackground, true);
}

void LoginWindow::setupUi() {
    auto* rootLayout = new QHBoxLayout(this);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);

    // Two-panel responsive layout: left branding panel + right login card panel
    rootLayout->addWidget(createBrandPanel(), 11);
    rootLayout->addWidget(createFormPanel(), 13);
}

QFrame* LoginWindow::createBrandPanel() {
    auto* panel = new QFrame(this);
    panel->setObjectName(QStringLiteral("loginBrandPanel"));

    auto* layout = new QVBoxLayout(panel);
    layout->setContentsMargins(48, 48, 48, 36);
    layout->setSpacing(14);

    // Top-left CyberShield brand mark
    auto* brandRow = new QHBoxLayout();
    brandRow->setSpacing(12);

    auto* logoLabel = new QLabel(panel);
    logoLabel->setPixmap(UiHelpers::loadShieldLogo(48));
    logoLabel->setFixedSize(48, 48);
    brandRow->addWidget(logoLabel);

    auto* brandName = new QLabel(QStringLiteral("CyberShield"), panel);
    brandName->setObjectName(QStringLiteral("loginBrandName"));
    brandRow->addWidget(brandName);
    brandRow->addStretch(1);

    layout->addLayout(brandRow);
    layout->addStretch(1);

    // Subtle decorative accent pill
    auto* badge = new QLabel(QStringLiteral("SECURITY MONITORING PLATFORM"), panel);
    badge->setObjectName(QStringLiteral("loginTagBadge"));
    layout->addWidget(badge, 0, Qt::AlignLeft);

    // Main hero heading
    auto* heroHeading = new QLabel(
        QStringLiteral("Protecting Your Digital Environment"), panel);
    heroHeading->setObjectName(QStringLiteral("loginHeroHeading"));
    heroHeading->setWordWrap(true);
    layout->addWidget(heroHeading);

    // Short decorative cyan accent line
    auto* accentBar = new QFrame(panel);
    accentBar->setObjectName(QStringLiteral("loginAccentBar"));
    accentBar->setFixedSize(64, 3);
    layout->addWidget(accentBar);

    layout->addSpacing(4);

    // Short description
    auto* description = new QLabel(
        QStringLiteral("Monitor authentication logs, detect suspicious login patterns, "
                       "and investigate security alerts from a unified offline desktop console."),
        panel);
    description->setObjectName(QStringLiteral("loginHeroDescription"));
    description->setWordWrap(true);
    layout->addWidget(description);

    layout->addSpacing(14);

    // Subtle cybersecurity-inspired feature cards
    layout->addWidget(createFeaturePill(
        QStringLiteral("Rule-Based Suspicious Login Detection"), panel));
    layout->addWidget(createFeaturePill(
        QStringLiteral("Repeated Failure & Unusual Hour Alerts"), panel));
    layout->addWidget(createFeaturePill(
        QStringLiteral("Local Offline Audit & Risk Reporting"), panel));

    layout->addStretch(2);

    // Subtle bottom version label
    auto* versionLabel = new QLabel(
        QStringLiteral("CyberShield Desktop  \u2022  v1.0.0"), panel);
    versionLabel->setObjectName(QStringLiteral("mutedText"));
    layout->addWidget(versionLabel);

    return panel;
}

QFrame* LoginWindow::createFeaturePill(const QString& text, QWidget* parent) {
    auto* pill = new QFrame(parent);
    pill->setObjectName(QStringLiteral("loginFeaturePill"));

    auto* row = new QHBoxLayout(pill);
    row->setContentsMargins(14, 10, 14, 10);
    row->setSpacing(10);

    auto* dot = new QLabel(QStringLiteral("\u25CF"), pill);
    dot->setStyleSheet(QStringLiteral("color: #06B6D4; font-size: 9px;"));
    row->addWidget(dot);

    auto* label = new QLabel(text, pill);
    label->setObjectName(QStringLiteral("loginFeatureText"));
    row->addWidget(label, 1);

    return pill;
}

QWidget* LoginWindow::createFormPanel() {
    auto* panel = new QWidget(this);
    panel->setObjectName(QStringLiteral("loginFormPanel"));
    panel->setAttribute(Qt::WA_StyledBackground, true);

    auto* outerLayout = new QVBoxLayout(panel);
    outerLayout->setContentsMargins(40, 40, 40, 40);
    outerLayout->addStretch(1);

    // Centered Login Card
    auto* card = new QFrame(panel);
    card->setObjectName(QStringLiteral("loginCard"));
    card->setMinimumWidth(380);
    card->setMaximumWidth(440);

    auto* shadow = new QGraphicsDropShadowEffect(card);
    shadow->setBlurRadius(30);
    shadow->setOffset(0, 10);
    shadow->setColor(QColor(0, 0, 0, 110));
    card->setGraphicsEffect(shadow);

    auto* cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(36, 36, 36, 32);
    cardLayout->setSpacing(14);

    // Heading & Subtitle
    auto* heading = new QLabel(QStringLiteral("Welcome Back"), card);
    heading->setObjectName(QStringLiteral("loginCardHeading"));
    cardLayout->addWidget(heading);

    auto* subtitle = new QLabel(
        QStringLiteral("Sign in to access your security dashboard"), card);
    subtitle->setObjectName(QStringLiteral("pageSubtitle"));
    subtitle->setWordWrap(true);
    cardLayout->addWidget(subtitle);

    cardLayout->addSpacing(8);

    // Username Field
    auto* userLabel = new QLabel(QStringLiteral("Username"), card);
    userLabel->setObjectName(QStringLiteral("inputLabel"));
    cardLayout->addWidget(userLabel);

    m_usernameInput = new QLineEdit(card);
    m_usernameInput->setObjectName(QStringLiteral("loginInput"));
    m_usernameInput->setPlaceholderText(QStringLiteral("Enter administrator username"));
    m_usernameInput->setMinimumHeight(42);
    connect(m_usernameInput, &QLineEdit::textChanged, this, &LoginWindow::clearError);
    connect(m_usernameInput, &QLineEdit::returnPressed, this, [this]() {
        if (m_passwordInput) {
            m_passwordInput->setFocus();
        }
    });
    cardLayout->addWidget(m_usernameInput);

    // Password Field with Show/Hide Toggle
    auto* passLabel = new QLabel(QStringLiteral("Password"), card);
    passLabel->setObjectName(QStringLiteral("inputLabel"));
    cardLayout->addWidget(passLabel);

    auto* passwordContainer = new QFrame(card);
    passwordContainer->setObjectName(QStringLiteral("passwordContainer"));
    passwordContainer->setMinimumHeight(42);

    auto* passRow = new QHBoxLayout(passwordContainer);
    passRow->setContentsMargins(2, 0, 6, 0);
    passRow->setSpacing(4);

    m_passwordInput = new QLineEdit(passwordContainer);
    m_passwordInput->setObjectName(QStringLiteral("passwordInnerInput"));
    m_passwordInput->setPlaceholderText(QStringLiteral("Enter password"));
    m_passwordInput->setEchoMode(QLineEdit::Password);
    connect(m_passwordInput, &QLineEdit::textChanged, this, &LoginWindow::clearError);
    connect(m_passwordInput, &QLineEdit::returnPressed, this, &LoginWindow::handleLoginAttempt);
    passRow->addWidget(m_passwordInput, 1);

    m_togglePasswordBtn = new QPushButton(passwordContainer);
    m_togglePasswordBtn->setObjectName(QStringLiteral("passwordToggleButton"));
    m_togglePasswordBtn->setIcon(QIcon(QStringLiteral(":/icons/eye.svg")));
    m_togglePasswordBtn->setIconSize(QSize(18, 18));
    m_togglePasswordBtn->setFixedSize(32, 32);
    m_togglePasswordBtn->setCursor(Qt::PointingHandCursor);
    m_togglePasswordBtn->setToolTip(QStringLiteral("Show password"));
    m_togglePasswordBtn->setFocusPolicy(Qt::NoFocus);
    connect(m_togglePasswordBtn, &QPushButton::clicked,
            this, &LoginWindow::togglePasswordVisibility);
    passRow->addWidget(m_togglePasswordBtn);

    cardLayout->addWidget(passwordContainer);

    // Inline Validation / Error Banner (hidden until an error occurs)
    m_errorLabel = new QLabel(card);
    m_errorLabel->setObjectName(QStringLiteral("loginErrorLabel"));
    m_errorLabel->setWordWrap(true);
    m_errorLabel->setVisible(false);
    cardLayout->addWidget(m_errorLabel);

    cardLayout->addSpacing(4);

    // Primary Sign In Button
    m_loginButton = new QPushButton(QStringLiteral("Sign In"), card);
    m_loginButton->setObjectName(QStringLiteral("loginPrimaryButton"));
    m_loginButton->setMinimumHeight(44);
    m_loginButton->setCursor(Qt::PointingHandCursor);
    connect(m_loginButton, &QPushButton::clicked, this, &LoginWindow::handleLoginAttempt);
    cardLayout->addWidget(m_loginButton);

    cardLayout->addSpacing(8);

    // Divider + Footer
    auto* divider = new QFrame(card);
    divider->setObjectName(QStringLiteral("divider"));
    divider->setFrameShape(QFrame::HLine);
    cardLayout->addWidget(divider);

    auto* footer = new QLabel(
        QStringLiteral("Authorized Administrator Access Only"), card);
    footer->setObjectName(QStringLiteral("mutedText"));
    footer->setAlignment(Qt::AlignCenter);
    cardLayout->addWidget(footer);

    outerLayout->addWidget(card, 0, Qt::AlignHCenter);
    outerLayout->addStretch(1);

    return panel;
}

void LoginWindow::handleLoginAttempt() {
    if (!m_authManager) {
        showError(QStringLiteral("Authentication service is unavailable."));
        return;
    }

    const QString username = m_usernameInput->text();
    const QString password = m_passwordInput->text();

    const AuthResult result = m_authManager->authenticate(username, password);
    if (!result.success) {
        showError(result.message);
        return;
    }

    clearError();
    emit loginSucceeded(result.username);
}

void LoginWindow::togglePasswordVisibility() {
    m_passwordVisible = !m_passwordVisible;

    if (m_passwordVisible) {
        m_passwordInput->setEchoMode(QLineEdit::Normal);
        m_togglePasswordBtn->setIcon(QIcon(QStringLiteral(":/icons/eye_off.svg")));
        m_togglePasswordBtn->setToolTip(QStringLiteral("Hide password"));
    } else {
        m_passwordInput->setEchoMode(QLineEdit::Password);
        m_togglePasswordBtn->setIcon(QIcon(QStringLiteral(":/icons/eye.svg")));
        m_togglePasswordBtn->setToolTip(QStringLiteral("Show password"));
    }
}

void LoginWindow::showError(const QString& message) {
    if (!m_errorLabel) {
        return;
    }
    m_errorLabel->setText(message);
    m_errorLabel->setVisible(true);
}

void LoginWindow::clearError() {
    if (m_errorLabel && m_errorLabel->isVisible()) {
        m_errorLabel->clear();
        m_errorLabel->setVisible(false);
    }
}

void LoginWindow::resetForm() {
    if (m_passwordInput) {
        m_passwordInput->clear();
        m_passwordInput->setEchoMode(QLineEdit::Password);
    }
    if (m_togglePasswordBtn) {
        m_togglePasswordBtn->setIcon(QIcon(QStringLiteral(":/icons/eye.svg")));
        m_togglePasswordBtn->setToolTip(QStringLiteral("Show password"));
    }
    m_passwordVisible = false;
    clearError();

    if (m_usernameInput) {
        m_usernameInput->setFocus();
        m_usernameInput->selectAll();
    }
}

} // namespace CyberShield

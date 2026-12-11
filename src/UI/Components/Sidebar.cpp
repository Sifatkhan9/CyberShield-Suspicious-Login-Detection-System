#include "UI/Components/Sidebar.h"

#include "UI/Components/UiHelpers.h"

#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QPushButton>
#include <QSize>
#include <QStyle>
#include <QVBoxLayout>

namespace CyberShield {

namespace {
constexpr int kSidebarWidth = 240;
} // namespace

Sidebar::Sidebar(QWidget* parent)
    : QWidget(parent) {
    setObjectName(QStringLiteral("sidebar"));
    setFixedWidth(kSidebarWidth);
    setAttribute(Qt::WA_StyledBackground, true);
    setupUi();
}

void Sidebar::setupUi() {
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(16, 20, 16, 16);
    rootLayout->setSpacing(6);

    // ----- Top Brand Section -----
    auto* brandRow = new QHBoxLayout();
    brandRow->setSpacing(12);
    brandRow->setContentsMargins(4, 2, 4, 10);

    auto* logoLabel = new QLabel(this);
    logoLabel->setPixmap(UiHelpers::loadShieldLogo(36));
    logoLabel->setFixedSize(36, 36);
    brandRow->addWidget(logoLabel);

    auto* brandTextLayout = new QVBoxLayout();
    brandTextLayout->setSpacing(1);
    brandTextLayout->setContentsMargins(0, 0, 0, 0);

    auto* appName = new QLabel(QStringLiteral("CyberShield"), this);
    appName->setObjectName(QStringLiteral("sidebarBrand"));
    brandTextLayout->addWidget(appName);

    auto* appSub = new QLabel(QStringLiteral("Security Monitoring"), this);
    appSub->setObjectName(QStringLiteral("sidebarSubtitle"));
    brandTextLayout->addWidget(appSub);

    brandRow->addLayout(brandTextLayout, 1);
    rootLayout->addLayout(brandRow);

    auto* topDivider = new QFrame(this);
    topDivider->setObjectName(QStringLiteral("divider"));
    topDivider->setFrameShape(QFrame::HLine);
    rootLayout->addWidget(topDivider);
    rootLayout->addSpacing(10);

    // ----- Navigation Section Label -----
    auto* navHeader = new QLabel(QStringLiteral("NAVIGATION"), this);
    navHeader->setObjectName(QStringLiteral("sidebarSectionLabel"));
    rootLayout->addWidget(navHeader);
    rootLayout->addSpacing(4);

    // ----- Navigation Items -----
    rootLayout->addWidget(createNavButton(
        PageId::Dashboard, QStringLiteral("Dashboard"), QStringLiteral(":/icons/dashboard.svg")));
    rootLayout->addWidget(createNavButton(
        PageId::LoginRecords, QStringLiteral("Login Records"), QStringLiteral(":/icons/login_records.svg")));
    rootLayout->addWidget(createNavButton(
        PageId::UserManagement, QStringLiteral("User Management"), QStringLiteral(":/icons/users.svg")));
    rootLayout->addWidget(createNavButton(
        PageId::SecurityAlerts, QStringLiteral("Security Alerts"), QStringLiteral(":/icons/alerts.svg")));
    rootLayout->addWidget(createNavButton(
        PageId::Reports, QStringLiteral("Reports && Analytics"), QStringLiteral(":/icons/reports.svg")));
    rootLayout->addWidget(createNavButton(
        PageId::Settings, QStringLiteral("Settings"), QStringLiteral(":/icons/settings.svg")));

    rootLayout->addStretch(1);

    // ----- Bottom Profile, Logout & Version -----
    auto* bottomDivider = new QFrame(this);
    bottomDivider->setObjectName(QStringLiteral("divider"));
    bottomDivider->setFrameShape(QFrame::HLine);
    rootLayout->addWidget(bottomDivider);
    rootLayout->addSpacing(10);

    auto* profileCard = new QFrame(this);
    profileCard->setObjectName(QStringLiteral("sidebarProfileCard"));
    auto* profileLayout = new QHBoxLayout(profileCard);
    profileLayout->setContentsMargins(10, 10, 10, 10);
    profileLayout->setSpacing(10);

    auto* avatar = new QLabel(QStringLiteral("AD"), profileCard);
    avatar->setObjectName(QStringLiteral("avatarBadge"));
    avatar->setFixedSize(34, 34);
    avatar->setAlignment(Qt::AlignCenter);
    profileLayout->addWidget(avatar);

    auto* profileInfo = new QVBoxLayout();
    profileInfo->setSpacing(1);
    profileInfo->setContentsMargins(0, 0, 0, 0);

    auto* adminName = new QLabel(QStringLiteral("Administrator"), profileCard);
    adminName->setObjectName(QStringLiteral("profileName"));
    profileInfo->addWidget(adminName);

    auto* adminRole = new QLabel(QStringLiteral("Security Admin"), profileCard);
    adminRole->setObjectName(QStringLiteral("mutedText"));
    profileInfo->addWidget(adminRole);

    profileLayout->addLayout(profileInfo, 1);
    rootLayout->addWidget(profileCard);

    rootLayout->addSpacing(6);

    auto* logoutButton = new QPushButton(QStringLiteral("  Logout"), this);
    logoutButton->setProperty("navItem", true);
    logoutButton->setObjectName(QStringLiteral("logoutButton"));
    logoutButton->setIcon(QIcon(QStringLiteral(":/icons/logout.svg")));
    logoutButton->setIconSize(QSize(18, 18));
    logoutButton->setCursor(Qt::PointingHandCursor);
    connect(logoutButton, &QPushButton::clicked, this, &Sidebar::logoutRequested);
    rootLayout->addWidget(logoutButton);

    auto* versionLabel = new QLabel(QStringLiteral("CyberShield v1.0"), this);
    versionLabel->setObjectName(QStringLiteral("mutedText"));
    versionLabel->setAlignment(Qt::AlignCenter);
    versionLabel->setContentsMargins(0, 6, 0, 0);
    rootLayout->addWidget(versionLabel);
}

QPushButton* Sidebar::createNavButton(PageId page,
                                      const QString& label,
                                      const QString& iconPath) {
    auto* button = new QPushButton(QStringLiteral("  ") + label, this);
    button->setProperty("navItem", true);
    button->setProperty("active", false);
    button->setIcon(QIcon(iconPath));
    button->setIconSize(QSize(18, 18));
    button->setCursor(Qt::PointingHandCursor);
    button->setMinimumHeight(40);

    connect(button, &QPushButton::clicked, this, [this, page]() {
        emit pageSelected(page);
    });

    m_navButtons.insert(page, button);
    return button;
}

void Sidebar::setActivePage(PageId page) {
    for (auto it = m_navButtons.cbegin(); it != m_navButtons.cend(); ++it) {
        QPushButton* button = it.value();
        const bool isActive = (it.key() == page);
        button->setProperty("active", isActive);

        // Refresh Qt Style Sheet evaluation after dynamic property changes
        button->style()->unpolish(button);
        button->style()->polish(button);
    }
}

} // namespace CyberShield

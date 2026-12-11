#include "UI/MainWindow.h"

#include "UI/Components/TopBar.h"
#include "UI/Components/UiHelpers.h"
#include "UI/Pages/DashboardPage.h"
#include "UI/Pages/LoginRecordsPage.h"
#include "UI/Pages/ReportsPage.h"
#include "UI/Pages/SecurityAlertsPage.h"
#include "UI/Pages/SettingsPage.h"
#include "UI/Pages/UserManagementPage.h"

#include <QHBoxLayout>
#include <QIcon>
#include <QStackedWidget>
#include <QVBoxLayout>
#include <QWidget>

namespace CyberShield {

namespace {
constexpr int kInitialWindowWidth = 1280;
constexpr int kInitialWindowHeight = 800;
constexpr int kMinWindowWidth = 1000;
constexpr int kMinWindowHeight = 650;
} // namespace

MainWindow::MainWindow(AuthManager* authManager, QWidget* parent)
    : QMainWindow(parent)
    , m_authManager(authManager) {
    configureWindow();
    setupUi();
    setupPages();

    // Start on the Dashboard page
    handlePageSelected(PageId::Dashboard);
}

void MainWindow::configureWindow() {
    setWindowTitle(QStringLiteral("CyberShield \u2014 Suspicious Login Detection System"));
    resize(kInitialWindowWidth, kInitialWindowHeight);
    setMinimumSize(kMinWindowWidth, kMinWindowHeight);
    setWindowIcon(QIcon(UiHelpers::loadShieldLogo(64)));
}

void MainWindow::setupUi() {
    auto* centralContainer = new QWidget(this);
    centralContainer->setObjectName(QStringLiteral("centralContainer"));

    auto* rootLayout = new QHBoxLayout(centralContainer);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);

    // A. Left Sidebar
    m_sidebar = new Sidebar(centralContainer);
    connect(m_sidebar, &Sidebar::pageSelected, this, &MainWindow::handlePageSelected);
    connect(m_sidebar, &Sidebar::logoutRequested, this, &MainWindow::handleLogoutRequested);
    rootLayout->addWidget(m_sidebar);

    // Right side container (TopBar + Main Content Stack)
    auto* rightContainer = new QWidget(centralContainer);
    auto* rightLayout = new QVBoxLayout(rightContainer);
    rightLayout->setContentsMargins(0, 0, 0, 0);
    rightLayout->setSpacing(0);

    // B. Top Navigation Bar
    m_topBar = new TopBar(rightContainer);
    connect(m_topBar, &TopBar::notificationsClicked,
            this, &MainWindow::handleNotificationsClicked);
    rightLayout->addWidget(m_topBar);

    // C. Main Content Area (QStackedWidget)
    m_pageStack = new QStackedWidget(rightContainer);
    m_pageStack->setObjectName(QStringLiteral("pageStack"));
    rightLayout->addWidget(m_pageStack, 1);

    rootLayout->addWidget(rightContainer, 1);
    setCentralWidget(centralContainer);
}

void MainWindow::setupPages() {
    // Pages are added in the exact order of the PageId enum
    m_dashboardPage = new DashboardPage(nullptr, m_pageStack);
    connect(m_dashboardPage, &DashboardPage::navigateToPage,
            this, &MainWindow::handlePageSelected);
    m_pageStack->addWidget(m_dashboardPage);

    m_loginRecordsPage = new LoginRecordsPage(nullptr, m_pageStack);
    connect(m_loginRecordsPage, &LoginRecordsPage::recordsChanged,
            m_dashboardPage, &DashboardPage::refreshDashboard);
    connect(m_dashboardPage, &DashboardPage::scanCompleted,
            m_loginRecordsPage, &LoginRecordsPage::reloadRecords);
    m_pageStack->addWidget(m_loginRecordsPage);

    m_userManagementPage = new UserManagementPage(nullptr, nullptr, m_pageStack);
    connect(m_loginRecordsPage, &LoginRecordsPage::recordsChanged,
            m_userManagementPage, &UserManagementPage::reloadData);
    m_pageStack->addWidget(m_userManagementPage);
    m_securityAlertsPage = new SecurityAlertsPage(nullptr, nullptr, m_pageStack);
    connect(m_securityAlertsPage, &SecurityAlertsPage::alertsChanged,
            m_dashboardPage, &DashboardPage::refreshDashboard);
    connect(m_securityAlertsPage, &SecurityAlertsPage::alertsChanged,
            m_loginRecordsPage, &LoginRecordsPage::reloadRecords);
    connect(m_dashboardPage, &DashboardPage::scanCompleted,
            m_securityAlertsPage, &SecurityAlertsPage::reloadAlerts);
    m_pageStack->addWidget(m_securityAlertsPage);
    m_reportsPage = new ReportsPage(nullptr, m_pageStack);
    m_pageStack->addWidget(m_reportsPage);

    m_settingsPage = new SettingsPage(nullptr, m_authManager, m_pageStack);
    connect(m_settingsPage, &SettingsPage::settingsChanged,
            m_dashboardPage, &DashboardPage::applySettings);
    connect(m_settingsPage, &SettingsPage::dataRestored, this, [this]() {
        if (m_dashboardPage) m_dashboardPage->refreshDashboard();
        if (m_loginRecordsPage) m_loginRecordsPage->reloadRecords();
        if (m_userManagementPage) m_userManagementPage->reloadData();
        if (m_securityAlertsPage) m_securityAlertsPage->reloadAlerts();
        if (m_reportsPage) m_reportsPage->generateReport();
    });
    m_pageStack->addWidget(m_settingsPage);
}

void MainWindow::handlePageSelected(PageId page) {
    const int index = static_cast<int>(page);
    if (index < 0 || index >= m_pageStack->count()) {
        return;
    }

    m_pageStack->setCurrentIndex(index);
    m_sidebar->setActivePage(page);

    switch (page) {
        case PageId::Dashboard:
            if (m_dashboardPage) {
                m_dashboardPage->refreshDashboard();
            }
            m_topBar->setPageInfo(
                QStringLiteral("Dashboard"),
                QStringLiteral("Monitor authentication activity and security events"));
            break;
        case PageId::LoginRecords:
            if (m_loginRecordsPage) {
                m_loginRecordsPage->reloadRecords();
            }
            m_topBar->setPageInfo(
                QStringLiteral("Login Records"),
                QStringLiteral("Monitor and investigate authentication activity across your system"));
            break;
        case PageId::UserManagement:
            if (m_userManagementPage) {
                m_userManagementPage->reloadData();
            }
            m_topBar->setPageInfo(
                QStringLiteral("User Management"),
                QStringLiteral("Manage registered users and monitor their account activity"));
            break;
        case PageId::SecurityAlerts:
            if (m_securityAlertsPage) {
                m_securityAlertsPage->reloadAlerts();
            }
            m_topBar->setPageInfo(
                QStringLiteral("Security Alerts"),
                QStringLiteral("Monitor, investigate, and manage suspicious authentication activities"));
            break;
        case PageId::Reports:
            if (m_reportsPage) {
                m_reportsPage->generateReport();
            }
            m_topBar->setPageInfo(
                QStringLiteral("Reports & Analytics"),
                QStringLiteral("Analyze authentication activity, monitor security trends, and generate reports"));
            break;
        case PageId::Settings:
            if (m_settingsPage) {
                m_settingsPage->reloadFromDisk();
            }
            m_topBar->setPageInfo(
                QStringLiteral("Settings"),
                QStringLiteral("Configure detection rules, preferences, security, and backups"));
            break;
    }
}

void MainWindow::resetToDefaultPage() {
    handlePageSelected(PageId::Dashboard);
}

void MainWindow::handleLogoutRequested() {
    emit logoutRequested();
}

void MainWindow::handleNotificationsClicked() {
    handlePageSelected(PageId::SecurityAlerts);
}

} // namespace CyberShield

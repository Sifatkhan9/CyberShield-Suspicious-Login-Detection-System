#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include "UI/Components/Sidebar.h"

#include <QMainWindow>

class QStackedWidget;

namespace CyberShield {

class AuthManager;
class DashboardPage;
class LoginRecordsPage;
class UserManagementPage;
class SecurityAlertsPage;
class ReportsPage;
class SettingsPage;
class TopBar;

/**
 * @brief Main application window for CyberShield.
 *
 * Coordinates the three-part desktop layout:
 *  - Left fixed-width Sidebar for navigation
 *  - TopBar header displaying active page context and quick controls
 *  - Central QStackedWidget hosting all six application pages
 */
class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(AuthManager* authManager = nullptr, QWidget* parent = nullptr);
    ~MainWindow() override = default;

    /**
     * @brief Resets navigation back to the default Dashboard page.
     */
    void resetToDefaultPage();

signals:
    void logoutRequested();

private slots:
    void handlePageSelected(PageId page);
    void handleLogoutRequested();
    void handleNotificationsClicked();

private:
    void configureWindow();
    void setupUi();
    void setupPages();

    AuthManager* m_authManager = nullptr;
    Sidebar* m_sidebar = nullptr;
    TopBar* m_topBar = nullptr;
    QStackedWidget* m_pageStack = nullptr;
    DashboardPage* m_dashboardPage = nullptr;
    LoginRecordsPage* m_loginRecordsPage = nullptr;
    UserManagementPage* m_userManagementPage = nullptr;
    SecurityAlertsPage* m_securityAlertsPage = nullptr;
    ReportsPage* m_reportsPage = nullptr;
    SettingsPage* m_settingsPage = nullptr;
};

} // namespace CyberShield

#endif // MAINWINDOW_H

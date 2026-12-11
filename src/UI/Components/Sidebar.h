#ifndef SIDEBAR_H
#define SIDEBAR_H

#include <QMap>
#include <QWidget>

class QPushButton;

namespace CyberShield {

/**
 * @brief Identifiers for the main application pages managed by MainWindow.
 */
enum class PageId {
    Dashboard = 0,
    LoginRecords,
    UserManagement,
    SecurityAlerts,
    Reports,
    Settings
};

/**
 * @brief Fixed-width left navigation sidebar for CyberShield.
 */
class Sidebar : public QWidget {
    Q_OBJECT

public:
    explicit Sidebar(QWidget* parent = nullptr);

    void setActivePage(PageId page);

signals:
    void pageSelected(PageId page);
    void logoutRequested();

private:
    void setupUi();
    QPushButton* createNavButton(PageId page,
                                 const QString& label,
                                 const QString& iconPath);

    QMap<PageId, QPushButton*> m_navButtons;
};

} // namespace CyberShield

#endif // SIDEBAR_H

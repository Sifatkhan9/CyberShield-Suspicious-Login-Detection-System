#ifndef USERMANAGEMENTPAGE_H
#define USERMANAGEMENTPAGE_H

#include "Managers/LogManager.h"
#include "Managers/UserManager.h"

#include <QWidget>
#include <memory>
#include <vector>

class QComboBox;
class QLabel;
class QLineEdit;
class QStackedWidget;
class QTableWidget;

namespace CyberShield {

class StatCard;

/**
 * @brief Full User Management page supporting user CRUD, status toggling,
 *        search, status filtering, sorting, and real login-activity metrics.
 */
class UserManagementPage : public QWidget {
    Q_OBJECT

public:
    explicit UserManagementPage(UserManager* externalUserManager = nullptr,
                                LogManager* externalLogManager = nullptr,
                                QWidget* parent = nullptr);
    ~UserManagementPage() override = default;

public slots:
    void reloadData();

signals:
    void usersChanged();

private slots:
    void applyFiltersAndSort();
    void resetFilters();
    void handleAddUser();
    void handleViewDetails(const QString& userId);
    void handleEditUser(const QString& userId);
    void handleToggleStatus(const QString& userId);
    void handleDeleteUser(const QString& userId);

private:
    void setupUi();
    void updateSummaryCards();
    void renderTable();

    std::unique_ptr<UserManager> m_ownedUserManager;
    std::unique_ptr<LogManager> m_ownedLogManager;
    UserManager* m_userManager = nullptr;
    LogManager* m_logManager = nullptr;

    std::vector<User> m_displayedUsers;

    // Summary cards
    StatCard* m_totalUsersCard = nullptr;
    StatCard* m_activeUsersCard = nullptr;
    StatCard* m_inactiveUsersCard = nullptr;
    StatCard* m_failedUsersCard = nullptr;

    // Controls
    QLineEdit* m_searchInput = nullptr;
    QComboBox* m_statusFilter = nullptr;
    QComboBox* m_sortCombo = nullptr;

    // Table & empty state
    QLabel* m_countLabel = nullptr;
    QStackedWidget* m_tableStack = nullptr;
    QLabel* m_emptyTitleLabel = nullptr;
    QLabel* m_emptyDescLabel = nullptr;
    QTableWidget* m_table = nullptr;
};

} // namespace CyberShield

#endif // USERMANAGEMENTPAGE_H

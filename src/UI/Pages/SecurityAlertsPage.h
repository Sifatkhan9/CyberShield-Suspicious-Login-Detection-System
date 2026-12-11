#ifndef SECURITYALERTSPAGE_H
#define SECURITYALERTSPAGE_H

#include "Managers/AlertManager.h"
#include "Managers/LogManager.h"

#include <QWidget>
#include <memory>
#include <vector>

class QCheckBox;
class QComboBox;
class QDateEdit;
class QLabel;
class QLineEdit;
class QStackedWidget;
class QTableWidget;

namespace CyberShield {

class StatCard;

/**
 * @brief Full Security Alerts Management page displaying real detection
 *        findings with filtering, sorting, investigation dialogs, and
 *        New -> Acknowledged -> Resolved workflow actions.
 */
class SecurityAlertsPage : public QWidget {
    Q_OBJECT

public:
    explicit SecurityAlertsPage(AlertManager* externalAlertManager = nullptr,
                                LogManager* externalLogManager = nullptr,
                                QWidget* parent = nullptr);
    ~SecurityAlertsPage() override = default;

public slots:
    void reloadAlerts();

signals:
    void alertsChanged();

private slots:
    void applyFiltersAndSort();
    void resetFilters();
    void handleRunScan();
    void handleViewDetails(const QString& alertId);
    void handleAcknowledge(const QString& alertId);
    void handleResolve(const QString& alertId);

private:
    void setupUi();
    void updateSummaryCards();
    void renderTable();

    std::unique_ptr<AlertManager> m_ownedAlertManager;
    std::unique_ptr<LogManager> m_ownedLogManager;
    AlertManager* m_alertManager = nullptr;
    LogManager* m_logManager = nullptr;

    std::vector<SecurityFinding> m_displayedAlerts;

    // Summary cards
    StatCard* m_totalAlertsCard = nullptr;
    StatCard* m_highRiskCard = nullptr;
    StatCard* m_mediumRiskCard = nullptr;
    StatCard* m_unresolvedCard = nullptr;

    // Filter controls
    QLineEdit* m_searchInput = nullptr;
    QComboBox* m_riskFilter = nullptr;
    QComboBox* m_statusFilter = nullptr;
    QComboBox* m_sortCombo = nullptr;
    QCheckBox* m_dateRangeCheck = nullptr;
    QDateEdit* m_fromDateEdit = nullptr;
    QDateEdit* m_toDateEdit = nullptr;

    // Table & empty state
    QLabel* m_countLabel = nullptr;
    QStackedWidget* m_tableStack = nullptr;
    QLabel* m_emptyTitleLabel = nullptr;
    QLabel* m_emptyDescLabel = nullptr;
    QTableWidget* m_table = nullptr;
};

} // namespace CyberShield

#endif // SECURITYALERTSPAGE_H

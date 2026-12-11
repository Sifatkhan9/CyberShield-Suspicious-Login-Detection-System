#ifndef DASHBOARDPAGE_H
#define DASHBOARDPAGE_H

#include "Managers/DashboardManager.h"
#include "Models/AppSettings.h"
#include "UI/Components/Sidebar.h"

#include <QWidget>
#include <memory>

class QFrame;
class QLabel;
class QProgressBar;
class QStackedWidget;
class QTableWidget;
class QTimer;

namespace CyberShield {

class StatCard;

/**
 * @brief Data-driven Security Dashboard displaying real metrics from
 *        DashboardManager, recent login activity, security posture overview,
 *        and quick navigation actions.
 */
class DashboardPage : public QWidget {
    Q_OBJECT

public:
    explicit DashboardPage(DashboardManager* externalManager = nullptr,
                           QWidget* parent = nullptr);
    ~DashboardPage() override = default;

public slots:
    /**
     * @brief Reloads data from DashboardManager and updates all dashboard widgets.
     */
    void refreshDashboard();
    void applySettings(const AppSettings& settings);

signals:
    void navigateToPage(PageId page);
    void scanCompleted();

private slots:
    void updateDateTimeLabel();
    void handleRunSecurityScan();

private:
    void setupUi();
    QFrame* createRecentActivityCard();
    QFrame* createSecurityOverviewCard();
    QFrame* createQuickActionsCard();
    QWidget* createProgressRow(const QString& label,
                               const QString& barColorHex,
                               QLabel*& valueLabelOut,
                               QProgressBar*& barOut,
                               QWidget* parent);
    void applySummaryToUi(const DashboardSummary& summary);
    void populateRecentTable(const std::vector<LoginActivityItem>& records);

    std::unique_ptr<DashboardManager> m_ownedManager;
    DashboardManager* m_manager = nullptr;

    // Header widgets
    QLabel* m_dateTimeLabel = nullptr;
    QLabel* m_systemStatusBadge = nullptr;
    QTimer* m_clockTimer = nullptr;
    QString m_dateFormat = QStringLiteral("yyyy-MM-dd");
    bool m_use24HourTime = false;

    // KPI StatCards
    StatCard* m_totalCard = nullptr;
    StatCard* m_successCard = nullptr;
    StatCard* m_failedCard = nullptr;
    StatCard* m_suspiciousCard = nullptr;

    // Recent Activity widgets
    QLabel* m_recentCountLabel = nullptr;
    QStackedWidget* m_recentContentStack = nullptr;
    QTableWidget* m_recentTable = nullptr;

    // Security Overview widgets
    QLabel* m_securityStatusBadge = nullptr;
    QLabel* m_securitySummaryLabel = nullptr;
    QLabel* m_successBreakdownValue = nullptr;
    QProgressBar* m_successBreakdownBar = nullptr;
    QLabel* m_failedBreakdownValue = nullptr;
    QProgressBar* m_failedBreakdownBar = nullptr;
    QLabel* m_suspiciousBreakdownValue = nullptr;
    QProgressBar* m_suspiciousBreakdownBar = nullptr;
};

} // namespace CyberShield

#endif // DASHBOARDPAGE_H

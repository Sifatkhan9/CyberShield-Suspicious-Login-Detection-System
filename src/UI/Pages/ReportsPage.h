#ifndef REPORTSPAGE_H
#define REPORTSPAGE_H

#include "Managers/AnalyticsManager.h"

#include <QWidget>
#include <memory>

class QComboBox;
class QDateEdit;
class QFrame;
class QLabel;
class QStackedWidget;
class QTableWidget;

namespace CyberShield {

class LoginActivityChartWidget;
class RuleBreakdownChartWidget;
class StatCard;
class StatusDonutChartWidget;

/**
 * @brief Full Reports & Analytics page powered by AnalyticsManager,
 *        custom Qt-painted charts, user activity rankings, and CSV/PDF export.
 */
class ReportsPage : public QWidget {
    Q_OBJECT

public:
    explicit ReportsPage(AnalyticsManager* externalManager = nullptr,
                         QWidget* parent = nullptr);
    ~ReportsPage() override = default;

public slots:
    void generateReport();

private slots:
    void handlePresetChanged(int index);
    void resetFilters();
    void handleExportCsv();
    void handleExportPdf();

private:
    void setupUi();
    QFrame* createFiltersCard(QWidget* parent);
    QFrame* createSecuritySummaryCard(QWidget* parent);
    QFrame* createUserActivityCard(QWidget* parent);
    void applyReportToUi(const AnalyticsReport& report);

    std::unique_ptr<AnalyticsManager> m_ownedManager;
    AnalyticsManager* m_manager = nullptr;
    AnalyticsReport m_currentReport;

    // Filters
    QComboBox* m_presetCombo = nullptr;
    QComboBox* m_categoryCombo = nullptr;
    QDateEdit* m_fromDateEdit = nullptr;
    QDateEdit* m_toDateEdit = nullptr;
    QLabel* m_noticeLabel = nullptr;

    // Summary cards
    StatCard* m_totalLoginsCard = nullptr;
    StatCard* m_successLoginsCard = nullptr;
    StatCard* m_failedLoginsCard = nullptr;
    StatCard* m_suspiciousCard = nullptr;

    // Charts
    LoginActivityChartWidget* m_activityChart = nullptr;
    StatusDonutChartWidget* m_donutChart = nullptr;
    RuleBreakdownChartWidget* m_ruleChart = nullptr;

    // Security summary labels
    QLabel* m_overallStatusBadge = nullptr;
    QLabel* m_totalFindingsVal = nullptr;
    QLabel* m_highFindingsVal = nullptr;
    QLabel* m_mediumFindingsVal = nullptr;
    QLabel* m_unresolvedVal = nullptr;
    QLabel* m_resolvedVal = nullptr;
    QLabel* m_periodSummaryLabel = nullptr;

    // User activity table
    QStackedWidget* m_usersStack = nullptr;
    QTableWidget* m_usersTable = nullptr;
};

} // namespace CyberShield

#endif // REPORTSPAGE_H

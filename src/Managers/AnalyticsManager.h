#ifndef ANALYTICSMANAGER_H
#define ANALYTICSMANAGER_H

#include "Models/LoginRecord.h"
#include "Models/SecurityFinding.h"

#include <QDate>
#include <QString>
#include <vector>

namespace CyberShield {

enum class DateRangePreset {
    Today = 0,
    Last7Days = 1,
    Last30Days = 2,
    Last90Days = 3,
    CustomRange = 4
};

enum class ReportCategory {
    LoginActivity = 0,
    FailedLoginAnalysis = 1,
    SuspiciousActivity = 2,
    UserActivity = 3,
    SecurityAlerts = 4
};

struct ReportFilter {
    DateRangePreset preset = DateRangePreset::Last30Days;
    ReportCategory category = ReportCategory::LoginActivity;
    QDate fromDate;
    QDate toDate;
};

struct DailyLoginStat {
    QString date;
    int successful = 0;
    int failed = 0;
};

struct RuleCountStat {
    QString ruleName;
    int count = 0;
    RiskLevel riskLevel = RiskLevel::Medium;
};

struct UserActivityStat {
    QString username;
    bool isRegistered = false;
    int totalAttempts = 0;
    int successfulAttempts = 0;
    int failedAttempts = 0;
    int suspiciousFindings = 0;
};

/**
 * @brief Complete analytics snapshot computed by AnalyticsManager for a given filter.
 */
struct AnalyticsReport {
    QDate effectiveFromDate;
    QDate effectiveToDate;
    ReportCategory category = ReportCategory::LoginActivity;
    QString generatedAt;

    int totalLoginAttempts = 0;
    int successfulLogins = 0;
    int failedLogins = 0;
    double successPercentage = 0.0;
    double failedPercentage = 0.0;
    int invalidTimestampRecordsExcluded = 0;

    int totalFindings = 0;
    int highRiskFindings = 0;
    int mediumRiskFindings = 0;
    int lowRiskFindings = 0;
    int unresolvedAlerts = 0;
    int resolvedAlerts = 0;
    QString overallSecurityStatus;

    std::vector<LoginRecord> filteredLogins;
    std::vector<SecurityFinding> filteredFindings;
    std::vector<DailyLoginStat> dailyActivity;
    std::vector<RuleCountStat> findingsByRule;
    std::vector<UserActivityStat> topUsers;
};

/**
 * @brief Computes real security analytics from LogManager, UserManager, and
 *        AlertManager, and exports filtered reports to CSV and PDF.
 */
class AnalyticsManager {
public:
    explicit AnalyticsManager(const QString& loginsFilePath = QString(),
                              const QString& usersFilePath = QString(),
                              const QString& findingsFilePath = QString());

    static bool resolveDateRange(const ReportFilter& filter,
                                 QDate& outFrom,
                                 QDate& outTo,
                                 QString* errorMessage = nullptr);

    static QString categoryDisplayName(ReportCategory category);
    static QString escapeCsvField(const QString& value);

    AnalyticsReport generateReport(const ReportFilter& filter,
                                   QString* errorMessage = nullptr) const;

    static bool exportToCsv(const AnalyticsReport& report,
                            const QString& filePath,
                            QString* errorMessage = nullptr);

    static bool exportToPdf(const AnalyticsReport& report,
                            const QString& filePath,
                            QString* errorMessage = nullptr);

private:
    QString m_loginsFilePath;
    QString m_usersFilePath;
    QString m_findingsFilePath;
};

} // namespace CyberShield

#endif // ANALYTICSMANAGER_H

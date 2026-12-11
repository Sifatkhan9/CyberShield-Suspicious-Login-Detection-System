#ifndef DASHBOARDMANAGER_H
#define DASHBOARDMANAGER_H

#include <QString>
#include <vector>

namespace CyberShield {

/**
 * @brief Lightweight view model representing one login record for the dashboard.
 */
struct LoginActivityItem {
    QString recordId;
    QString username;
    QString date;
    QString time;
    QString ipAddress;    // Empty if not stored in the current file format
    QString loginStatus;  // "SUCCESS" or "FAILED"
    QString riskStatus;   // Derived from DetectionManager findings (never mutates logins.txt)
};

/**
 * @brief Deterministic overall security posture derived from stored findings.
 */
enum class SecurityLevel {
    Secure,
    AttentionRequired,
    HighRisk
};

/**
 * @brief Aggregated metrics and recent activity loaded by DashboardManager.
 */
struct DashboardSummary {
    int totalLoginAttempts = 0;
    int successfulLogins = 0;
    int failedLogins = 0;
    int suspiciousActivities = 0;
    int highRiskFindings = 0;
    int mediumRiskFindings = 0;
    int malformedLoginLines = 0;
    int malformedFindingLines = 0;
    bool loginsFileAvailable = false;
    bool findingsFileAvailable = false;
    SecurityLevel securityLevel = SecurityLevel::Secure;
    QString securityStatusLabel;
    QString securitySummaryText;
    std::vector<LoginActivityItem> recentLogins;
};

/**
 * @brief Reads local CyberShield data files (via LogManager & DetectionManager)
 *        and calculates dashboard statistics.
 */
class DashboardManager {
public:
    explicit DashboardManager(const QString& loginsFilePath = QString(),
                              const QString& findingsFilePath = QString());

    DashboardSummary loadSummary(int maxRecentRecords = 8) const;

    QString loginsFilePath() const;
    QString findingsFilePath() const;

private:
    QString resolveDataFilePath(const QString& relativePath) const;
    void calculateSecurityOverview(DashboardSummary& summary) const;

    QString m_loginsFilePath;
    QString m_findingsFilePath;
};

} // namespace CyberShield

#endif // DASHBOARDMANAGER_H

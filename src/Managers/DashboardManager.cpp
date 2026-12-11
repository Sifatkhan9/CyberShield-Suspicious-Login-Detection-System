#include "Managers/DashboardManager.h"

#include "Managers/DetectionManager.h"
#include "Managers/LogManager.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <algorithm>

namespace CyberShield {

DashboardManager::DashboardManager(const QString& loginsFilePath,
                                   const QString& findingsFilePath)
    : m_loginsFilePath(loginsFilePath.isEmpty()
                           ? resolveDataFilePath(QStringLiteral("data/logins.txt"))
                           : loginsFilePath)
    , m_findingsFilePath(findingsFilePath.isEmpty()
                             ? resolveDataFilePath(QStringLiteral("data/findings.txt"))
                             : findingsFilePath) {
}

QString DashboardManager::resolveDataFilePath(const QString& relativePath) const {
    const QString appDirPath =
        QDir(QCoreApplication::applicationDirPath()).filePath(relativePath);
    if (QFileInfo::exists(appDirPath)) {
        return appDirPath;
    }

    const QString cwdPath = QDir::current().filePath(relativePath);
    if (QFileInfo::exists(cwdPath)) {
        return cwdPath;
    }

    return appDirPath;
}

DashboardSummary DashboardManager::loadSummary(int maxRecentRecords) const {
    DashboardSummary summary;

    // 1. Load login records via LogManager
    LogManager logManager(m_loginsFilePath);
    logManager.loadRecords();

    summary.loginsFileAvailable = logManager.isFileAvailable();
    summary.malformedLoginLines = logManager.malformedLineCount();

    const auto& records = logManager.allRecords();
    summary.totalLoginAttempts = static_cast<int>(records.size());

    for (const auto& rec : records) {
        if (rec.successful) {
            ++summary.successfulLogins;
        } else {
            ++summary.failedLogins;
        }
    }

    // 2. Load detection findings via DetectionManager (single source of truth)
    DetectionManager detectionManager(m_findingsFilePath);
    detectionManager.loadFindings();

    summary.findingsFileAvailable = detectionManager.isFileAvailable();
    summary.malformedFindingLines = detectionManager.malformedLineCount();
    summary.suspiciousActivities = detectionManager.unresolvedCount();
    summary.highRiskFindings = detectionManager.unresolvedHighRiskCount();
    summary.mediumRiskFindings = detectionManager.unresolvedMediumRiskCount();

    // 3. Build recent login activity list and attach highest finding risk level per record
    const int limit = std::max(0, maxRecentRecords);
    const int recentCount = std::min(static_cast<int>(records.size()), limit);
    summary.recentLogins.reserve(static_cast<size_t>(recentCount));
    for (int i = 0; i < recentCount; ++i) {
        const auto& rec = records[static_cast<size_t>(i)];
        LoginActivityItem item;
        item.recordId = rec.recordId;
        item.username = rec.username;
        item.date = rec.date;
        item.time = rec.time;
        item.ipAddress = rec.ipAddress;
        item.loginStatus = rec.statusText();

        const auto linkedFindings = detectionManager.findingsForRecord(rec.recordId);
        if (!linkedFindings.empty()) {
            RiskLevel highest = RiskLevel::Low;
            for (const auto& f : linkedFindings) {
                if (static_cast<int>(f.riskLevel) > static_cast<int>(highest)) {
                    highest = f.riskLevel;
                }
            }
            SecurityFinding tmp;
            tmp.riskLevel = highest;
            item.riskStatus = tmp.riskLevelText();
        } else {
            item.riskStatus = rec.riskStatus;
        }

        summary.recentLogins.push_back(item);
    }

    // 4. Calculate overall security status (High Risk > Attention Required > Secure)
    calculateSecurityOverview(summary);
    return summary;
}

void DashboardManager::calculateSecurityOverview(DashboardSummary& summary) const {
    if (summary.highRiskFindings > 0) {
        summary.securityLevel = SecurityLevel::HighRisk;
        summary.securityStatusLabel = QStringLiteral("High Risk");
        summary.securitySummaryText = QStringLiteral(
            "%1 high-risk and %2 medium-risk unresolved finding(s) detected across %3 login record(s). "
            "Immediate administrator review is recommended.")
            .arg(summary.highRiskFindings)
            .arg(summary.mediumRiskFindings)
            .arg(summary.totalLoginAttempts);
    } else if (summary.mediumRiskFindings > 0 || summary.suspiciousActivities > 0) {
        summary.securityLevel = SecurityLevel::AttentionRequired;
        summary.securityStatusLabel = QStringLiteral("Attention Required");
        summary.securitySummaryText = QStringLiteral(
            "%1 medium-risk unresolved finding(s) detected across %2 login record(s). "
            "Review flagged login records to confirm legitimacy.")
            .arg(summary.mediumRiskFindings)
            .arg(summary.totalLoginAttempts);
    } else if (summary.totalLoginAttempts == 0) {
        summary.securityLevel = SecurityLevel::Secure;
        summary.securityStatusLabel = QStringLiteral("Secure");
        summary.securitySummaryText = QStringLiteral(
            "No authentication events or unresolved suspicious findings recorded. "
            "Click \"Run Security Scan\" after adding login records.");
    } else {
        summary.securityLevel = SecurityLevel::Secure;
        summary.securityStatusLabel = QStringLiteral("Secure");
        summary.securitySummaryText = QStringLiteral(
            "No unresolved suspicious findings detected across %1 recorded login attempt(s).")
            .arg(summary.totalLoginAttempts);
    }
}

QString DashboardManager::loginsFilePath() const {
    return m_loginsFilePath;
}

QString DashboardManager::findingsFilePath() const {
    return m_findingsFilePath;
}

} // namespace CyberShield

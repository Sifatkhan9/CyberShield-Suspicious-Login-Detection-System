#include "Managers/AlertManager.h"

#include <QDateTime>
#include <algorithm>

namespace CyberShield {

namespace {

QDateTime parseDetectedTimestamp(const QString& text) {
    QDateTime dt = QDateTime::fromString(text.trimmed(), QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    if (!dt.isValid()) {
        dt = QDateTime::fromString(text.trimmed(), QStringLiteral("yyyy-MM-dd HH:mm"));
    }
    if (!dt.isValid()) {
        const QDate d = QDate::fromString(text.trimmed().left(10), QStringLiteral("yyyy-MM-dd"));
        if (d.isValid()) {
            dt = QDateTime(d, QTime(0, 0));
        }
    }
    return dt;
}

void sortNewestFirst(std::vector<SecurityFinding>& list) {
    std::stable_sort(list.begin(), list.end(),
                     [](const SecurityFinding& a, const SecurityFinding& b) {
                         const QDateTime dtA = parseDetectedTimestamp(a.detectedAt);
                         const QDateTime dtB = parseDetectedTimestamp(b.detectedAt);
                         if (dtA.isValid() && dtB.isValid() && dtA != dtB) {
                             return dtA > dtB;
                         }
                         return a.findingId > b.findingId;
                     });
}

} // namespace

AlertManager::AlertManager(const QString& findingsFilePath)
    : m_detectionManager(findingsFilePath) {
}

bool AlertManager::reload(QString* errorMessage) {
    return m_detectionManager.loadFindings(errorMessage);
}

ScanResult AlertManager::runScan(LogManager& logManager, UserManager& userManager) {
    return m_detectionManager.runSecurityScan(logManager, userManager);
}

std::vector<SecurityFinding> AlertManager::allAlerts() const {
    auto list = m_detectionManager.allFindings();
    sortNewestFirst(list);
    return list;
}

std::vector<SecurityFinding> AlertManager::filterAlerts(
    const AlertFilterCriteria& criteria) const {
    std::vector<SecurityFinding> results;
    const QString query = criteria.searchQuery.trimmed();

    for (const auto& f : m_detectionManager.allFindings()) {
        // 1. Search by username, description, rule, or alert ID (case-insensitive)
        if (!query.isEmpty()) {
            const bool match =
                f.username.contains(query, Qt::CaseInsensitive) ||
                f.description.contains(query, Qt::CaseInsensitive) ||
                f.detectionRule.contains(query, Qt::CaseInsensitive) ||
                f.findingId.contains(query, Qt::CaseInsensitive);
            if (!match) {
                continue;
            }
        }

        // 2. Risk level filter
        if (criteria.risk == AlertFilterCriteria::RiskFilter::High &&
            f.riskLevel != RiskLevel::High) {
            continue;
        }
        if (criteria.risk == AlertFilterCriteria::RiskFilter::Medium &&
            f.riskLevel != RiskLevel::Medium) {
            continue;
        }
        if (criteria.risk == AlertFilterCriteria::RiskFilter::Low &&
            f.riskLevel != RiskLevel::Low) {
            continue;
        }

        // 3. Status filter
        if (criteria.status == AlertFilterCriteria::StatusFilter::New &&
            f.reviewStatus != ReviewStatus::New) {
            continue;
        }
        if (criteria.status == AlertFilterCriteria::StatusFilter::Acknowledged &&
            f.reviewStatus != ReviewStatus::Acknowledged) {
            continue;
        }
        if (criteria.status == AlertFilterCriteria::StatusFilter::Resolved &&
            f.reviewStatus != ReviewStatus::Resolved) {
            continue;
        }

        // 4. Date range filter
        if (criteria.useDateRange) {
            const QDate alertDate = parseDetectedTimestamp(f.detectedAt).date();
            if (!alertDate.isValid()) {
                continue;
            }
            if (criteria.fromDate.isValid() && alertDate < criteria.fromDate) {
                continue;
            }
            if (criteria.toDate.isValid() && alertDate > criteria.toDate) {
                continue;
            }
        }

        results.push_back(f);
    }

    sortNewestFirst(results);
    return results;
}

std::optional<SecurityFinding> AlertManager::alertById(const QString& alertId) const {
    return m_detectionManager.findById(alertId);
}

std::vector<SecurityFinding> AlertManager::alertsForRecord(const QString& recordId) const {
    return m_detectionManager.findingsForRecord(recordId);
}

bool AlertManager::acknowledgeAlert(const QString& alertId, QString* errorMessage) {
    return m_detectionManager.updateFindingStatus(
        alertId, ReviewStatus::Acknowledged, errorMessage);
}

bool AlertManager::resolveAlert(const QString& alertId, QString* errorMessage) {
    return m_detectionManager.updateFindingStatus(
        alertId, ReviewStatus::Resolved, errorMessage);
}

bool AlertManager::reopenAlert(const QString& alertId, QString* errorMessage) {
    return m_detectionManager.updateFindingStatus(
        alertId, ReviewStatus::New, errorMessage);
}

bool AlertManager::addInvestigationNote(const QString& alertId,
                                        const QString& noteText,
                                        QString* errorMessage) {
    return m_detectionManager.addInvestigationNote(alertId, noteText, errorMessage);
}

AlertStats AlertManager::calculateStats() const {
    AlertStats stats;
    for (const auto& f : m_detectionManager.allFindings()) {
        ++stats.totalAlerts;
        if (f.riskLevel == RiskLevel::High) {
            ++stats.highRiskAlerts;
        } else if (f.riskLevel == RiskLevel::Medium) {
            ++stats.mediumRiskAlerts;
        } else {
            ++stats.lowRiskAlerts;
        }

        if (f.isUnresolved()) {
            ++stats.unresolvedAlerts;
        } else {
            ++stats.resolvedAlerts;
        }
    }
    return stats;
}

QString AlertManager::findingsFilePath() const {
    return m_detectionManager.filePath();
}

} // namespace CyberShield

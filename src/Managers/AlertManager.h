#ifndef ALERTMANAGER_H
#define ALERTMANAGER_H

#include "Managers/DetectionManager.h"
#include "Models/SecurityFinding.h"

#include <QDate>
#include <QString>
#include <optional>
#include <vector>

namespace CyberShield {

/**
 * @brief Combined search and filter parameters for Security Alerts.
 */
struct AlertFilterCriteria {
    enum class RiskFilter {
        All,
        High,
        Medium,
        Low
    };

    enum class StatusFilter {
        All,
        New,
        Acknowledged,
        Resolved
    };

    QString searchQuery;
    RiskFilter risk = RiskFilter::All;
    StatusFilter status = StatusFilter::All;
    bool useDateRange = false;
    QDate fromDate;
    QDate toDate;
};

/**
 * @brief Summary counters calculated from stored security alerts.
 */
struct AlertStats {
    int totalAlerts = 0;
    int highRiskAlerts = 0;
    int mediumRiskAlerts = 0;
    int lowRiskAlerts = 0;
    int unresolvedAlerts = 0;
    int resolvedAlerts = 0;
};

/**
 * @brief Manages administrator alert investigation workflows (filtering,
 *        status transitions, investigation notes, and alert statistics)
 *        backed by DetectionManager's single findings.txt source of truth.
 */
class AlertManager {
public:
    explicit AlertManager(const QString& findingsFilePath = QString());

    bool reload(QString* errorMessage = nullptr);
    ScanResult runScan(LogManager& logManager, UserManager& userManager);

    std::vector<SecurityFinding> allAlerts() const;
    std::vector<SecurityFinding> filterAlerts(const AlertFilterCriteria& criteria) const;
    std::optional<SecurityFinding> alertById(const QString& alertId) const;
    std::vector<SecurityFinding> alertsForRecord(const QString& recordId) const;

    bool acknowledgeAlert(const QString& alertId, QString* errorMessage = nullptr);
    bool resolveAlert(const QString& alertId, QString* errorMessage = nullptr);
    bool reopenAlert(const QString& alertId, QString* errorMessage = nullptr);
    bool addInvestigationNote(const QString& alertId,
                              const QString& noteText,
                              QString* errorMessage = nullptr);

    AlertStats calculateStats() const;
    QString findingsFilePath() const;

private:
    DetectionManager m_detectionManager;
};

} // namespace CyberShield

#endif // ALERTMANAGER_H

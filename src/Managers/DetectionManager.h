#ifndef DETECTIONMANAGER_H
#define DETECTIONMANAGER_H

#include "Core/DetectionEngine.h"
#include "Managers/LogManager.h"
#include "Managers/UserManager.h"
#include "Models/SecurityFinding.h"

#include <QString>
#include <optional>
#include <vector>

namespace CyberShield {

/**
 * @brief Summary returned after executing a security scan.
 */
struct ScanResult {
    bool success = false;
    QString errorMessage;
    int recordsAnalyzed = 0;
    int newFindingsGenerated = 0;
    int totalFindings = 0;
    int highRiskFindings = 0;
    int mediumRiskFindings = 0;
};

/**
 * @brief Coordinates DetectionEngine execution, local persistence in
 *        data/findings.txt, deduplication, and querying findings by record.
 */
class DetectionManager {
public:
    explicit DetectionManager(const QString& findingsFilePath = QString());

    bool loadFindings(QString* errorMessage = nullptr);
    bool saveFindings(QString* errorMessage = nullptr) const;

    /**
     * @brief Loads records & users, runs DetectionEngine, deduplicates and
     *        persists new findings, and returns a detailed ScanResult.
     */
    ScanResult runSecurityScan(LogManager& logManager, UserManager& userManager);

    const std::vector<SecurityFinding>& allFindings() const;
    std::vector<SecurityFinding> findingsForRecord(const QString& recordId) const;
    std::optional<SecurityFinding> findById(const QString& findingId) const;

    bool updateFindingStatus(const QString& findingId,
                             ReviewStatus newStatus,
                             QString* errorMessage = nullptr);
    bool addInvestigationNote(const QString& findingId,
                              const QString& noteText,
                              QString* errorMessage = nullptr);

    int unresolvedCount() const;
    int unresolvedHighRiskCount() const;
    int unresolvedMediumRiskCount() const;
    bool isFileAvailable() const;
    int malformedLineCount() const;
    QString filePath() const;

private:
    QString resolveDefaultFilePath() const;
    QString generateNextFindingId() const;

    QString m_filePath;
    DetectionEngine m_engine;
    std::vector<SecurityFinding> m_findings;
    bool m_fileAvailable = false;
    int m_malformedLines = 0;
};

} // namespace CyberShield

#endif // DETECTIONMANAGER_H

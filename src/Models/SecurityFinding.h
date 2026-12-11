#ifndef SECURITYFINDING_H
#define SECURITYFINDING_H

#include <QString>
#include <vector>

namespace CyberShield {

/**
 * @brief Severity levels assigned by CyberShield detection rules.
 */
enum class RiskLevel {
    Low = 0,
    Medium = 1,
    High = 2
};

/**
 * @brief Alert investigation lifecycle status: New -> Acknowledged -> Resolved.
 */
enum class ReviewStatus {
    New = 0,
    Acknowledged = 1,
    Resolved = 2
};

/**
 * @brief Single timestamped administrator investigation note attached to an alert.
 */
struct InvestigationNote {
    QString timestamp;
    QString text;
};

/**
 * @brief Represents one suspicious authentication finding / security alert.
 */
struct SecurityFinding {
    QString findingId;
    QString relatedRecordId;
    QString username;
    QString detectionRule;
    QString description;
    RiskLevel riskLevel = RiskLevel::Medium;
    QString detectedAt;
    ReviewStatus reviewStatus = ReviewStatus::New;
    QString updatedAt;
    std::vector<InvestigationNote> investigationNotes;

    bool isUnresolved() const {
        return reviewStatus != ReviewStatus::Resolved;
    }

    QString riskLevelText() const {
        switch (riskLevel) {
            case RiskLevel::Low:
                return QStringLiteral("LOW");
            case RiskLevel::Medium:
                return QStringLiteral("MEDIUM");
            case RiskLevel::High:
                return QStringLiteral("HIGH");
        }
        return QStringLiteral("MEDIUM");
    }

    QString reviewStatusText() const {
        switch (reviewStatus) {
            case ReviewStatus::New:
                return QStringLiteral("NEW");
            case ReviewStatus::Acknowledged:
                return QStringLiteral("ACKNOWLEDGED");
            case ReviewStatus::Resolved:
                return QStringLiteral("RESOLVED");
        }
        return QStringLiteral("NEW");
    }

    /**
     * @brief Deterministic key used to prevent duplicate findings across repeated scans.
     */
    QString deduplicationKey() const {
        return QStringLiteral("%1|%2|%3")
            .arg(relatedRecordId.trimmed().toUpper(),
                 username.trimmed().toLower(),
                 detectionRule.trimmed().toLower());
    }

    static RiskLevel parseRiskLevel(const QString& text) {
        const QString upper = text.trimmed().toUpper();
        if (upper == QStringLiteral("HIGH")) {
            return RiskLevel::High;
        }
        if (upper == QStringLiteral("LOW")) {
            return RiskLevel::Low;
        }
        return RiskLevel::Medium;
    }

    static ReviewStatus parseReviewStatus(const QString& text) {
        const QString upper = text.trimmed().toUpper();
        if (upper == QStringLiteral("RESOLVED")) {
            return ReviewStatus::Resolved;
        }
        if (upper == QStringLiteral("ACKNOWLEDGED") || upper == QStringLiteral("REVIEWED")) {
            return ReviewStatus::Acknowledged;
        }
        return ReviewStatus::New;
    }
};

} // namespace CyberShield

#endif // SECURITYFINDING_H

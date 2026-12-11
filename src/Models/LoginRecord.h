#ifndef LOGINRECORD_H
#define LOGINRECORD_H

#include <QString>

namespace CyberShield {

/**
 * @brief Represents a single authentication event recorded in CyberShield.
 */
struct LoginRecord {
    QString recordId;
    QString username;
    QString date;       // Expected format: yyyy-MM-dd
    QString time;       // Expected format: hh:mm AP or HH:mm
    bool successful = false;
    QString notes;      // Optional administrator notes
    QString ipAddress;  // Optional; empty when not recorded
    QString riskStatus; // Optional; empty until analyzed by detection engine

    QString statusText() const {
        return successful ? QStringLiteral("SUCCESS") : QStringLiteral("FAILED");
    }

    bool isSuspicious() const {
        const QString upper = riskStatus.trimmed().toUpper();
        return upper == QStringLiteral("HIGH") ||
               upper == QStringLiteral("MEDIUM") ||
               upper == QStringLiteral("SUSPICIOUS");
    }
};

} // namespace CyberShield

#endif // LOGINRECORD_H

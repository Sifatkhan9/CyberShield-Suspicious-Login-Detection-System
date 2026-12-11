#ifndef APPSETTINGS_H
#define APPSETTINGS_H

#include <QString>
#include <QTime>

namespace CyberShield {

/**
 * @brief Configurable application, detection-rule, and appearance preferences
 *        persisted in data/settings.json.
 */
struct AppSettings {
    // General preferences
    QString dateFormat = QStringLiteral("yyyy-MM-dd");
    bool use24HourTime = false;
    int dashboardRefreshSeconds = 30;

    // Detection rule configuration (defaults match the CyberShield proposal)
    bool enableConsecutiveFailureRule = true;
    int consecutiveFailureThreshold = 3;

    bool enableWindowFailureRule = true;
    int windowFailureThreshold = 5;
    int failureWindowHours = 24;

    bool enableUnusualHoursRule = true;
    QTime unusualStartTime = QTime(0, 0); // 12:00 AM
    QTime unusualEndTime = QTime(5, 0);   // 5:00 AM

    bool enableSuccessAfterFailuresRule = true;
    int successAfterFailuresThreshold = 3;

    bool enableUnknownUsernameRule = true;

    // Appearance preferences
    int fontSizePt = 10;

    static AppSettings defaults() {
        return AppSettings{};
    }
};

} // namespace CyberShield

#endif // APPSETTINGS_H

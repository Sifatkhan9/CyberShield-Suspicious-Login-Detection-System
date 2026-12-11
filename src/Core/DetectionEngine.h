#ifndef DETECTIONENGINE_H
#define DETECTIONENGINE_H

#include "Models/AppSettings.h"
#include "Models/LoginRecord.h"
#include "Models/SecurityFinding.h"
#include "Models/User.h"

#include <vector>

namespace CyberShield {

/**
 * @brief Transparent, configurable rule-based suspicious login detection engine.
 *
 * Reads all enable/disable flags, thresholds, counting windows, and unusual-hour
 * boundaries from AppSettings (defaulting to CyberShield proposal defaults).
 */
class DetectionEngine {
public:
    /**
     * @brief Analyzes login records and returns all triggered SecurityFindings.
     *
     * @param records         Login records in any order (sorted chronologically internally).
     * @param registeredUsers Registered user list from UserManager.
     * @param usersDataLoaded True if users storage was loaded reliably; if false,
     *                        Rule 5 (Unknown Username) is skipped to avoid false positives.
     * @param settings        Configurable detection rules and thresholds.
     */
    std::vector<SecurityFinding> analyze(
        const std::vector<LoginRecord>& records,
        const std::vector<User>& registeredUsers,
        bool usersDataLoaded = true,
        const AppSettings& settings = AppSettings::defaults()) const;
};

} // namespace CyberShield

#endif // DETECTIONENGINE_H

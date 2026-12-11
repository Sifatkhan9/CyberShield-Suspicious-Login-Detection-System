#include "Core/DetectionEngine.h"

#include <QDate>
#include <QDateTime>
#include <QSet>
#include <QTime>
#include <algorithm>
#include <map>

namespace CyberShield {

namespace {

struct ChronologicalRecord {
    const LoginRecord* record = nullptr;
    QDateTime timestamp;
    QTime parsedTime;
    size_t originalIndex = 0;
};

QTime parseTimeFlexible(const QString& timeStr) {
    QTime t = QTime::fromString(timeStr.trimmed(), QStringLiteral("hh:mm AP"));
    if (!t.isValid()) {
        t = QTime::fromString(timeStr.trimmed(), QStringLiteral("h:mm AP"));
    }
    if (!t.isValid()) {
        t = QTime::fromString(timeStr.trimmed(), QStringLiteral("HH:mm:ss"));
    }
    if (!t.isValid()) {
        t = QTime::fromString(timeStr.trimmed(), QStringLiteral("HH:mm"));
    }
    return t;
}

QDateTime parseDateTimeSafe(const QString& dateStr, const QString& timeStr, QTime& outTime) {
    outTime = parseTimeFlexible(timeStr);
    const QDate d = QDate::fromString(dateStr.trimmed(), QStringLiteral("yyyy-MM-dd"));
    if (!d.isValid()) {
        return QDateTime();
    }
    return QDateTime(d, outTime.isValid() ? outTime : QTime(0, 0));
}

bool isTimeWithinUnusualWindow(const QTime& t, const QTime& start, const QTime& end) {
    if (!t.isValid() || !start.isValid() || !end.isValid() || start == end) {
        return false;
    }
    if (start < end) {
        // Same-day range, e.g. [00:00, 05:00)
        return t >= start && t < end;
    }
    // Overnight range wrapping midnight, e.g. [23:00, 05:00)
    return t >= start || t < end;
}

SecurityFinding makeFinding(const LoginRecord& rec,
                            const QString& ruleName,
                            const QString& description,
                            RiskLevel level,
                            const QString& detectedAt) {
    SecurityFinding f;
    f.relatedRecordId = rec.recordId;
    f.username = rec.username;
    f.detectionRule = ruleName;
    f.description = description;
    f.riskLevel = level;
    f.detectedAt = detectedAt;
    f.reviewStatus = ReviewStatus::New;
    f.updatedAt = detectedAt;
    return f;
}

} // namespace

std::vector<SecurityFinding> DetectionEngine::analyze(
    const std::vector<LoginRecord>& records,
    const std::vector<User>& registeredUsers,
    bool usersDataLoaded,
    const AppSettings& settings) const {
    std::vector<SecurityFinding> findings;
    if (records.empty()) {
        return findings;
    }

    const int consecutiveThreshold = std::max(1, settings.consecutiveFailureThreshold);
    const int windowThreshold = std::max(1, settings.windowFailureThreshold);
    const int windowHours = std::max(1, settings.failureWindowHours);
    const int successAfterThreshold = std::max(1, settings.successAfterFailuresThreshold);

    // Build case-insensitive lookup of registered usernames
    QSet<QString> knownUsernames;
    if (usersDataLoaded) {
        for (const auto& u : registeredUsers) {
            const QString key = u.username.trimmed().toLower();
            if (!key.isEmpty()) {
                knownUsernames.insert(key);
            }
        }
    }

    // Group records by lowercase username so each user is analyzed independently
    std::map<QString, std::vector<ChronologicalRecord>> recordsByUser;
    for (size_t i = 0; i < records.size(); ++i) {
        const LoginRecord& rec = records[i];
        const QString userKey = rec.username.trimmed().toLower();
        if (userKey.isEmpty()) {
            continue;
        }

        QTime parsedTime;
        const QDateTime ts = parseDateTimeSafe(rec.date, rec.time, parsedTime);
        recordsByUser[userKey].push_back({&rec, ts, parsedTime, i});
    }

    const QString scanTimestamp =
        QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));

    // Analyze each user's login history in strict chronological order (oldest -> newest)
    for (auto& [userKey, userRecords] : recordsByUser) {
        std::stable_sort(userRecords.begin(), userRecords.end(),
                         [](const ChronologicalRecord& a, const ChronologicalRecord& b) {
                             if (a.timestamp.isValid() && b.timestamp.isValid() &&
                                 a.timestamp != b.timestamp) {
                                 return a.timestamp < b.timestamp;
                             }
                             if (a.timestamp.isValid() != b.timestamp.isValid()) {
                                 return a.timestamp.isValid();
                             }
                             return a.originalIndex < b.originalIndex;
                         });

        int consecutiveFailures = 0;
        bool rule1TriggeredInStreak = false;

        std::vector<QDateTime> failureWindow;
        int unparsedFailureCount = 0;
        bool rule2TriggeredInWindow = false;

        const bool isUnknownUser =
            settings.enableUnknownUsernameRule && usersDataLoaded && !knownUsernames.contains(userKey);

        for (const auto& entry : userRecords) {
            const LoginRecord& rec = *entry.record;
            const QString eventTimestamp =
                entry.timestamp.isValid()
                    ? entry.timestamp.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"))
                    : scanTimestamp;

            // Rule 5: Unknown Username (High Risk)
            if (isUnknownUser) {
                findings.push_back(makeFinding(
                    rec,
                    QStringLiteral("Unknown Username"),
                    QStringLiteral("Login attempt associated with an unknown username."),
                    RiskLevel::High,
                    eventTimestamp));
            }

            if (!rec.successful) {
                ++consecutiveFailures;

                // Rule 1: Consecutive Failed Logins (Medium Risk, once per streak)
                if (settings.enableConsecutiveFailureRule &&
                    consecutiveFailures >= consecutiveThreshold &&
                    !rule1TriggeredInStreak) {
                    const QString desc =
                        (consecutiveThreshold == 3)
                            ? QStringLiteral("Three consecutive failed login attempts detected.")
                            : QStringLiteral("%1 consecutive failed login attempts detected.")
                                  .arg(consecutiveThreshold);
                    findings.push_back(makeFinding(
                        rec,
                        QStringLiteral("Three Consecutive Failed Logins"),
                        desc,
                        RiskLevel::Medium,
                        eventTimestamp));
                    rule1TriggeredInStreak = true;
                }

                // Rule 2: Failed Login Attempts within configurable hour window (High Risk)
                if (settings.enableWindowFailureRule) {
                    int activeWindowFailures = 0;
                    if (entry.timestamp.isValid()) {
                        const QDateTime cutoff =
                            entry.timestamp.addSecs(-static_cast<qint64>(windowHours) * 3600);
                        failureWindow.erase(
                            std::remove_if(failureWindow.begin(), failureWindow.end(),
                                           [&cutoff](const QDateTime& t) { return t < cutoff; }),
                            failureWindow.end());
                        failureWindow.push_back(entry.timestamp);
                        activeWindowFailures =
                            static_cast<int>(failureWindow.size()) + unparsedFailureCount;
                    } else {
                        ++unparsedFailureCount;
                        activeWindowFailures =
                            static_cast<int>(failureWindow.size()) + unparsedFailureCount;
                    }

                    if (activeWindowFailures >= windowThreshold && !rule2TriggeredInWindow) {
                        findings.push_back(makeFinding(
                            rec,
                            QStringLiteral("Five Failed Login Attempts"),
                            QStringLiteral("Multiple failed login attempts detected."),
                            RiskLevel::High,
                            eventTimestamp));
                        rule2TriggeredInWindow = true;
                    } else if (activeWindowFailures < windowThreshold) {
                        rule2TriggeredInWindow = false;
                    }
                }
            } else {
                // Rule 4: Successful Login After Consecutive Failures (High Risk)
                if (settings.enableSuccessAfterFailuresRule &&
                    consecutiveFailures >= successAfterThreshold) {
                    findings.push_back(makeFinding(
                        rec,
                        QStringLiteral("Success After Multiple Failures"),
                        QStringLiteral("Successful login after multiple failed attempts."),
                        RiskLevel::High,
                        eventTimestamp));
                }

                // Reset consecutive failure streak after any successful login
                consecutiveFailures = 0;
                rule1TriggeredInStreak = false;

                // Rule 3: Successful Login During Unusual Hours (Medium Risk)
                if (settings.enableUnusualHoursRule &&
                    isTimeWithinUnusualWindow(entry.parsedTime,
                                              settings.unusualStartTime,
                                              settings.unusualEndTime)) {
                    findings.push_back(makeFinding(
                        rec,
                        QStringLiteral("Unusual Login Hours"),
                        QStringLiteral("Successful login during unusual hours."),
                        RiskLevel::Medium,
                        eventTimestamp));
                }
            }
        }
    }

    return findings;
}

} // namespace CyberShield

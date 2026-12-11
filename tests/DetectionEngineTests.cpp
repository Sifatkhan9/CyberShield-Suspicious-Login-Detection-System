#include "Core/DetectionEngine.h"
#include "Managers/DashboardManager.h"
#include "Managers/DetectionManager.h"
#include "Managers/LogManager.h"
#include "Managers/UserManager.h"

#include <QCoreApplication>
#include <QFile>
#include <QTemporaryDir>
#include <QTextStream>
#include <iostream>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void expect(bool condition, const char* testName) {
    if (condition) {
        std::cout << "[PASS] " << testName << "\n";
        ++g_passed;
    } else {
        std::cout << "[FAIL] " << testName << "\n";
        ++g_failed;
    }
}

CyberShield::LoginRecord makeRec(const QString& id,
                                 const QString& user,
                                 const QString& date,
                                 const QString& time,
                                 bool ok) {
    CyberShield::LoginRecord r;
    r.recordId = id;
    r.username = user;
    r.date = date;
    r.time = time;
    r.successful = ok;
    return r;
}

CyberShield::User makeUser(const QString& id, const QString& username) {
    CyberShield::User u;
    u.userId = id;
    u.username = username;
    u.active = true;
    return u;
}

int countRule(const std::vector<CyberShield::SecurityFinding>& findings,
              const QString& rule,
              CyberShield::RiskLevel level) {
    int count = 0;
    for (const auto& f : findings) {
        if (f.detectionRule == rule && f.riskLevel == level) {
            ++count;
        }
    }
    return count;
}

void writeFile(const QString& path, const QString& text) {
    QFile f(path);
    if (f.open(QIODevice::WriteOnly | QIODevice::Text | QIODevice::Truncate)) {
        QTextStream out(&f);
        out << text;
        f.close();
    }
}

} // namespace

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    CyberShield::DetectionEngine engine;
    const std::vector<CyberShield::User> users = {
        makeUser(QStringLiteral("USR-0001"), QStringLiteral("ali")),
        makeUser(QStringLiteral("USR-0002"), QStringLiteral("sara"))
    };

    // Test 1: 1 failed login does not trigger Rule 1
    {
        auto f = engine.analyze({makeRec("REC-0001", "ali", "2026-12-01", "10:00 AM", false)}, users);
        expect(f.empty(), "1. Single failed login does not trigger 3-failure rule");
    }

    // Test 2: 2 consecutive failures do not trigger Rule 1
    {
        auto f = engine.analyze({
            makeRec("REC-0001", "ali", "2026-12-01", "10:00 AM", false),
            makeRec("REC-0002", "ali", "2026-12-01", "10:05 AM", false)
        }, users);
        expect(f.empty(), "2. Two consecutive failures do not trigger 3-failure rule");
    }

    // Test 3: 3 consecutive failures generate Medium Risk finding
    {
        auto f = engine.analyze({
            makeRec("REC-0001", "ali", "2026-12-01", "10:00 AM", false),
            makeRec("REC-0002", "ali", "2026-12-01", "10:05 AM", false),
            makeRec("REC-0003", "ali", "2026-12-01", "10:10 AM", false)
        }, users);
        expect(countRule(f, QStringLiteral("Three Consecutive Failed Logins"),
                         CyberShield::RiskLevel::Medium) == 1,
               "3. Three consecutive failures generate 1 Medium Risk finding");
    }

    // Test 4: Successful login resets consecutive failure count
    {
        auto f = engine.analyze({
            makeRec("REC-0001", "ali", "2026-12-01", "10:00 AM", false),
            makeRec("REC-0002", "ali", "2026-12-01", "10:05 AM", false),
            makeRec("REC-0003", "ali", "2026-12-01", "10:10 AM", true),
            makeRec("REC-0004", "ali", "2026-12-01", "10:15 AM", false),
            makeRec("REC-0005", "ali", "2026-12-01", "10:20 AM", false)
        }, users);
        expect(f.empty(), "4. Successful login resets consecutive failure count");
    }

    // Test 5: Five or more failures in 24h trigger High Risk Rule 2 (once per burst)
    {
        auto f = engine.analyze({
            makeRec("REC-0001", "ali", "2026-12-01", "10:00 AM", false),
            makeRec("REC-0002", "ali", "2026-12-01", "10:05 AM", false),
            makeRec("REC-0003", "ali", "2026-12-01", "10:10 AM", false),
            makeRec("REC-0004", "ali", "2026-12-01", "10:15 AM", false),
            makeRec("REC-0005", "ali", "2026-12-01", "10:20 AM", false),
            makeRec("REC-0006", "ali", "2026-12-01", "10:25 AM", false)
        }, users);
        expect(countRule(f, QStringLiteral("Five Failed Login Attempts"),
                         CyberShield::RiskLevel::High) == 1 &&
               countRule(f, QStringLiteral("Three Consecutive Failed Logins"),
                         CyberShield::RiskLevel::Medium) == 1,
               "5. Five+ failures trigger High Risk Rule 2 once and Rule 1 once (no spam)");
    }

    // Test 6: Successful login after 3+ consecutive failures triggers High Risk Rule 4
    {
        auto f = engine.analyze({
            makeRec("REC-0001", "ali", "2026-12-01", "10:00 AM", false),
            makeRec("REC-0002", "ali", "2026-12-01", "10:05 AM", false),
            makeRec("REC-0003", "ali", "2026-12-01", "10:10 AM", false),
            makeRec("REC-0004", "ali", "2026-12-01", "10:15 AM", true)
        }, users);
        expect(countRule(f, QStringLiteral("Success After Multiple Failures"),
                         CyberShield::RiskLevel::High) == 1,
               "6. Successful login after 3 failures triggers High Risk Rule 4");
    }

    // Test 7: Successful login at 2:00 AM triggers unusual-hours Rule 3
    {
        auto f = engine.analyze({
            makeRec("REC-0001", "ali", "2026-12-01", "02:00 AM", true)
        }, users);
        expect(countRule(f, QStringLiteral("Unusual Login Hours"),
                         CyberShield::RiskLevel::Medium) == 1,
               "7. Successful login at 2:00 AM triggers Medium Risk unusual-hours rule");
    }

    // Test 8: Successful login outside [12:00 AM, 5:00 AM) does not trigger Rule 3
    {
        auto f = engine.analyze({
            makeRec("REC-0001", "ali", "2026-12-01", "05:00 AM", true),
            makeRec("REC-0002", "ali", "2026-12-01", "10:30 AM", true),
            makeRec("REC-0003", "ali", "2026-12-01", "11:45 PM", true)
        }, users);
        expect(f.empty(), "8. Successful logins outside 12:00 AM - 5:00 AM do not trigger Rule 3");
    }

    // Test 9: Unknown username triggers High Risk Rule 5 (and skipped if usersDataLoaded=false)
    {
        auto fKnown = engine.analyze({
            makeRec("REC-0001", "ghost_user", "2026-12-01", "10:00 AM", false)
        }, users, true);
        auto fMissingUsers = engine.analyze({
            makeRec("REC-0001", "ghost_user", "2026-12-01", "10:00 AM", false)
        }, {}, false);
        expect(countRule(fKnown, QStringLiteral("Unknown Username"),
                         CyberShield::RiskLevel::High) == 1 &&
               fMissingUsers.empty(),
               "9. Unknown username triggers High Risk Rule 5; skipped when users file failed to load");
    }

    // Test 10: Multiple users analyzed independently
    {
        auto f = engine.analyze({
            makeRec("REC-0001", "ali", "2026-12-01", "10:00 AM", false),
            makeRec("REC-0002", "sara", "2026-12-01", "10:01 AM", false),
            makeRec("REC-0003", "ali", "2026-12-01", "10:02 AM", false),
            makeRec("REC-0004", "sara", "2026-12-01", "10:03 AM", false)
        }, users);
        expect(f.empty(), "10. Multiple users are tracked independently (2 each != 3)");
    }

    // Test 11: Out-of-order records are sorted chronologically before analysis
    {
        auto f = engine.analyze({
            makeRec("REC-0004", "ali", "2026-12-01", "10:20 AM", true),  // 4th chronologically
            makeRec("REC-0002", "ali", "2026-12-01", "10:05 AM", false), // 2nd
            makeRec("REC-0003", "ali", "2026-12-01", "10:10 AM", false), // 3rd
            makeRec("REC-0001", "ali", "2026-12-01", "10:00 AM", false)  // 1st
        }, users);
        expect(countRule(f, QStringLiteral("Three Consecutive Failed Logins"),
                         CyberShield::RiskLevel::Medium) == 1 &&
               countRule(f, QStringLiteral("Success After Multiple Failures"),
                         CyberShield::RiskLevel::High) == 1,
               "11. Out-of-order records sorted chronologically before rule evaluation");
    }

    // Test 12: Invalid timestamps do not crash
    {
        auto f = engine.analyze({
            makeRec("REC-0001", "ali", "not-a-date", "bad-time", false),
            makeRec("REC-0002", "ali", "not-a-date", "bad-time", false),
            makeRec("REC-0003", "ali", "not-a-date", "bad-time", false)
        }, users);
        expect(countRule(f, QStringLiteral("Three Consecutive Failed Logins"),
                         CyberShield::RiskLevel::Medium) == 1,
               "12. Invalid timestamps handled safely without crashing");
    }

    // Tests 13, 14, 15: Persistence, deduplication across repeated scans, & DashboardManager stats
    {
        QTemporaryDir tempDir;
        const QString loginsPath = tempDir.filePath(QStringLiteral("logins.txt"));
        const QString usersPath = tempDir.filePath(QStringLiteral("users.txt"));
        const QString findingsPath = tempDir.filePath(QStringLiteral("findings.txt"));

        writeFile(usersPath, QStringLiteral(
            "USR-0001|ali|Ali|ali@example.com|ACTIVE|\n"));
        writeFile(loginsPath, QStringLiteral(
            "REC-0001|ali|2026-12-01|02:30 AM|SUCCESS|\n"
            "REC-0002|intruder|2026-12-01|10:00 AM|FAILED|\n"));

        CyberShield::LogManager logMgr(loginsPath);
        CyberShield::UserManager userMgr(usersPath);
        CyberShield::DetectionManager detMgr(findingsPath);

        const auto scan1 = detMgr.runSecurityScan(logMgr, userMgr);
        const auto scan2 = detMgr.runSecurityScan(logMgr, userMgr);

        expect(scan1.success && scan1.newFindingsGenerated == 2 &&
               scan2.success && scan2.newFindingsGenerated == 0 && scan2.totalFindings == 2,
               "13. Repeated security scans produce zero duplicate findings");

        // Reload in fresh DetectionManager to confirm persistence
        CyberShield::DetectionManager reloadedDet(findingsPath);
        reloadedDet.loadFindings();
        expect(reloadedDet.allFindings().size() == 2 &&
               reloadedDet.findingsForRecord(QStringLiteral("REC-0001")).size() == 1 &&
               reloadedDet.findingsForRecord(QStringLiteral("REC-0002")).size() == 1,
               "14. Existing findings remain stored and linked by record ID");

        // Verify DashboardManager reflects actual findings & High Risk precedence
        CyberShield::DashboardManager dashMgr(loginsPath, findingsPath);
        const auto summary = dashMgr.loadSummary();
        expect(summary.suspiciousActivities == 2 &&
               summary.highRiskFindings == 1 &&
               summary.mediumRiskFindings == 1 &&
               summary.securityLevel == CyberShield::SecurityLevel::HighRisk &&
               summary.securityStatusLabel == QStringLiteral("High Risk"),
               "15. DashboardManager reflects actual findings with High Risk precedence");
    }

    std::cout << "\nPassed: " << g_passed << ", Failed: " << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}

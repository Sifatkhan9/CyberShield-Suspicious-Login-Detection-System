#include "Managers/AnalyticsManager.h"

#include "Managers/AlertManager.h"
#include "Managers/LogManager.h"
#include "Managers/UserManager.h"

#include <QDateTime>
#include <QFile>
#include <QPageLayout>
#include <QPageSize>
#include <QPdfWriter>
#include <QSet>
#include <QStringConverter>
#include <QTextDocument>
#include <QTextStream>
#include <algorithm>
#include <map>

namespace CyberShield {

namespace {

QDate parseFindingDate(const QString& detectedAt) {
    QDate d = QDate::fromString(detectedAt.trimmed().left(10), QStringLiteral("yyyy-MM-dd"));
    return d;
}

QString htmlEscape(const QString& text) {
    return text.toHtmlEscaped();
}

} // namespace

AnalyticsManager::AnalyticsManager(const QString& loginsFilePath,
                                   const QString& usersFilePath,
                                   const QString& findingsFilePath)
    : m_loginsFilePath(loginsFilePath)
    , m_usersFilePath(usersFilePath)
    , m_findingsFilePath(findingsFilePath) {
}

bool AnalyticsManager::resolveDateRange(const ReportFilter& filter,
                                        QDate& outFrom,
                                        QDate& outTo,
                                        QString* errorMessage) {
    const QDate today = QDate::currentDate();
    switch (filter.preset) {
        case DateRangePreset::Today:
            outFrom = today;
            outTo = today;
            return true;
        case DateRangePreset::Last7Days:
            outFrom = today.addDays(-6);
            outTo = today;
            return true;
        case DateRangePreset::Last30Days:
            outFrom = today.addDays(-29);
            outTo = today;
            return true;
        case DateRangePreset::Last90Days:
            outFrom = today.addDays(-89);
            outTo = today;
            return true;
        case DateRangePreset::CustomRange:
            if (!filter.fromDate.isValid() || !filter.toDate.isValid()) {
                if (errorMessage) {
                    *errorMessage = QStringLiteral("Custom date range requires valid start and end dates.");
                }
                return false;
            }
            if (filter.fromDate > filter.toDate) {
                if (errorMessage) {
                    *errorMessage = QStringLiteral("Start date cannot be after end date.");
                }
                return false;
            }
            outFrom = filter.fromDate;
            outTo = filter.toDate;
            return true;
    }
    outFrom = today.addDays(-29);
    outTo = today;
    return true;
}

QString AnalyticsManager::categoryDisplayName(ReportCategory category) {
    switch (category) {
        case ReportCategory::LoginActivity:
            return QStringLiteral("Login Activity");
        case ReportCategory::FailedLoginAnalysis:
            return QStringLiteral("Failed Login Analysis");
        case ReportCategory::SuspiciousActivity:
            return QStringLiteral("Suspicious Activity");
        case ReportCategory::UserActivity:
            return QStringLiteral("User Activity");
        case ReportCategory::SecurityAlerts:
            return QStringLiteral("Security Alerts");
    }
    return QStringLiteral("Login Activity");
}

QString AnalyticsManager::escapeCsvField(const QString& value) {
    const bool needsQuotes =
        value.contains(QLatin1Char(',')) ||
        value.contains(QLatin1Char('"')) ||
        value.contains(QLatin1Char('\n')) ||
        value.contains(QLatin1Char('\r'));

    if (!needsQuotes) {
        return value;
    }

    QString escaped = value;
    escaped.replace(QLatin1Char('"'), QStringLiteral("\"\""));
    return QStringLiteral("\"%1\"").arg(escaped);
}

AnalyticsReport AnalyticsManager::generateReport(const ReportFilter& filter,
                                                 QString* errorMessage) const {
    AnalyticsReport report;
    report.category = filter.category;
    report.generatedAt =
        QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));

    if (!resolveDateRange(filter, report.effectiveFromDate, report.effectiveToDate, errorMessage)) {
        report.overallSecurityStatus = QStringLiteral("Secure");
        return report;
    }

    // Load data from existing managers (single sources of truth)
    LogManager logMgr(m_loginsFilePath);
    logMgr.loadRecords();

    UserManager userMgr(m_usersFilePath);
    userMgr.loadUsers();

    AlertManager alertMgr(m_findingsFilePath);
    alertMgr.reload();

    QSet<QString> registeredUsernames;
    for (const auto& u : userMgr.allUsers()) {
        registeredUsernames.insert(u.username.trimmed().toLower());
    }

    // 1. Filter login records by date range & group by date and username
    std::map<QString, DailyLoginStat> dailyMap;
    std::map<QString, UserActivityStat> userMap;

    for (const auto& rec : logMgr.allRecords()) {
        const QDate recDate = QDate::fromString(rec.date.trimmed(), QStringLiteral("yyyy-MM-dd"));
        if (!recDate.isValid()) {
            ++report.invalidTimestampRecordsExcluded;
            continue;
        }
        if (recDate < report.effectiveFromDate || recDate > report.effectiveToDate) {
            continue;
        }

        report.filteredLogins.push_back(rec);
        ++report.totalLoginAttempts;
        if (rec.successful) {
            ++report.successfulLogins;
        } else {
            ++report.failedLogins;
        }

        auto& dayStat = dailyMap[rec.date];
        dayStat.date = rec.date;
        if (rec.successful) {
            ++dayStat.successful;
        } else {
            ++dayStat.failed;
        }

        const QString userKey = rec.username.trimmed().toLower();
        auto& uStat = userMap[userKey];
        if (uStat.username.isEmpty()) {
            uStat.username = rec.username;
            uStat.isRegistered = registeredUsernames.contains(userKey);
        }
        ++uStat.totalAttempts;
        if (rec.successful) {
            ++uStat.successfulAttempts;
        } else {
            ++uStat.failedAttempts;
        }
    }

    if (report.totalLoginAttempts > 0) {
        report.successPercentage =
            (static_cast<double>(report.successfulLogins) * 100.0) / report.totalLoginAttempts;
        report.failedPercentage =
            (static_cast<double>(report.failedLogins) * 100.0) / report.totalLoginAttempts;
    }

    report.dailyActivity.reserve(dailyMap.size());
    for (const auto& [dateKey, stat] : dailyMap) {
        report.dailyActivity.push_back(stat);
    }

    // 2. Filter detection findings / alerts by date range & categorize by rule
    std::map<QString, RuleCountStat> ruleMap;
    int unresolvedHigh = 0;
    int unresolvedMedium = 0;

    for (const auto& f : alertMgr.allAlerts()) {
        const QDate fDate = parseFindingDate(f.detectedAt);
        if (!fDate.isValid()) {
            continue;
        }
        if (fDate < report.effectiveFromDate || fDate > report.effectiveToDate) {
            continue;
        }

        report.filteredFindings.push_back(f);
        ++report.totalFindings;

        if (f.riskLevel == RiskLevel::High) {
            ++report.highRiskFindings;
            if (f.isUnresolved()) {
                ++unresolvedHigh;
            }
        } else if (f.riskLevel == RiskLevel::Medium) {
            ++report.mediumRiskFindings;
            if (f.isUnresolved()) {
                ++unresolvedMedium;
            }
        } else {
            ++report.lowRiskFindings;
        }

        if (f.isUnresolved()) {
            ++report.unresolvedAlerts;
        } else {
            ++report.resolvedAlerts;
        }

        auto& rStat = ruleMap[f.detectionRule];
        rStat.ruleName = f.detectionRule;
        ++rStat.count;
        if (static_cast<int>(f.riskLevel) > static_cast<int>(rStat.riskLevel)) {
            rStat.riskLevel = f.riskLevel;
        }

        const QString userKey = f.username.trimmed().toLower();
        if (userMap.find(userKey) != userMap.end()) {
            ++userMap[userKey].suspiciousFindings;
        }
    }

    for (const auto& [ruleKey, stat] : ruleMap) {
        report.findingsByRule.push_back(stat);
    }
    std::sort(report.findingsByRule.begin(), report.findingsByRule.end(),
              [](const RuleCountStat& a, const RuleCountStat& b) {
                  if (a.count != b.count) {
                      return a.count > b.count;
                  }
                  return a.ruleName < b.ruleName;
              });

    // 3. Build top active users ranking (sorted by total login attempts descending, top 10)
    std::vector<UserActivityStat> allUserStats;
    allUserStats.reserve(userMap.size());
    for (const auto& [k, stat] : userMap) {
        allUserStats.push_back(stat);
    }
    std::sort(allUserStats.begin(), allUserStats.end(),
              [](const UserActivityStat& a, const UserActivityStat& b) {
                  if (a.totalAttempts != b.totalAttempts) {
                      return a.totalAttempts > b.totalAttempts;
                  }
                  return a.username.compare(b.username, Qt::CaseInsensitive) < 0;
              });
    const size_t topLimit = std::min<size_t>(allUserStats.size(), 10);
    report.topUsers.assign(allUserStats.begin(),
                           allUserStats.begin() + static_cast<ptrdiff_t>(topLimit));

    // 4. Overall security posture for the selected period
    if (unresolvedHigh > 0) {
        report.overallSecurityStatus = QStringLiteral("High Risk");
    } else if (unresolvedMedium > 0 || report.unresolvedAlerts > 0) {
        report.overallSecurityStatus = QStringLiteral("Attention Required");
    } else {
        report.overallSecurityStatus = QStringLiteral("Secure");
    }

    return report;
}

bool AnalyticsManager::exportToCsv(const AnalyticsReport& report,
                                   const QString& filePath,
                                   QString* errorMessage) {
    if (filePath.trimmed().isEmpty()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Destination file path cannot be empty.");
        }
        return false;
    }

    QFile file(filePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text | QIODevice::Truncate)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to create CSV file: %1").arg(file.errorString());
        }
        return false;
    }

    QTextStream out(&file);
    out.setEncoding(QStringConverter::Utf8);

    auto writeRow = [&](const QStringList& cols) {
        QStringList escaped;
        escaped.reserve(cols.size());
        for (const QString& c : cols) {
            escaped.append(escapeCsvField(c));
        }
        out << escaped.join(QLatin1Char(',')) << '\n';
    };

    // Summary metadata
    writeRow({QStringLiteral("Report"), QStringLiteral("CyberShield Security Analytics Report")});
    writeRow({QStringLiteral("Category"), categoryDisplayName(report.category)});
    writeRow({QStringLiteral("Period"),
              QStringLiteral("%1 to %2")
                  .arg(report.effectiveFromDate.toString(QStringLiteral("yyyy-MM-dd")),
                       report.effectiveToDate.toString(QStringLiteral("yyyy-MM-dd")))});
    writeRow({QStringLiteral("Generated At"), report.generatedAt});
    writeRow({QStringLiteral("Overall Security Status"), report.overallSecurityStatus});
    out << '\n';

    // Summary metrics
    writeRow({QStringLiteral("Metric"), QStringLiteral("Value")});
    writeRow({QStringLiteral("Total Login Attempts"), QString::number(report.totalLoginAttempts)});
    writeRow({QStringLiteral("Successful Logins"), QString::number(report.successfulLogins)});
    writeRow({QStringLiteral("Failed Logins"), QString::number(report.failedLogins)});
    writeRow({QStringLiteral("Total Findings"), QString::number(report.totalFindings)});
    writeRow({QStringLiteral("High-Risk Findings"), QString::number(report.highRiskFindings)});
    writeRow({QStringLiteral("Medium-Risk Findings"), QString::number(report.mediumRiskFindings)});
    writeRow({QStringLiteral("Unresolved Alerts"), QString::number(report.unresolvedAlerts)});
    writeRow({QStringLiteral("Resolved Alerts"), QString::number(report.resolvedAlerts)});
    out << '\n';

    // Category-specific detail table
    if (report.category == ReportCategory::LoginActivity ||
        report.category == ReportCategory::FailedLoginAnalysis) {
        writeRow({QStringLiteral("Record ID"), QStringLiteral("Username"), QStringLiteral("Date"),
                  QStringLiteral("Time"), QStringLiteral("Status"), QStringLiteral("Notes")});
        for (const auto& rec : report.filteredLogins) {
            if (report.category == ReportCategory::FailedLoginAnalysis && rec.successful) {
                continue;
            }
            writeRow({rec.recordId, rec.username, rec.date, rec.time, rec.statusText(), rec.notes});
        }
    } else if (report.category == ReportCategory::SuspiciousActivity ||
               report.category == ReportCategory::SecurityAlerts) {
        writeRow({QStringLiteral("Alert ID"), QStringLiteral("Related Record"),
                  QStringLiteral("Username"), QStringLiteral("Detection Rule"),
                  QStringLiteral("Risk Level"), QStringLiteral("Detected At"),
                  QStringLiteral("Status"), QStringLiteral("Description")});
        for (const auto& f : report.filteredFindings) {
            writeRow({f.findingId, f.relatedRecordId, f.username, f.detectionRule,
                      f.riskLevelText(), f.detectedAt, f.reviewStatusText(), f.description});
        }
    } else if (report.category == ReportCategory::UserActivity) {
        writeRow({QStringLiteral("Username"), QStringLiteral("Account Type"),
                  QStringLiteral("Total Attempts"), QStringLiteral("Successful"),
                  QStringLiteral("Failed"), QStringLiteral("Suspicious Findings")});
        for (const auto& u : report.topUsers) {
            writeRow({u.username,
                      u.isRegistered ? QStringLiteral("Registered") : QStringLiteral("Unknown"),
                      QString::number(u.totalAttempts),
                      QString::number(u.successfulAttempts),
                      QString::number(u.failedAttempts),
                      QString::number(u.suspiciousFindings)});
        }
    }

    file.close();
    return true;
}

bool AnalyticsManager::exportToPdf(const AnalyticsReport& report,
                                   const QString& filePath,
                                   QString* errorMessage) {
    if (filePath.trimmed().isEmpty()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Destination PDF path cannot be empty.");
        }
        return false;
    }

    QPdfWriter writer(filePath);
    writer.setPageSize(QPageSize(QPageSize::A4));
    writer.setPageMargins(QMarginsF(16, 16, 16, 16), QPageLayout::Millimeter);
    writer.setTitle(QStringLiteral("CyberShield Security Report"));
    writer.setCreator(QStringLiteral("CyberShield Desktop"));

    QString html;
    QTextStream s(&html);
    s << "<html><head><style>"
      << "body { font-family: 'Segoe UI', Arial, sans-serif; color: #0F172A; font-size: 10pt; }"
      << "h1 { color: #0B1120; margin-bottom: 2px; font-size: 18pt; }"
      << "h2 { color: #1E3A8A; margin-top: 16px; margin-bottom: 6px; font-size: 12pt; border-bottom: 1px solid #CBD5E1; padding-bottom: 3px; }"
      << ".meta { color: #475569; font-size: 9pt; margin-bottom: 12px; }"
      << "table { width: 100%; border-collapse: collapse; margin-top: 6px; font-size: 9pt; }"
      << "th { background-color: #1E293B; color: #F8FAFC; text-align: left; padding: 6px 8px; }"
      << "td { border-bottom: 1px solid #E2E8F0; padding: 5px 8px; }"
      << "</style></head><body>";

    s << "<h1>CyberShield &mdash; Security Analytics Report</h1>"
      << "<div class='meta'>"
      << "<strong>Category:</strong> " << htmlEscape(categoryDisplayName(report.category))
      << " &nbsp;|&nbsp; <strong>Period:</strong> "
      << report.effectiveFromDate.toString(QStringLiteral("yyyy-MM-dd")) << " to "
      << report.effectiveToDate.toString(QStringLiteral("yyyy-MM-dd"))
      << " &nbsp;|&nbsp; <strong>Generated:</strong> " << htmlEscape(report.generatedAt)
      << " &nbsp;|&nbsp; <strong>Status:</strong> " << htmlEscape(report.overallSecurityStatus)
      << "</div>";

    // Summary KPIs
    s << "<h2>Executive Summary</h2>"
      << "<table><tr><th>Metric</th><th>Count</th><th>Details</th></tr>"
      << "<tr><td>Total Login Attempts</td><td>" << report.totalLoginAttempts << "</td><td>Within selected period</td></tr>"
      << "<tr><td>Successful Logins</td><td>" << report.successfulLogins << "</td><td>"
      << QString::number(report.successPercentage, 'f', 1) << "%</td></tr>"
      << "<tr><td>Failed Logins</td><td>" << report.failedLogins << "</td><td>"
      << QString::number(report.failedPercentage, 'f', 1) << "%</td></tr>"
      << "<tr><td>Total Detection Findings</td><td>" << report.totalFindings << "</td><td>High: "
      << report.highRiskFindings << ", Medium: " << report.mediumRiskFindings
      << ", Low: " << report.lowRiskFindings << "</td></tr>"
      << "<tr><td>Alert Status</td><td>" << report.unresolvedAlerts << " Unresolved</td><td>"
      << report.resolvedAlerts << " Resolved</td></tr>"
      << "</table>";

    // Findings by Rule
    s << "<h2>Suspicious Findings by Detection Rule</h2>";
    if (report.findingsByRule.empty()) {
        s << "<p>No detection findings recorded for the selected period.</p>";
    } else {
        s << "<table><tr><th>Detection Rule</th><th>Risk Level</th><th>Findings</th></tr>";
        for (const auto& r : report.findingsByRule) {
            SecurityFinding tmp;
            tmp.riskLevel = r.riskLevel;
            s << "<tr><td>" << htmlEscape(r.ruleName) << "</td><td>"
              << tmp.riskLevelText() << "</td><td>" << r.count << "</td></tr>";
        }
        s << "</table>";
    }

    // Top Users
    s << "<h2>Top Active Usernames</h2>";
    if (report.topUsers.empty()) {
        s << "<p>No user login activity recorded for the selected period.</p>";
    } else {
        s << "<table><tr><th>Username</th><th>Account</th><th>Total</th><th>Success</th><th>Failed</th><th>Findings</th></tr>";
        for (const auto& u : report.topUsers) {
            s << "<tr><td>" << htmlEscape(u.username) << "</td><td>"
              << (u.isRegistered ? "Registered" : "Unknown") << "</td><td>"
              << u.totalAttempts << "</td><td>" << u.successfulAttempts << "</td><td>"
              << u.failedAttempts << "</td><td>" << u.suspiciousFindings << "</td></tr>";
        }
        s << "</table>";
    }

    s << "</body></html>";

    QTextDocument doc;
    doc.setHtml(html);
    doc.print(&writer);

    QFile checkFile(filePath);
    if (!checkFile.exists() || checkFile.size() == 0) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Failed to write PDF report to %1.").arg(filePath);
        }
        return false;
    }

    return true;
}

} // namespace CyberShield

#include "Managers/LogManager.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSet>
#include <QTextStream>
#include <QTime>
#include <algorithm>

namespace CyberShield {

namespace {

QTime parseFlexibleTime(const QString& timeStr) {
    QTime time = QTime::fromString(timeStr, QStringLiteral("hh:mm AP"));
    if (!time.isValid()) {
        time = QTime::fromString(timeStr, QStringLiteral("h:mm AP"));
    }
    if (!time.isValid()) {
        time = QTime::fromString(timeStr, QStringLiteral("HH:mm:ss"));
    }
    if (!time.isValid()) {
        time = QTime::fromString(timeStr, QStringLiteral("HH:mm"));
    }
    return time;
}

QDateTime parseTimestamp(const QString& dateStr, const QString& timeStr) {
    const QDate date = QDate::fromString(dateStr, QStringLiteral("yyyy-MM-dd"));
    if (!date.isValid()) {
        return QDateTime();
    }
    QTime time = parseFlexibleTime(timeStr);
    if (!time.isValid()) {
        time = QTime(0, 0);
    }
    return QDateTime(date, time);
}

QString sanitizeField(const QString& text) {
    QString cleaned = text.trimmed();
    cleaned.replace(QLatin1Char('|'), QLatin1Char('/'));
    cleaned.replace(QLatin1Char('\r'), QLatin1Char(' '));
    cleaned.replace(QLatin1Char('\n'), QLatin1Char(' '));
    return cleaned;
}

int extractNumericId(const QString& recordId) {
    if (recordId.startsWith(QStringLiteral("REC-"), Qt::CaseInsensitive)) {
        bool ok = false;
        const int num = recordId.mid(4).toInt(&ok);
        if (ok && num > 0) {
            return num;
        }
    }
    return 0;
}

QString formatRecordId(int number) {
    return QStringLiteral("REC-%1").arg(number, 4, 10, QLatin1Char('0'));
}

} // namespace

LogManager::LogManager(const QString& loginsFilePath)
    : m_filePath(loginsFilePath.isEmpty() ? resolveDefaultFilePath() : loginsFilePath) {
}

QString LogManager::resolveDefaultFilePath() const {
    const QString appDirPath =
        QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("data/logins.txt"));
    if (QFileInfo::exists(appDirPath)) {
        return appDirPath;
    }

    const QString cwdPath = QDir::current().filePath(QStringLiteral("data/logins.txt"));
    if (QFileInfo::exists(cwdPath)) {
        return cwdPath;
    }

    return appDirPath;
}

bool LogManager::validateRecord(const LoginRecord& record, QString* errorMessage) {
    if (record.username.trimmed().isEmpty()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Username is required.");
        }
        return false;
    }

    const QDate parsedDate = QDate::fromString(record.date.trimmed(), QStringLiteral("yyyy-MM-dd"));
    if (!parsedDate.isValid()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Date must be a valid yyyy-MM-dd date.");
        }
        return false;
    }

    if (!parseFlexibleTime(record.time.trimmed()).isValid()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Time must be valid (e.g., 10:30 AM or 14:30).");
        }
        return false;
    }

    return true;
}

bool LogManager::loadRecords(QString* errorMessage) {
    m_records.clear();
    m_fileAvailable = false;
    m_malformedLines = 0;

    QFile file(m_filePath);
    if (!file.exists()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Login records file not found at %1.").arg(m_filePath);
        }
        return false;
    }

    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to open login records file: %1")
                                .arg(file.errorString());
        }
        return false;
    }

    m_fileAvailable = true;
    QSet<QString> seenIds;
    int nextAutoNumber = 1;

    // First pass: parse lines (supporting both canonical REC-xxxx and legacy 4-column formats)
    std::vector<LoginRecord> loaded;
    QTextStream in(&file);
    while (!in.atEnd()) {
        const QString line = in.readLine().trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) {
            continue;
        }

        const QStringList parts = line.split(QLatin1Char('|'));
        if (parts.size() < 4) {
            ++m_malformedLines;
            continue;
        }

        LoginRecord rec;
        const bool hasRecordIdPrefix =
            parts[0].trimmed().startsWith(QStringLiteral("REC-"), Qt::CaseInsensitive) &&
            parts.size() >= 5;

        QString statusUpper;
        if (hasRecordIdPrefix) {
            // Canonical Phase 5 format: recordId|username|date|time|status|notes[|ip|risk]
            rec.recordId = parts[0].trimmed().toUpper();
            rec.username = parts[1].trimmed();
            rec.date = parts[2].trimmed();
            rec.time = parts[3].trimmed();
            statusUpper = parts[4].trimmed().toUpper();
            if (parts.size() >= 6) {
                rec.notes = parts[5].trimmed();
            }
            if (parts.size() >= 7) {
                rec.ipAddress = parts[6].trimmed();
            }
            if (parts.size() >= 8) {
                rec.riskStatus = parts[7].trimmed();
            }
        } else {
            // Backward-compatible legacy format: username|date|time|status[|ip|risk]
            rec.username = parts[0].trimmed();
            rec.date = parts[1].trimmed();
            rec.time = parts[2].trimmed();
            statusUpper = parts[3].trimmed().toUpper();
            if (parts.size() >= 5) {
                rec.ipAddress = parts[4].trimmed();
            }
            if (parts.size() >= 6) {
                rec.riskStatus = parts[5].trimmed();
            }
        }

        if (rec.username.isEmpty() || rec.date.isEmpty() || rec.time.isEmpty() ||
            (statusUpper != QStringLiteral("SUCCESS") &&
             statusUpper != QStringLiteral("FAILED"))) {
            ++m_malformedLines;
            continue;
        }

        rec.successful = (statusUpper == QStringLiteral("SUCCESS"));

        const int existingNum = extractNumericId(rec.recordId);
        if (existingNum >= nextAutoNumber) {
            nextAutoNumber = existingNum + 1;
        }

        loaded.push_back(rec);
    }
    file.close();

    // Ensure every loaded record has a unique non-empty ID
    for (auto& rec : loaded) {
        if (rec.recordId.isEmpty() || seenIds.contains(rec.recordId)) {
            while (seenIds.contains(formatRecordId(nextAutoNumber))) {
                ++nextAutoNumber;
            }
            rec.recordId = formatRecordId(nextAutoNumber++);
        }
        seenIds.insert(rec.recordId);
    }

    m_records = std::move(loaded);
    sortNewestFirst();
    return true;
}

bool LogManager::saveRecords(QString* errorMessage) const {
    const QFileInfo info(m_filePath);
    QDir parentDir = info.dir();
    if (!parentDir.exists() && !parentDir.mkpath(QStringLiteral("."))) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Could not create data directory: %1")
                                .arg(parentDir.absolutePath());
        }
        return false;
    }

    QFile file(m_filePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text | QIODevice::Truncate)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to write login records file: %1")
                                .arg(file.errorString());
        }
        return false;
    }

    QTextStream out(&file);
    out << "# CyberShield Login Records Data File\n";
    out << "# Format: record_id|username|date|time|result|notes\n";

    for (const auto& rec : m_records) {
        out << sanitizeField(rec.recordId) << '|'
            << sanitizeField(rec.username) << '|'
            << sanitizeField(rec.date) << '|'
            << sanitizeField(rec.time) << '|'
            << rec.statusText() << '|'
            << sanitizeField(rec.notes);

        if (!rec.ipAddress.isEmpty() || !rec.riskStatus.isEmpty()) {
            out << '|' << sanitizeField(rec.ipAddress)
                << '|' << sanitizeField(rec.riskStatus);
        }
        out << '\n';
    }

    file.close();
    return true;
}

bool LogManager::addRecord(LoginRecord record, QString* errorMessage) {
    record.username = sanitizeField(record.username);
    record.date = record.date.trimmed();
    record.time = record.time.trimmed();
    record.notes = sanitizeField(record.notes);

    if (!validateRecord(record, errorMessage)) {
        return false;
    }

    // Generate a guaranteed unique ID if not already set or if duplicate
    if (record.recordId.isEmpty() || findById(record.recordId).has_value()) {
        record.recordId = generateNextRecordId();
    }

    m_records.push_back(record);
    sortNewestFirst();

    if (!saveRecords(errorMessage)) {
        // Roll back in-memory insertion if disk write failed
        m_records.erase(
            std::remove_if(m_records.begin(), m_records.end(),
                           [&](const LoginRecord& r) { return r.recordId == record.recordId; }),
            m_records.end());
        return false;
    }

    m_fileAvailable = true;
    return true;
}

bool LogManager::deleteRecord(const QString& recordId, QString* errorMessage) {
    const auto it = std::find_if(m_records.begin(), m_records.end(),
                                 [&](const LoginRecord& r) { return r.recordId == recordId; });
    if (it == m_records.end()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Record %1 was not found.").arg(recordId);
        }
        return false;
    }

    const LoginRecord backup = *it;
    m_records.erase(it);

    if (!saveRecords(errorMessage)) {
        // Roll back if saving failed
        m_records.push_back(backup);
        sortNewestFirst();
        return false;
    }

    return true;
}

std::optional<LoginRecord> LogManager::findById(const QString& recordId) const {
    for (const auto& rec : m_records) {
        if (rec.recordId == recordId) {
            return rec;
        }
    }
    return std::nullopt;
}

std::vector<LoginRecord> LogManager::filterRecords(const LoginFilterCriteria& criteria) const {
    std::vector<LoginRecord> results;
    const QString query = criteria.searchQuery.trimmed();

    for (const auto& rec : m_records) {
        // 1. Search by username or record ID (case-insensitive)
        if (!query.isEmpty()) {
            const bool matchesUser = rec.username.contains(query, Qt::CaseInsensitive);
            const bool matchesId = rec.recordId.contains(query, Qt::CaseInsensitive);
            if (!matchesUser && !matchesId) {
                continue;
            }
        }

        // 2. Filter by login status
        if (criteria.status == LoginFilterCriteria::StatusFilter::Successful && !rec.successful) {
            continue;
        }
        if (criteria.status == LoginFilterCriteria::StatusFilter::Failed && rec.successful) {
            continue;
        }

        // 3. Filter by suspicious status
        if (criteria.suspicious == LoginFilterCriteria::SuspiciousFilter::SuspiciousOnly &&
            !rec.isSuspicious()) {
            continue;
        }
        if (criteria.suspicious == LoginFilterCriteria::SuspiciousFilter::NormalOnly &&
            rec.isSuspicious()) {
            continue;
        }

        // 4. Filter by date range
        if (criteria.useDateRange) {
            const QDate recDate = QDate::fromString(rec.date, QStringLiteral("yyyy-MM-dd"));
            if (!recDate.isValid()) {
                continue;
            }
            if (criteria.fromDate.isValid() && recDate < criteria.fromDate) {
                continue;
            }
            if (criteria.toDate.isValid() && recDate > criteria.toDate) {
                continue;
            }
        }

        results.push_back(rec);
    }

    return results;
}

const std::vector<LoginRecord>& LogManager::allRecords() const {
    return m_records;
}

bool LogManager::isFileAvailable() const {
    return m_fileAvailable;
}

int LogManager::malformedLineCount() const {
    return m_malformedLines;
}

QString LogManager::filePath() const {
    return m_filePath;
}

QString LogManager::generateNextRecordId() const {
    int maxNum = 0;
    QSet<QString> existing;
    for (const auto& rec : m_records) {
        existing.insert(rec.recordId);
        const int num = extractNumericId(rec.recordId);
        if (num > maxNum) {
            maxNum = num;
        }
    }

    int candidate = maxNum + 1;
    while (existing.contains(formatRecordId(candidate))) {
        ++candidate;
    }
    return formatRecordId(candidate);
}

void LogManager::sortNewestFirst() {
    std::stable_sort(m_records.begin(), m_records.end(),
                     [](const LoginRecord& a, const LoginRecord& b) {
                         const QDateTime dtA = parseTimestamp(a.date, a.time);
                         const QDateTime dtB = parseTimestamp(b.date, b.time);
                         if (dtA.isValid() && dtB.isValid() && dtA != dtB) {
                             return dtA > dtB;
                         }
                         return extractNumericId(a.recordId) > extractNumericId(b.recordId);
                     });
}

} // namespace CyberShield

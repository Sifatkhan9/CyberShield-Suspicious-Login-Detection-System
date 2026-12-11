#include "Managers/DetectionManager.h"

#include "Managers/SettingsManager.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSet>
#include <QTextStream>
#include <algorithm>

namespace CyberShield {

namespace {

QString sanitizeField(const QString& text) {
    QString cleaned = text.trimmed();
    cleaned.replace(QLatin1Char('|'), QLatin1Char('/'));
    cleaned.replace(QLatin1Char('\r'), QLatin1Char(' '));
    cleaned.replace(QLatin1Char('\n'), QLatin1Char(' '));
    return cleaned;
}

QString sanitizeNoteText(const QString& text) {
    QString cleaned = sanitizeField(text);
    cleaned.replace(QStringLiteral(";;"), QStringLiteral(";"));
    cleaned.replace(QStringLiteral("::"), QStringLiteral(":"));
    return cleaned;
}

QString serializeNotes(const std::vector<InvestigationNote>& notes) {
    QStringList encoded;
    for (const auto& n : notes) {
        encoded.append(QStringLiteral("%1::%2")
                           .arg(sanitizeNoteText(n.timestamp), sanitizeNoteText(n.text)));
    }
    return encoded.join(QStringLiteral(";;"));
}

std::vector<InvestigationNote> deserializeNotes(const QString& encoded) {
    std::vector<InvestigationNote> notes;
    if (encoded.trimmed().isEmpty()) {
        return notes;
    }
    const QStringList entries = encoded.split(QStringLiteral(";;"), Qt::SkipEmptyParts);
    for (const QString& entry : entries) {
        const int sep = entry.indexOf(QStringLiteral("::"));
        if (sep > 0) {
            notes.push_back({entry.left(sep).trimmed(), entry.mid(sep + 2).trimmed()});
        } else if (!entry.trimmed().isEmpty()) {
            notes.push_back({QString(), entry.trimmed()});
        }
    }
    return notes;
}

int extractNumericFindingId(const QString& findingId) {
    if (findingId.startsWith(QStringLiteral("FND-"), Qt::CaseInsensitive)) {
        bool ok = false;
        const int num = findingId.mid(4).toInt(&ok);
        if (ok && num > 0) {
            return num;
        }
    }
    return 0;
}

QString formatFindingId(int number) {
    return QStringLiteral("FND-%1").arg(number, 4, 10, QLatin1Char('0'));
}

} // namespace

DetectionManager::DetectionManager(const QString& findingsFilePath)
    : m_filePath(findingsFilePath.isEmpty() ? resolveDefaultFilePath() : findingsFilePath) {
}

QString DetectionManager::resolveDefaultFilePath() const {
    const QString appDirPath =
        QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("data/findings.txt"));
    if (QFileInfo::exists(appDirPath)) {
        return appDirPath;
    }

    const QString cwdPath = QDir::current().filePath(QStringLiteral("data/findings.txt"));
    if (QFileInfo::exists(cwdPath)) {
        return cwdPath;
    }

    return appDirPath;
}

bool DetectionManager::loadFindings(QString* errorMessage) {
    m_findings.clear();
    m_fileAvailable = false;
    m_malformedLines = 0;

    QFile file(m_filePath);
    if (!file.exists()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Findings file not found at %1.").arg(m_filePath);
        }
        return false;
    }

    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to open findings file: %1")
                                .arg(file.errorString());
        }
        return false;
    }

    m_fileAvailable = true;
    QSet<QString> seenKeys;
    QSet<QString> seenIds;
    int nextAutoNum = 1;
    std::vector<SecurityFinding> loaded;

    QTextStream in(&file);
    while (!in.atEnd()) {
        const QString line = in.readLine().trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) {
            continue;
        }

        // Format: finding_id|record_id|username|rule|risk_level|detected_at|review_status|description
        const QStringList parts = line.split(QLatin1Char('|'));
        if (parts.size() < 8) {
            ++m_malformedLines;
            continue;
        }

        SecurityFinding f;
        f.findingId = parts[0].trimmed().toUpper();
        f.relatedRecordId = parts[1].trimmed().toUpper();
        f.username = parts[2].trimmed();
        f.detectionRule = parts[3].trimmed();
        f.riskLevel = SecurityFinding::parseRiskLevel(parts[4]);
        f.detectedAt = parts[5].trimmed();
        f.reviewStatus = SecurityFinding::parseReviewStatus(parts[6]);
        f.description = parts[7].trimmed();
        if (parts.size() >= 9) {
            f.updatedAt = parts[8].trimmed();
        } else {
            f.updatedAt = f.detectedAt;
        }
        if (parts.size() >= 10) {
            f.investigationNotes = deserializeNotes(parts[9]);
        }

        if (f.username.isEmpty() || f.detectionRule.isEmpty() || f.description.isEmpty()) {
            ++m_malformedLines;
            continue;
        }

        const QString dedupKey = f.deduplicationKey();
        if (seenKeys.contains(dedupKey)) {
            continue;
        }
        seenKeys.insert(dedupKey);

        const int idNum = extractNumericFindingId(f.findingId);
        if (idNum >= nextAutoNum) {
            nextAutoNum = idNum + 1;
        }

        loaded.push_back(f);
    }
    file.close();

    for (auto& f : loaded) {
        if (f.findingId.isEmpty() || seenIds.contains(f.findingId)) {
            while (seenIds.contains(formatFindingId(nextAutoNum))) {
                ++nextAutoNum;
            }
            f.findingId = formatFindingId(nextAutoNum++);
        }
        seenIds.insert(f.findingId);
    }

    m_findings = std::move(loaded);
    return true;
}

bool DetectionManager::saveFindings(QString* errorMessage) const {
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
            *errorMessage = QStringLiteral("Unable to save findings file: %1")
                                .arg(file.errorString());
        }
        return false;
    }

    QTextStream out(&file);
    out << "# CyberShield Security Findings Data File\n";
    out << "# Format: finding_id|record_id|username|rule|risk_level|detected_at|review_status|description|updated_at|investigation_notes\n";

    for (const auto& f : m_findings) {
        out << sanitizeField(f.findingId) << '|'
            << sanitizeField(f.relatedRecordId) << '|'
            << sanitizeField(f.username) << '|'
            << sanitizeField(f.detectionRule) << '|'
            << f.riskLevelText() << '|'
            << sanitizeField(f.detectedAt) << '|'
            << f.reviewStatusText() << '|'
            << sanitizeField(f.description) << '|'
            << sanitizeField(f.updatedAt) << '|'
            << serializeNotes(f.investigationNotes) << '\n';
    }

    file.close();
    return true;
}

ScanResult DetectionManager::runSecurityScan(LogManager& logManager, UserManager& userManager) {
    ScanResult result;

    // 1. Validate that both login records and registered users loaded cleanly
    QString logError;
    if (!logManager.loadRecords(&logError)) {
        result.success = false;
        result.errorMessage =
            QStringLiteral("Scan aborted: failed to load login records. %1").arg(logError);
        return result;
    }

    QString userError;
    if (!userManager.loadUsers(&userError)) {
        result.success = false;
        result.errorMessage =
            QStringLiteral("Scan aborted: failed to load registered users. %1").arg(userError);
        return result;
    }

    // 2. Load any existing findings (missing findings.txt is fine on first scan)
    loadFindings();

    QSet<QString> existingKeys;
    for (const auto& existing : m_findings) {
        existingKeys.insert(existing.deduplicationKey());
    }

    // 3. Load current configurable detection rules from settings.json in the same data dir
    const QString settingsPath =
        QFileInfo(m_filePath).dir().filePath(QStringLiteral("settings.json"));
    SettingsManager settingsMgr(settingsPath);
    settingsMgr.loadSettings();

    // 4. Run DetectionEngine over loaded records, users, and active settings
    const auto& records = logManager.allRecords();
    const auto& users = userManager.allUsers();
    result.recordsAnalyzed = static_cast<int>(records.size());

    const std::vector<SecurityFinding> detected =
        m_engine.analyze(records, users, true, settingsMgr.settings());

    // 4. Deduplicate and append only genuinely new findings
    int addedCount = 0;
    for (SecurityFinding candidate : detected) {
        const QString key = candidate.deduplicationKey();
        if (existingKeys.contains(key)) {
            continue;
        }
        candidate.findingId = generateNextFindingId();
        existingKeys.insert(key);
        m_findings.push_back(candidate);
        ++addedCount;
    }

    // 5. Persist findings to data/findings.txt
    QString saveError;
    if (!saveFindings(&saveError)) {
        result.success = false;
        result.errorMessage =
            QStringLiteral("Scan completed analysis but failed to save findings: %1").arg(saveError);
        return result;
    }

    m_fileAvailable = true;
    result.success = true;
    result.newFindingsGenerated = addedCount;
    result.totalFindings = static_cast<int>(m_findings.size());
    result.highRiskFindings = unresolvedHighRiskCount();
    result.mediumRiskFindings = unresolvedMediumRiskCount();
    return result;
}

const std::vector<SecurityFinding>& DetectionManager::allFindings() const {
    return m_findings;
}

std::vector<SecurityFinding> DetectionManager::findingsForRecord(const QString& recordId) const {
    std::vector<SecurityFinding> matches;
    const QString cleanId = recordId.trimmed().toUpper();
    if (cleanId.isEmpty()) {
        return matches;
    }

    for (const auto& f : m_findings) {
        if (f.relatedRecordId.compare(cleanId, Qt::CaseInsensitive) == 0) {
            matches.push_back(f);
        }
    }
    return matches;
}

std::optional<SecurityFinding> DetectionManager::findById(const QString& findingId) const {
    const QString cleanId = findingId.trimmed().toUpper();
    for (const auto& f : m_findings) {
        if (f.findingId.compare(cleanId, Qt::CaseInsensitive) == 0) {
            return f;
        }
    }
    return std::nullopt;
}

bool DetectionManager::updateFindingStatus(const QString& findingId,
                                           ReviewStatus newStatus,
                                           QString* errorMessage) {
    const QString cleanId = findingId.trimmed().toUpper();
    auto it = std::find_if(m_findings.begin(), m_findings.end(),
                           [&](const SecurityFinding& f) {
                               return f.findingId.compare(cleanId, Qt::CaseInsensitive) == 0;
                           });
    if (it == m_findings.end()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Alert %1 was not found.").arg(findingId);
        }
        return false;
    }

    const ReviewStatus oldStatus = it->reviewStatus;
    const QString oldUpdated = it->updatedAt;

    it->reviewStatus = newStatus;
    it->updatedAt = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));

    if (!saveFindings(errorMessage)) {
        it->reviewStatus = oldStatus;
        it->updatedAt = oldUpdated;
        return false;
    }

    return true;
}

bool DetectionManager::addInvestigationNote(const QString& findingId,
                                            const QString& noteText,
                                            QString* errorMessage) {
    const QString cleanText = sanitizeNoteText(noteText);
    if (cleanText.isEmpty()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Investigation note cannot be empty.");
        }
        return false;
    }

    const QString cleanId = findingId.trimmed().toUpper();
    auto it = std::find_if(m_findings.begin(), m_findings.end(),
                           [&](const SecurityFinding& f) {
                               return f.findingId.compare(cleanId, Qt::CaseInsensitive) == 0;
                           });
    if (it == m_findings.end()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Alert %1 was not found.").arg(findingId);
        }
        return false;
    }

    const QString now = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    const QString oldUpdated = it->updatedAt;

    it->investigationNotes.push_back({now, cleanText});
    it->updatedAt = now;

    if (!saveFindings(errorMessage)) {
        it->investigationNotes.pop_back();
        it->updatedAt = oldUpdated;
        return false;
    }

    return true;
}

int DetectionManager::unresolvedCount() const {
    int count = 0;
    for (const auto& f : m_findings) {
        if (f.reviewStatus != ReviewStatus::Resolved) {
            ++count;
        }
    }
    return count;
}

int DetectionManager::unresolvedHighRiskCount() const {
    int count = 0;
    for (const auto& f : m_findings) {
        if (f.reviewStatus != ReviewStatus::Resolved && f.riskLevel == RiskLevel::High) {
            ++count;
        }
    }
    return count;
}

int DetectionManager::unresolvedMediumRiskCount() const {
    int count = 0;
    for (const auto& f : m_findings) {
        if (f.reviewStatus != ReviewStatus::Resolved && f.riskLevel == RiskLevel::Medium) {
            ++count;
        }
    }
    return count;
}

bool DetectionManager::isFileAvailable() const {
    return m_fileAvailable;
}

int DetectionManager::malformedLineCount() const {
    return m_malformedLines;
}

QString DetectionManager::filePath() const {
    return m_filePath;
}

QString DetectionManager::generateNextFindingId() const {
    int maxNum = 0;
    QSet<QString> existingIds;
    for (const auto& f : m_findings) {
        existingIds.insert(f.findingId);
        const int num = extractNumericFindingId(f.findingId);
        if (num > maxNum) {
            maxNum = num;
        }
    }

    int candidate = maxNum + 1;
    while (existingIds.contains(formatFindingId(candidate))) {
        ++candidate;
    }
    return formatFindingId(candidate);
}

} // namespace CyberShield

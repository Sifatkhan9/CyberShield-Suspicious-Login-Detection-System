#include "Managers/SettingsManager.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QSaveFile>

namespace CyberShield {

namespace {

const QStringList kSupportedDateFormats = {
    QStringLiteral("yyyy-MM-dd"),
    QStringLiteral("dd/MM/yyyy"),
    QStringLiteral("MM/dd/yyyy")
};

const QStringList kBackupFileNames = {
    QStringLiteral("users.txt"),
    QStringLiteral("logins.txt"),
    QStringLiteral("findings.txt"),
    QStringLiteral("settings.json")
};

bool copyFileSafely(const QString& srcPath, const QString& dstPath, QString* errorMessage) {
    QFile src(srcPath);
    if (!src.open(QIODevice::ReadOnly)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Failed to read %1: %2").arg(srcPath, src.errorString());
        }
        return false;
    }
    const QByteArray bytes = src.readAll();
    src.close();

    QSaveFile dst(dstPath);
    if (!dst.open(QIODevice::WriteOnly)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Failed to write %1: %2").arg(dstPath, dst.errorString());
        }
        return false;
    }
    if (dst.write(bytes) != bytes.size() || !dst.commit()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Failed to commit %1: %2").arg(dstPath, dst.errorString());
        }
        return false;
    }
    return true;
}

} // namespace

SettingsManager::SettingsManager(const QString& settingsFilePath)
    : m_filePath(settingsFilePath.isEmpty() ? resolveDefaultFilePath() : settingsFilePath)
    , m_settings(AppSettings::defaults()) {
}

QString SettingsManager::resolveDefaultFilePath() const {
    const QString appDirPath =
        QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("data/settings.json"));
    if (QFileInfo::exists(appDirPath) ||
        QDir(QCoreApplication::applicationDirPath()).exists(QStringLiteral("data"))) {
        return appDirPath;
    }

    return QDir::current().filePath(QStringLiteral("data/settings.json"));
}

bool SettingsManager::validate(const AppSettings& s, QString* errorMessage) {
    if (!kSupportedDateFormats.contains(s.dateFormat)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unsupported date format selected.");
        }
        return false;
    }

    if (s.dashboardRefreshSeconds < 0 || s.dashboardRefreshSeconds > 3600) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Dashboard refresh interval must be between 0 and 3600 seconds.");
        }
        return false;
    }

    if (s.consecutiveFailureThreshold < 1 || s.consecutiveFailureThreshold > 100) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Consecutive failed login threshold must be between 1 and 100.");
        }
        return false;
    }

    if (s.windowFailureThreshold < 1 || s.windowFailureThreshold > 500) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Failed attempts risk threshold must be between 1 and 500.");
        }
        return false;
    }

    if (s.failureWindowHours < 1 || s.failureWindowHours > 720) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Failed attempts counting window must be between 1 and 720 hours.");
        }
        return false;
    }

    if (!s.unusualStartTime.isValid() || !s.unusualEndTime.isValid()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unusual login start and end times must be valid.");
        }
        return false;
    }

    if (s.unusualStartTime == s.unusualEndTime) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unusual login start time and end time cannot be identical.");
        }
        return false;
    }

    if (s.successAfterFailuresThreshold < 1 || s.successAfterFailuresThreshold > 100) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Success-after-failures threshold must be between 1 and 100.");
        }
        return false;
    }

    if (s.fontSizePt < 8 || s.fontSizePt > 16) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Font size must be between 8pt and 16pt.");
        }
        return false;
    }

    return true;
}

bool SettingsManager::loadSettings(QString* errorMessage) {
    m_settings = AppSettings::defaults();

    QFile file(m_filePath);
    if (!file.exists()) {
        // Missing file is normal on first launch; use sensible defaults cleanly
        return true;
    }

    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to read settings file: %1").arg(file.errorString());
        }
        return false;
    }

    const QByteArray raw = file.readAll();
    file.close();

    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(raw, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Settings file is corrupted (%1). Using default values.")
                                .arg(parseError.errorString());
        }
        return false;
    }

    const QJsonObject root = doc.object();
    AppSettings parsed = AppSettings::defaults();

    // General
    if (root.contains(QStringLiteral("general")) && root[QStringLiteral("general")].isObject()) {
        const QJsonObject gen = root[QStringLiteral("general")].toObject();
        if (gen[QStringLiteral("dateFormat")].isString()) {
            parsed.dateFormat = gen[QStringLiteral("dateFormat")].toString();
        }
        if (gen[QStringLiteral("use24HourTime")].isBool()) {
            parsed.use24HourTime = gen[QStringLiteral("use24HourTime")].toBool();
        }
        if (gen[QStringLiteral("dashboardRefreshSeconds")].isDouble()) {
            parsed.dashboardRefreshSeconds = gen[QStringLiteral("dashboardRefreshSeconds")].toInt();
        }
    }

    // Detection rules
    if (root.contains(QStringLiteral("detection")) && root[QStringLiteral("detection")].isObject()) {
        const QJsonObject det = root[QStringLiteral("detection")].toObject();
        if (det[QStringLiteral("enableConsecutiveFailureRule")].isBool()) {
            parsed.enableConsecutiveFailureRule = det[QStringLiteral("enableConsecutiveFailureRule")].toBool();
        }
        if (det[QStringLiteral("consecutiveFailureThreshold")].isDouble()) {
            parsed.consecutiveFailureThreshold = det[QStringLiteral("consecutiveFailureThreshold")].toInt();
        }
        if (det[QStringLiteral("enableWindowFailureRule")].isBool()) {
            parsed.enableWindowFailureRule = det[QStringLiteral("enableWindowFailureRule")].toBool();
        }
        if (det[QStringLiteral("windowFailureThreshold")].isDouble()) {
            parsed.windowFailureThreshold = det[QStringLiteral("windowFailureThreshold")].toInt();
        }
        if (det[QStringLiteral("failureWindowHours")].isDouble()) {
            parsed.failureWindowHours = det[QStringLiteral("failureWindowHours")].toInt();
        }
        if (det[QStringLiteral("enableUnusualHoursRule")].isBool()) {
            parsed.enableUnusualHoursRule = det[QStringLiteral("enableUnusualHoursRule")].toBool();
        }
        if (det[QStringLiteral("unusualStartTime")].isString()) {
            parsed.unusualStartTime = QTime::fromString(
                det[QStringLiteral("unusualStartTime")].toString(), QStringLiteral("HH:mm"));
        }
        if (det[QStringLiteral("unusualEndTime")].isString()) {
            parsed.unusualEndTime = QTime::fromString(
                det[QStringLiteral("unusualEndTime")].toString(), QStringLiteral("HH:mm"));
        }
        if (det[QStringLiteral("enableSuccessAfterFailuresRule")].isBool()) {
            parsed.enableSuccessAfterFailuresRule = det[QStringLiteral("enableSuccessAfterFailuresRule")].toBool();
        }
        if (det[QStringLiteral("successAfterFailuresThreshold")].isDouble()) {
            parsed.successAfterFailuresThreshold = det[QStringLiteral("successAfterFailuresThreshold")].toInt();
        }
        if (det[QStringLiteral("enableUnknownUsernameRule")].isBool()) {
            parsed.enableUnknownUsernameRule = det[QStringLiteral("enableUnknownUsernameRule")].toBool();
        }
    }

    // Appearance
    if (root.contains(QStringLiteral("appearance")) && root[QStringLiteral("appearance")].isObject()) {
        const QJsonObject app = root[QStringLiteral("appearance")].toObject();
        if (app[QStringLiteral("fontSizePt")].isDouble()) {
            parsed.fontSizePt = app[QStringLiteral("fontSizePt")].toInt();
        }
    }

    QString validationErr;
    if (!validate(parsed, &validationErr)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Invalid settings in configuration file (%1). Using default values.")
                                .arg(validationErr);
        }
        return false;
    }

    m_settings = parsed;
    return true;
}

bool SettingsManager::saveSettings(const AppSettings& newSettings, QString* errorMessage) {
    if (!validate(newSettings, errorMessage)) {
        return false;
    }

    const QFileInfo info(m_filePath);
    QDir parentDir = info.dir();
    if (!parentDir.exists() && !parentDir.mkpath(QStringLiteral("."))) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Could not create settings directory: %1")
                                .arg(parentDir.absolutePath());
        }
        return false;
    }

    QJsonObject gen;
    gen[QStringLiteral("dateFormat")] = newSettings.dateFormat;
    gen[QStringLiteral("use24HourTime")] = newSettings.use24HourTime;
    gen[QStringLiteral("dashboardRefreshSeconds")] = newSettings.dashboardRefreshSeconds;

    QJsonObject det;
    det[QStringLiteral("enableConsecutiveFailureRule")] = newSettings.enableConsecutiveFailureRule;
    det[QStringLiteral("consecutiveFailureThreshold")] = newSettings.consecutiveFailureThreshold;
    det[QStringLiteral("enableWindowFailureRule")] = newSettings.enableWindowFailureRule;
    det[QStringLiteral("windowFailureThreshold")] = newSettings.windowFailureThreshold;
    det[QStringLiteral("failureWindowHours")] = newSettings.failureWindowHours;
    det[QStringLiteral("enableUnusualHoursRule")] = newSettings.enableUnusualHoursRule;
    det[QStringLiteral("unusualStartTime")] = newSettings.unusualStartTime.toString(QStringLiteral("HH:mm"));
    det[QStringLiteral("unusualEndTime")] = newSettings.unusualEndTime.toString(QStringLiteral("HH:mm"));
    det[QStringLiteral("enableSuccessAfterFailuresRule")] = newSettings.enableSuccessAfterFailuresRule;
    det[QStringLiteral("successAfterFailuresThreshold")] = newSettings.successAfterFailuresThreshold;
    det[QStringLiteral("enableUnknownUsernameRule")] = newSettings.enableUnknownUsernameRule;

    QJsonObject app;
    app[QStringLiteral("fontSizePt")] = newSettings.fontSizePt;

    QJsonObject root;
    root[QStringLiteral("general")] = gen;
    root[QStringLiteral("detection")] = det;
    root[QStringLiteral("appearance")] = app;

    // Atomic write using QSaveFile (writes to temp file, replaces original on commit)
    QSaveFile file(m_filePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to save settings: %1").arg(file.errorString());
        }
        return false;
    }

    const QByteArray jsonBytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    if (file.write(jsonBytes) != jsonBytes.size() || !file.commit()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Failed to commit settings file: %1").arg(file.errorString());
        }
        return false;
    }

    m_settings = newSettings;
    return true;
}

bool SettingsManager::resetToDefaults(QString* errorMessage) {
    return saveSettings(AppSettings::defaults(), errorMessage);
}

const AppSettings& SettingsManager::settings() const {
    return m_settings;
}

QString SettingsManager::filePath() const {
    return m_filePath;
}

QString SettingsManager::dataDirectoryPath() const {
    return QFileInfo(m_filePath).dir().absolutePath();
}

bool SettingsManager::backupData(const QString& destinationFolder,
                                 QString* createdBackupPath,
                                 QString* errorMessage) const {
    if (destinationFolder.trimmed().isEmpty() || !QDir(destinationFolder).exists()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Please select a valid destination folder.");
        }
        return false;
    }

    const QString folderName = QStringLiteral("CyberShield_Backup_%1")
                                   .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmmss")));
    QDir destDir(destinationFolder);
    if (!destDir.mkpath(folderName)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to create backup folder inside %1.").arg(destinationFolder);
        }
        return false;
    }

    const QString backupDirPath = destDir.filePath(folderName);
    const QDir sourceDir(dataDirectoryPath());
    int copiedCount = 0;

    for (const QString& fileName : kBackupFileNames) {
        const QString srcPath = sourceDir.filePath(fileName);
        if (!QFileInfo::exists(srcPath)) {
            continue;
        }
        const QString dstPath = QDir(backupDirPath).filePath(fileName);
        if (!copyFileSafely(srcPath, dstPath, errorMessage)) {
            return false;
        }
        ++copiedCount;
    }

    if (copiedCount == 0) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("No CyberShield data files were found in %1 to back up.")
                                .arg(sourceDir.absolutePath());
        }
        return false;
    }

    if (createdBackupPath) {
        *createdBackupPath = backupDirPath;
    }
    return true;
}

bool SettingsManager::restoreBackup(const QString& backupFolder,
                                    QString* errorMessage) const {
    const QDir srcDir(backupFolder);
    if (backupFolder.trimmed().isEmpty() || !srcDir.exists()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Selected backup folder does not exist.");
        }
        return false;
    }

    // Validate backup folder contains at least one recognized CyberShield file
    QStringList presentFiles;
    for (const QString& fileName : kBackupFileNames) {
        if (QFileInfo::exists(srcDir.filePath(fileName))) {
            presentFiles.append(fileName);
        }
    }

    if (presentFiles.isEmpty()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral(
                "The selected folder does not contain valid CyberShield backup files "
                "(users.txt, logins.txt, findings.txt, or settings.json).");
        }
        return false;
    }

    // Validate settings.json inside the backup before replacing anything
    if (presentFiles.contains(QStringLiteral("settings.json"))) {
        SettingsManager validator(srcDir.filePath(QStringLiteral("settings.json")));
        QString settingsErr;
        if (!validator.loadSettings(&settingsErr)) {
            if (errorMessage) {
                *errorMessage = QStringLiteral("Backup settings.json is invalid: %1").arg(settingsErr);
            }
            return false;
        }
    }

    QDir targetDir(dataDirectoryPath());
    if (!targetDir.exists() && !targetDir.mkpath(QStringLiteral("."))) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to access target data directory.");
        }
        return false;
    }

    for (const QString& fileName : presentFiles) {
        if (!copyFileSafely(srcDir.filePath(fileName), targetDir.filePath(fileName), errorMessage)) {
            return false;
        }
    }

    return true;
}

} // namespace CyberShield

#ifndef SETTINGSMANAGER_H
#define SETTINGSMANAGER_H

#include "Models/AppSettings.h"

#include <QString>

namespace CyberShield {

/**
 * @brief Loads, validates, persists (data/settings.json via Qt JSON + QSaveFile),
 *        and manages backup/restore of CyberShield local data files.
 */
class SettingsManager {
public:
    explicit SettingsManager(const QString& settingsFilePath = QString());

    /**
     * @brief Loads settings from JSON. Uses defaults if missing; falls back to
     *        defaults without overwriting if corrupted.
     */
    bool loadSettings(QString* errorMessage = nullptr);

    /**
     * @brief Validates and atomically writes settings to data/settings.json.
     */
    bool saveSettings(const AppSettings& newSettings, QString* errorMessage = nullptr);

    /**
     * @brief Restores default settings and persists them to disk.
     */
    bool resetToDefaults(QString* errorMessage = nullptr);

    const AppSettings& settings() const;
    QString filePath() const;
    QString dataDirectoryPath() const;

    static bool validate(const AppSettings& settings, QString* errorMessage = nullptr);

    /**
     * @brief Copies local CyberShield data files into a timestamped subfolder inside
     *        destinationFolder while preserving original files.
     */
    bool backupData(const QString& destinationFolder,
                    QString* createdBackupPath = nullptr,
                    QString* errorMessage = nullptr) const;

    /**
     * @brief Validates a backup folder and restores recognized CyberShield data files
     *        into the active data directory.
     */
    bool restoreBackup(const QString& backupFolder,
                       QString* errorMessage = nullptr) const;

private:
    QString resolveDefaultFilePath() const;

    QString m_filePath;
    AppSettings m_settings;
};

} // namespace CyberShield

#endif // SETTINGSMANAGER_H

#ifndef SETTINGSPAGE_H
#define SETTINGSPAGE_H

#include "Core/AuthManager.h"
#include "Managers/SettingsManager.h"

#include <QWidget>
#include <memory>

class QCheckBox;
class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QSpinBox;
class QTimeEdit;

namespace CyberShield {

/**
 * @brief Full Settings & Configuration page covering General, Detection Rules,
 *        Administrator Security, Data & Storage (Backup/Restore), Appearance,
 *        and About CyberShield.
 */
class SettingsPage : public QWidget {
    Q_OBJECT

public:
    explicit SettingsPage(SettingsManager* externalSettingsManager = nullptr,
                          AuthManager* externalAuthManager = nullptr,
                          QWidget* parent = nullptr);
    ~SettingsPage() override = default;

public slots:
    void reloadFromDisk();

signals:
    void settingsChanged(const AppSettings& settings);
    void dataRestored();

private slots:
    void handleSaveSettings();
    void handleCancelChanges();
    void handleResetToDefaults();
    void handleChangePassword();
    void handleBackupData();
    void handleRestoreBackup();

private:
    void setupUi();
    QFrame* createGeneralCard(QWidget* parent);
    QFrame* createDetectionRulesCard(QWidget* parent);
    QFrame* createSecurityCard(QWidget* parent);
    QFrame* createStorageCard(QWidget* parent);
    QFrame* createAppearanceCard(QWidget* parent);
    QFrame* createAboutCard(QWidget* parent);

    void populateFormFromSettings(const AppSettings& s);
    AppSettings collectSettingsFromForm() const;
    void refreshStorageSummary();

    std::unique_ptr<SettingsManager> m_ownedSettingsManager;
    std::unique_ptr<AuthManager> m_ownedAuthManager;
    SettingsManager* m_settingsManager = nullptr;
    AuthManager* m_authManager = nullptr;

    // General controls
    QComboBox* m_dateFormatCombo = nullptr;
    QComboBox* m_timeFormatCombo = nullptr;
    QComboBox* m_refreshIntervalCombo = nullptr;

    // Detection rule controls
    QCheckBox* m_consecEnabled = nullptr;
    QSpinBox* m_consecThreshold = nullptr;
    QCheckBox* m_windowEnabled = nullptr;
    QSpinBox* m_windowThreshold = nullptr;
    QSpinBox* m_windowHours = nullptr;
    QCheckBox* m_unusualHoursEnabled = nullptr;
    QTimeEdit* m_unusualStartTime = nullptr;
    QTimeEdit* m_unusualEndTime = nullptr;
    QCheckBox* m_successAfterEnabled = nullptr;
    QSpinBox* m_successAfterThreshold = nullptr;
    QCheckBox* m_unknownUserEnabled = nullptr;

    // Security controls
    QLineEdit* m_currentPasswordEdit = nullptr;
    QLineEdit* m_newPasswordEdit = nullptr;
    QLineEdit* m_confirmPasswordEdit = nullptr;

    // Storage info labels
    QLabel* m_dataDirLabel = nullptr;
    QLabel* m_userCountLabel = nullptr;
    QLabel* m_loginCountLabel = nullptr;
    QLabel* m_findingsCountLabel = nullptr;
    QLabel* m_storageStatusBadge = nullptr;

    // Appearance controls
    QComboBox* m_fontSizeCombo = nullptr;
};

} // namespace CyberShield

#endif // SETTINGSPAGE_H

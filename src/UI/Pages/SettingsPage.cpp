#include "UI/Pages/SettingsPage.h"

#include "Core/AuthManager.h"
#include "Managers/DetectionManager.h"
#include "Managers/LogManager.h"
#include "Managers/UserManager.h"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFont>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QStyle>
#include <QTimeEdit>
#include <QVBoxLayout>

namespace CyberShield {

SettingsPage::SettingsPage(SettingsManager* externalSettingsManager,
                           AuthManager* externalAuthManager,
                           QWidget* parent)
    : QWidget(parent) {
    if (externalSettingsManager) {
        m_settingsManager = externalSettingsManager;
    } else {
        m_ownedSettingsManager = std::make_unique<SettingsManager>();
        m_settingsManager = m_ownedSettingsManager.get();
    }

    if (externalAuthManager) {
        m_authManager = externalAuthManager;
    } else {
        m_ownedAuthManager = std::make_unique<AuthManager>();
        m_authManager = m_ownedAuthManager.get();
    }

    setupUi();
    reloadFromDisk();
}

void SettingsPage::setupUi() {
    auto* outerLayout = new QVBoxLayout(this);
    outerLayout->setContentsMargins(0, 0, 0, 0);

    auto* scrollArea = new QScrollArea(this);
    scrollArea->setWidgetResizable(true);
    scrollArea->setFrameShape(QFrame::NoFrame);

    auto* content = new QWidget(scrollArea);
    auto* mainLayout = new QVBoxLayout(content);
    mainLayout->setContentsMargins(28, 24, 28, 28);
    mainLayout->setSpacing(20);

    // ----- Header Row -----
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(10);

    auto* headingGroup = new QVBoxLayout();
    headingGroup->setSpacing(4);

    auto* heading = new QLabel(QStringLiteral("Settings"), content);
    heading->setObjectName(QStringLiteral("pageHeading"));
    headingGroup->addWidget(heading);

    auto* subtitle = new QLabel(
        QStringLiteral("Configure detection rules, general preferences, administrator security, and local backups."),
        content);
    subtitle->setObjectName(QStringLiteral("pageSubtitle"));
    headingGroup->addWidget(subtitle);

    headerRow->addLayout(headingGroup, 1);

    auto* resetBtn = new QPushButton(QStringLiteral("Reset to Defaults"), content);
    resetBtn->setObjectName(QStringLiteral("resetSettingsButton"));
    resetBtn->setProperty("variant", QStringLiteral("secondary"));
    resetBtn->setCursor(Qt::PointingHandCursor);
    connect(resetBtn, &QPushButton::clicked, this, &SettingsPage::handleResetToDefaults);
    headerRow->addWidget(resetBtn, 0, Qt::AlignVCenter);

    auto* cancelBtn = new QPushButton(QStringLiteral("Cancel"), content);
    cancelBtn->setObjectName(QStringLiteral("cancelSettingsButton"));
    cancelBtn->setProperty("variant", QStringLiteral("secondary"));
    cancelBtn->setCursor(Qt::PointingHandCursor);
    connect(cancelBtn, &QPushButton::clicked, this, &SettingsPage::handleCancelChanges);
    headerRow->addWidget(cancelBtn, 0, Qt::AlignVCenter);

    auto* saveBtn = new QPushButton(QStringLiteral("Save Settings"), content);
    saveBtn->setObjectName(QStringLiteral("saveSettingsButton"));
    saveBtn->setCursor(Qt::PointingHandCursor);
    connect(saveBtn, &QPushButton::clicked, this, &SettingsPage::handleSaveSettings);
    headerRow->addWidget(saveBtn, 0, Qt::AlignVCenter);

    mainLayout->addLayout(headerRow);

    // ----- Six Settings Sections -----
    mainLayout->addWidget(createGeneralCard(content));
    mainLayout->addWidget(createDetectionRulesCard(content));
    mainLayout->addWidget(createSecurityCard(content));
    mainLayout->addWidget(createStorageCard(content));
    mainLayout->addWidget(createAppearanceCard(content));
    mainLayout->addWidget(createAboutCard(content));
    mainLayout->addStretch(1);

    scrollArea->setWidget(content);
    outerLayout->addWidget(scrollArea);
}

QFrame* SettingsPage::createGeneralCard(QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setProperty("card", true);
    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(22, 18, 22, 18);
    layout->setSpacing(12);

    auto* title = new QLabel(QStringLiteral("General Settings"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    layout->addWidget(title);

    auto* form = new QFormLayout();
    form->setHorizontalSpacing(24);
    form->setVerticalSpacing(12);

    auto* appNameLbl = new QLabel(QStringLiteral("CyberShield"), card);
    appNameLbl->setObjectName(QStringLiteral("profileName"));
    form->addRow(QStringLiteral("Application Name:"), appNameLbl);

    m_dateFormatCombo = new QComboBox(card);
    m_dateFormatCombo->setObjectName(QStringLiteral("settingsDateFormatCombo"));
    m_dateFormatCombo->addItems({
        QStringLiteral("yyyy-MM-dd"),
        QStringLiteral("dd/MM/yyyy"),
        QStringLiteral("MM/dd/yyyy")
    });
    m_dateFormatCombo->setMaximumWidth(220);
    form->addRow(QStringLiteral("Date Format:"), m_dateFormatCombo);

    m_timeFormatCombo = new QComboBox(card);
    m_timeFormatCombo->setObjectName(QStringLiteral("settingsTimeFormatCombo"));
    m_timeFormatCombo->addItems({
        QStringLiteral("12-hour (hh:mm AP)"),
        QStringLiteral("24-hour (HH:mm)")
    });
    m_timeFormatCombo->setMaximumWidth(220);
    form->addRow(QStringLiteral("Time Format:"), m_timeFormatCombo);

    m_refreshIntervalCombo = new QComboBox(card);
    m_refreshIntervalCombo->setObjectName(QStringLiteral("settingsRefreshCombo"));
    m_refreshIntervalCombo->addItem(QStringLiteral("Manual Refresh Only"), 0);
    m_refreshIntervalCombo->addItem(QStringLiteral("Every 30 seconds"), 30);
    m_refreshIntervalCombo->addItem(QStringLiteral("Every 60 seconds"), 60);
    m_refreshIntervalCombo->addItem(QStringLiteral("Every 5 minutes"), 300);
    m_refreshIntervalCombo->setMaximumWidth(220);
    form->addRow(QStringLiteral("Dashboard Refresh:"), m_refreshIntervalCombo);

    layout->addLayout(form);
    return card;
}

QFrame* SettingsPage::createDetectionRulesCard(QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setProperty("card", true);
    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(22, 18, 22, 18);
    layout->setSpacing(14);

    auto* title = new QLabel(QStringLiteral("Detection Rules Configuration"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    layout->addWidget(title);

    auto* desc = new QLabel(
        QStringLiteral("Changes apply to all future security scans without modifying historical findings."),
        card);
    desc->setObjectName(QStringLiteral("mutedText"));
    layout->addWidget(desc);

    auto* form = new QFormLayout();
    form->setHorizontalSpacing(24);
    form->setVerticalSpacing(14);

    // Rule 1: Consecutive failed logins
    auto* r1Row = new QHBoxLayout();
    m_consecEnabled = new QCheckBox(QStringLiteral("Enable"), card);
    m_consecEnabled->setObjectName(QStringLiteral("settingsConsecEnabled"));
    m_consecThreshold = new QSpinBox(card);
    m_consecThreshold->setObjectName(QStringLiteral("settingsConsecThreshold"));
    m_consecThreshold->setRange(1, 100);
    m_consecThreshold->setSuffix(QStringLiteral(" consecutive failures"));
    connect(m_consecEnabled, &QCheckBox::toggled, m_consecThreshold, &QSpinBox::setEnabled);
    r1Row->addWidget(m_consecEnabled);
    r1Row->addWidget(m_consecThreshold);
    r1Row->addStretch(1);
    form->addRow(QStringLiteral("Rule 1 — Consecutive Failures (Medium):"), r1Row);

    // Rule 2: Failed attempts risk threshold + window hours
    auto* r2Row = new QHBoxLayout();
    m_windowEnabled = new QCheckBox(QStringLiteral("Enable"), card);
    m_windowEnabled->setObjectName(QStringLiteral("settingsWindowEnabled"));
    m_windowThreshold = new QSpinBox(card);
    m_windowThreshold->setObjectName(QStringLiteral("settingsWindowThreshold"));
    m_windowThreshold->setRange(1, 500);
    m_windowThreshold->setSuffix(QStringLiteral(" failures"));
    m_windowHours = new QSpinBox(card);
    m_windowHours->setObjectName(QStringLiteral("settingsWindowHours"));
    m_windowHours->setRange(1, 720);
    m_windowHours->setPrefix(QStringLiteral("within "));
    m_windowHours->setSuffix(QStringLiteral(" hrs"));
    connect(m_windowEnabled, &QCheckBox::toggled, this, [this](bool on) {
        m_windowThreshold->setEnabled(on);
        m_windowHours->setEnabled(on);
    });
    r2Row->addWidget(m_windowEnabled);
    r2Row->addWidget(m_windowThreshold);
    r2Row->addWidget(m_windowHours);
    r2Row->addStretch(1);
    form->addRow(QStringLiteral("Rule 2 — Failed Attempts Window (High):"), r2Row);

    // Rule 3: Unusual login hours
    auto* r3Row = new QHBoxLayout();
    m_unusualHoursEnabled = new QCheckBox(QStringLiteral("Enable"), card);
    m_unusualHoursEnabled->setObjectName(QStringLiteral("settingsUnusualEnabled"));
    m_unusualStartTime = new QTimeEdit(card);
    m_unusualStartTime->setObjectName(QStringLiteral("settingsUnusualStart"));
    m_unusualStartTime->setDisplayFormat(QStringLiteral("hh:mm AP"));
    auto* toLbl = new QLabel(QStringLiteral("to"), card);
    toLbl->setObjectName(QStringLiteral("mutedText"));
    m_unusualEndTime = new QTimeEdit(card);
    m_unusualEndTime->setObjectName(QStringLiteral("settingsUnusualEnd"));
    m_unusualEndTime->setDisplayFormat(QStringLiteral("hh:mm AP"));
    connect(m_unusualHoursEnabled, &QCheckBox::toggled, this, [this](bool on) {
        m_unusualStartTime->setEnabled(on);
        m_unusualEndTime->setEnabled(on);
    });
    r3Row->addWidget(m_unusualHoursEnabled);
    r3Row->addWidget(m_unusualStartTime);
    r3Row->addWidget(toLbl);
    r3Row->addWidget(m_unusualEndTime);
    r3Row->addStretch(1);
    form->addRow(QStringLiteral("Rule 3 — Unusual Login Hours (Medium):"), r3Row);

    // Rule 4: Successful login after consecutive failures
    auto* r4Row = new QHBoxLayout();
    m_successAfterEnabled = new QCheckBox(QStringLiteral("Enable"), card);
    m_successAfterEnabled->setObjectName(QStringLiteral("settingsSuccessAfterEnabled"));
    m_successAfterThreshold = new QSpinBox(card);
    m_successAfterThreshold->setObjectName(QStringLiteral("settingsSuccessAfterThreshold"));
    m_successAfterThreshold->setRange(1, 100);
    m_successAfterThreshold->setSuffix(QStringLiteral(" prior failures"));
    connect(m_successAfterEnabled, &QCheckBox::toggled, m_successAfterThreshold, &QSpinBox::setEnabled);
    r4Row->addWidget(m_successAfterEnabled);
    r4Row->addWidget(m_successAfterThreshold);
    r4Row->addStretch(1);
    form->addRow(QStringLiteral("Rule 4 — Success After Failures (High):"), r4Row);

    // Rule 5: Unknown username detection
    m_unknownUserEnabled = new QCheckBox(
        QStringLiteral("Flag login attempts whose username is not registered in User Management"),
        card);
    m_unknownUserEnabled->setObjectName(QStringLiteral("settingsUnknownUserEnabled"));
    form->addRow(QStringLiteral("Rule 5 — Unknown Username (High):"), m_unknownUserEnabled);

    layout->addLayout(form);
    return card;
}

QFrame* SettingsPage::createSecurityCard(QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setProperty("card", true);
    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(22, 18, 22, 18);
    layout->setSpacing(12);

    auto* title = new QLabel(QStringLiteral("Security & Administrator Settings"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    layout->addWidget(title);

    auto* note = new QLabel(
        QStringLiteral("Updates the local demonstration credentials in data/admin_config.txt. "
                       "Note: Local plain-text storage is for student project demonstration only."),
        card);
    note->setObjectName(QStringLiteral("mutedText"));
    note->setWordWrap(true);
    layout->addWidget(note);

    auto* form = new QFormLayout();
    form->setHorizontalSpacing(24);
    form->setVerticalSpacing(10);

    m_currentPasswordEdit = new QLineEdit(card);
    m_currentPasswordEdit->setObjectName(QStringLiteral("settingsCurrentPassword"));
    m_currentPasswordEdit->setEchoMode(QLineEdit::Password);
    m_currentPasswordEdit->setPlaceholderText(QStringLiteral("Enter current password"));
    m_currentPasswordEdit->setMaximumWidth(300);
    form->addRow(QStringLiteral("Current Password:"), m_currentPasswordEdit);

    m_newPasswordEdit = new QLineEdit(card);
    m_newPasswordEdit->setObjectName(QStringLiteral("settingsNewPassword"));
    m_newPasswordEdit->setEchoMode(QLineEdit::Password);
    m_newPasswordEdit->setPlaceholderText(QStringLiteral("Minimum 6 characters"));
    m_newPasswordEdit->setMaximumWidth(300);
    form->addRow(QStringLiteral("New Password:"), m_newPasswordEdit);

    m_confirmPasswordEdit = new QLineEdit(card);
    m_confirmPasswordEdit->setObjectName(QStringLiteral("settingsConfirmPassword"));
    m_confirmPasswordEdit->setEchoMode(QLineEdit::Password);
    m_confirmPasswordEdit->setPlaceholderText(QStringLiteral("Re-enter new password"));
    m_confirmPasswordEdit->setMaximumWidth(300);
    form->addRow(QStringLiteral("Confirm New Password:"), m_confirmPasswordEdit);

    layout->addLayout(form);

    auto* btnRow = new QHBoxLayout();
    auto* changePassBtn = new QPushButton(QStringLiteral("Update Password"), card);
    changePassBtn->setObjectName(QStringLiteral("updatePasswordButton"));
    changePassBtn->setProperty("variant", QStringLiteral("secondary"));
    changePassBtn->setCursor(Qt::PointingHandCursor);
    connect(changePassBtn, &QPushButton::clicked, this, &SettingsPage::handleChangePassword);
    btnRow->addWidget(changePassBtn);
    btnRow->addStretch(1);
    layout->addLayout(btnRow);

    return card;
}

QFrame* SettingsPage::createStorageCard(QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setProperty("card", true);
    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(22, 18, 22, 18);
    layout->setSpacing(12);

    auto* headerRow = new QHBoxLayout();
    auto* title = new QLabel(QStringLiteral("Data & Storage"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    headerRow->addWidget(title);
    headerRow->addStretch(1);

    m_storageStatusBadge = new QLabel(QStringLiteral("Ready"), card);
    m_storageStatusBadge->setProperty("badge", QStringLiteral("success"));
    headerRow->addWidget(m_storageStatusBadge);
    layout->addLayout(headerRow);

    auto* form = new QFormLayout();
    form->setHorizontalSpacing(24);
    form->setVerticalSpacing(8);

    m_dataDirLabel = new QLabel(card);
    m_dataDirLabel->setObjectName(QStringLiteral("mutedText"));
    m_dataDirLabel->setWordWrap(true);
    form->addRow(QStringLiteral("Data Directory:"), m_dataDirLabel);

    m_userCountLabel = new QLabel(QStringLiteral("0"), card);
    m_userCountLabel->setObjectName(QStringLiteral("profileName"));
    form->addRow(QStringLiteral("Registered Users:"), m_userCountLabel);

    m_loginCountLabel = new QLabel(QStringLiteral("0"), card);
    m_loginCountLabel->setObjectName(QStringLiteral("profileName"));
    form->addRow(QStringLiteral("Login Records:"), m_loginCountLabel);

    m_findingsCountLabel = new QLabel(QStringLiteral("0"), card);
    m_findingsCountLabel->setObjectName(QStringLiteral("profileName"));
    form->addRow(QStringLiteral("Security Findings:"), m_findingsCountLabel);

    layout->addLayout(form);

    auto* actionsRow = new QHBoxLayout();
    actionsRow->setSpacing(10);

    auto* backupBtn = new QPushButton(QStringLiteral("Backup Data"), card);
    backupBtn->setObjectName(QStringLiteral("backupDataButton"));
    backupBtn->setProperty("variant", QStringLiteral("secondary"));
    backupBtn->setCursor(Qt::PointingHandCursor);
    connect(backupBtn, &QPushButton::clicked, this, &SettingsPage::handleBackupData);
    actionsRow->addWidget(backupBtn);

    auto* restoreBtn = new QPushButton(QStringLiteral("Restore Backup"), card);
    restoreBtn->setObjectName(QStringLiteral("restoreBackupButton"));
    restoreBtn->setProperty("variant", QStringLiteral("secondary"));
    restoreBtn->setCursor(Qt::PointingHandCursor);
    connect(restoreBtn, &QPushButton::clicked, this, &SettingsPage::handleRestoreBackup);
    actionsRow->addWidget(restoreBtn);

    actionsRow->addStretch(1);
    layout->addLayout(actionsRow);

    return card;
}

QFrame* SettingsPage::createAppearanceCard(QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setProperty("card", true);
    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(22, 18, 22, 18);
    layout->setSpacing(12);

    auto* title = new QLabel(QStringLiteral("Appearance"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    layout->addWidget(title);

    auto* form = new QFormLayout();
    form->setHorizontalSpacing(24);
    form->setVerticalSpacing(10);

    auto* themeLbl = new QLabel(QStringLiteral("Dark Navy Cybersecurity Theme (Default)"), card);
    themeLbl->setObjectName(QStringLiteral("mutedText"));
    form->addRow(QStringLiteral("Theme:"), themeLbl);

    m_fontSizeCombo = new QComboBox(card);
    m_fontSizeCombo->setObjectName(QStringLiteral("settingsFontSizeCombo"));
    m_fontSizeCombo->addItem(QStringLiteral("Small (9 pt)"), 9);
    m_fontSizeCombo->addItem(QStringLiteral("Default (10 pt)"), 10);
    m_fontSizeCombo->addItem(QStringLiteral("Medium (11 pt)"), 11);
    m_fontSizeCombo->addItem(QStringLiteral("Large (12 pt)"), 12);
    m_fontSizeCombo->setMaximumWidth(220);
    form->addRow(QStringLiteral("Application Font Size:"), m_fontSizeCombo);

    layout->addLayout(form);
    return card;
}

QFrame* SettingsPage::createAboutCard(QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setProperty("card", true);
    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(22, 18, 22, 18);
    layout->setSpacing(10);

    auto* title = new QLabel(QStringLiteral("About CyberShield"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    layout->addWidget(title);

    auto* form = new QFormLayout();
    form->setHorizontalSpacing(24);
    form->setVerticalSpacing(8);

    auto addInfo = [&](const QString& label, const QString& text) {
        auto* lbl = new QLabel(text, card);
        lbl->setObjectName(QStringLiteral("mutedText"));
        lbl->setWordWrap(true);
        form->addRow(label, lbl);
    };

    addInfo(QStringLiteral("Application:"), QStringLiteral("CyberShield \u2014 Suspicious Login Detection System"));
    addInfo(QStringLiteral("Version:"), QStringLiteral("1.0.0"));
    addInfo(QStringLiteral("Technology:"), QStringLiteral("C++17, Qt 6 Widgets, CMake, Local Storage"));
    addInfo(QStringLiteral("Purpose:"),
            QStringLiteral("Detect suspicious authentication activity using transparent, "
                           "configurable rule-based detection."));

    layout->addLayout(form);
    return card;
}

void SettingsPage::reloadFromDisk() {
    if (m_settingsManager) {
        m_settingsManager->loadSettings();
        populateFormFromSettings(m_settingsManager->settings());
    }
    refreshStorageSummary();
}

void SettingsPage::populateFormFromSettings(const AppSettings& s) {
    const int dateIdx = m_dateFormatCombo->findText(s.dateFormat);
    m_dateFormatCombo->setCurrentIndex(dateIdx >= 0 ? dateIdx : 0);
    m_timeFormatCombo->setCurrentIndex(s.use24HourTime ? 1 : 0);

    const int refreshIdx = m_refreshIntervalCombo->findData(s.dashboardRefreshSeconds);
    m_refreshIntervalCombo->setCurrentIndex(refreshIdx >= 0 ? refreshIdx : 1);

    m_consecEnabled->setChecked(s.enableConsecutiveFailureRule);
    m_consecThreshold->setValue(s.consecutiveFailureThreshold);
    m_consecThreshold->setEnabled(s.enableConsecutiveFailureRule);

    m_windowEnabled->setChecked(s.enableWindowFailureRule);
    m_windowThreshold->setValue(s.windowFailureThreshold);
    m_windowHours->setValue(s.failureWindowHours);
    m_windowThreshold->setEnabled(s.enableWindowFailureRule);
    m_windowHours->setEnabled(s.enableWindowFailureRule);

    m_unusualHoursEnabled->setChecked(s.enableUnusualHoursRule);
    m_unusualStartTime->setTime(s.unusualStartTime);
    m_unusualEndTime->setTime(s.unusualEndTime);
    m_unusualStartTime->setEnabled(s.enableUnusualHoursRule);
    m_unusualEndTime->setEnabled(s.enableUnusualHoursRule);

    m_successAfterEnabled->setChecked(s.enableSuccessAfterFailuresRule);
    m_successAfterThreshold->setValue(s.successAfterFailuresThreshold);
    m_successAfterThreshold->setEnabled(s.enableSuccessAfterFailuresRule);

    m_unknownUserEnabled->setChecked(s.enableUnknownUsernameRule);

    const int fontIdx = m_fontSizeCombo->findData(s.fontSizePt);
    m_fontSizeCombo->setCurrentIndex(fontIdx >= 0 ? fontIdx : 1);
}

AppSettings SettingsPage::collectSettingsFromForm() const {
    AppSettings s;
    s.dateFormat = m_dateFormatCombo->currentText();
    s.use24HourTime = (m_timeFormatCombo->currentIndex() == 1);
    s.dashboardRefreshSeconds = m_refreshIntervalCombo->currentData().toInt();

    s.enableConsecutiveFailureRule = m_consecEnabled->isChecked();
    s.consecutiveFailureThreshold = m_consecThreshold->value();

    s.enableWindowFailureRule = m_windowEnabled->isChecked();
    s.windowFailureThreshold = m_windowThreshold->value();
    s.failureWindowHours = m_windowHours->value();

    s.enableUnusualHoursRule = m_unusualHoursEnabled->isChecked();
    s.unusualStartTime = m_unusualStartTime->time();
    s.unusualEndTime = m_unusualEndTime->time();

    s.enableSuccessAfterFailuresRule = m_successAfterEnabled->isChecked();
    s.successAfterFailuresThreshold = m_successAfterThreshold->value();

    s.enableUnknownUsernameRule = m_unknownUserEnabled->isChecked();
    s.fontSizePt = m_fontSizeCombo->currentData().toInt();
    return s;
}

void SettingsPage::refreshStorageSummary() {
    if (!m_settingsManager) {
        return;
    }

    const QString dataDir = m_settingsManager->dataDirectoryPath();
    m_dataDirLabel->setText(QDir::toNativeSeparators(dataDir));

    UserManager userMgr(QDir(dataDir).filePath(QStringLiteral("users.txt")));
    userMgr.loadUsers();
    LogManager logMgr(QDir(dataDir).filePath(QStringLiteral("logins.txt")));
    logMgr.loadRecords();
    DetectionManager detMgr(QDir(dataDir).filePath(QStringLiteral("findings.txt")));
    detMgr.loadFindings();

    m_userCountLabel->setText(QString::number(userMgr.allUsers().size()));
    m_loginCountLabel->setText(QString::number(logMgr.allRecords().size()));
    m_findingsCountLabel->setText(QString::number(detMgr.allFindings().size()));

    const bool dirExists = QDir(dataDir).exists();
    m_storageStatusBadge->setText(dirExists ? QStringLiteral("Healthy") : QStringLiteral("Missing"));
    m_storageStatusBadge->setProperty("badge", dirExists ? QStringLiteral("success")
                                                         : QStringLiteral("warning"));
    m_storageStatusBadge->style()->unpolish(m_storageStatusBadge);
    m_storageStatusBadge->style()->polish(m_storageStatusBadge);
}

void SettingsPage::handleSaveSettings() {
    if (!m_settingsManager) {
        return;
    }

    const AppSettings candidate = collectSettingsFromForm();
    QString err;
    if (!m_settingsManager->saveSettings(candidate, &err)) {
        QMessageBox::warning(this, QStringLiteral("Invalid Settings"), err);
        return;
    }

    // Apply font size immediately across the application
    if (qApp) {
        QFont f = qApp->font();
        f.setPointSize(candidate.fontSizePt);
        qApp->setFont(f);
    }

    emit settingsChanged(candidate);
    QMessageBox::information(
        this,
        QStringLiteral("Settings Saved"),
        QStringLiteral("Configuration saved successfully to data/settings.json.\n"
                       "Updated detection rules will take effect on the next Security Scan."));
}

void SettingsPage::handleCancelChanges() {
    if (!m_settingsManager) {
        return;
    }
    populateFormFromSettings(m_settingsManager->settings());
}

void SettingsPage::handleResetToDefaults() {
    if (!m_settingsManager) {
        return;
    }

    const auto reply = QMessageBox::question(
        this,
        QStringLiteral("Reset Settings to Defaults"),
        QStringLiteral("Restore all general, detection-rule, and appearance settings to their default values?"),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (reply != QMessageBox::Yes) {
        return;
    }

    QString err;
    if (!m_settingsManager->resetToDefaults(&err)) {
        QMessageBox::warning(this, QStringLiteral("Reset Failed"), err);
        return;
    }

    const AppSettings& defaults = m_settingsManager->settings();
    populateFormFromSettings(defaults);
    if (qApp) {
        QFont f = qApp->font();
        f.setPointSize(defaults.fontSizePt);
        qApp->setFont(f);
    }

    emit settingsChanged(defaults);
    QMessageBox::information(
        this,
        QStringLiteral("Defaults Restored"),
        QStringLiteral("All settings have been reset to defaults and saved."));
}

void SettingsPage::handleChangePassword() {
    if (!m_authManager) {
        return;
    }

    QString err;
    if (!m_authManager->changePassword(m_currentPasswordEdit->text(),
                                       m_newPasswordEdit->text(),
                                       m_confirmPasswordEdit->text(),
                                       &err)) {
        QMessageBox::warning(this, QStringLiteral("Password Update Failed"), err);
        return;
    }

    m_currentPasswordEdit->clear();
    m_newPasswordEdit->clear();
    m_confirmPasswordEdit->clear();

    QMessageBox::information(
        this,
        QStringLiteral("Password Updated"),
        QStringLiteral("Administrator password has been updated in data/admin_config.txt."));
}

void SettingsPage::handleBackupData() {
    if (!m_settingsManager) {
        return;
    }

    const QString destFolder = QFileDialog::getExistingDirectory(
        this, QStringLiteral("Select Backup Destination Folder"));
    if (destFolder.isEmpty()) {
        return;
    }

    QString createdPath;
    QString err;
    if (!m_settingsManager->backupData(destFolder, &createdPath, &err)) {
        QMessageBox::warning(this, QStringLiteral("Backup Failed"), err);
        return;
    }

    QMessageBox::information(
        this,
        QStringLiteral("Backup Complete"),
        QStringLiteral("CyberShield data files were backed up successfully to:\n%1")
            .arg(QDir::toNativeSeparators(createdPath)));
}

void SettingsPage::handleRestoreBackup() {
    if (!m_settingsManager) {
        return;
    }

    const QString backupFolder = QFileDialog::getExistingDirectory(
        this, QStringLiteral("Select CyberShield Backup Folder to Restore"));
    if (backupFolder.isEmpty()) {
        return;
    }

    const auto reply = QMessageBox::warning(
        this,
        QStringLiteral("Confirm Backup Restoration"),
        QStringLiteral("Restoring from:\n%1\n\n"
                       "This will replace your current local users, login records, findings, "
                       "and settings with the files from this backup folder.\n\n"
                       "Do you want to continue?")
            .arg(QDir::toNativeSeparators(backupFolder)),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);

    if (reply != QMessageBox::Yes) {
        return;
    }

    QString err;
    if (!m_settingsManager->restoreBackup(backupFolder, &err)) {
        QMessageBox::warning(this, QStringLiteral("Restore Failed"), err);
        return;
    }

    reloadFromDisk();
    emit settingsChanged(m_settingsManager->settings());
    emit dataRestored();

    QMessageBox::information(
        this,
        QStringLiteral("Restore Complete"),
        QStringLiteral("Backup restored successfully. All application views have been refreshed."));
}

} // namespace CyberShield

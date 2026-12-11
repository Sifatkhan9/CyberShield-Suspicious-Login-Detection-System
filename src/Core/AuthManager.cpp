#include "Core/AuthManager.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QTextStream>

namespace CyberShield {

AuthManager::AuthManager(const QString& configPath)
    : m_configPath(configPath.isEmpty() ? resolveDefaultConfigPath() : configPath) {
}

QString AuthManager::resolveDefaultConfigPath() const {
    // 1. Prefer data/admin_config.txt next to the compiled executable
    const QString appDirPath =
        QDir(QCoreApplication::applicationDirPath())
            .filePath(QStringLiteral("data/admin_config.txt"));
    if (QFileInfo::exists(appDirPath)) {
        return appDirPath;
    }

    // 2. Fallback to data/admin_config.txt relative to the current working directory
    const QString cwdPath =
        QDir::current().filePath(QStringLiteral("data/admin_config.txt"));
    if (QFileInfo::exists(cwdPath)) {
        return cwdPath;
    }

    // Default to executable-relative path so error messages show the expected location
    return appDirPath;
}

bool AuthManager::loadConfiguration(QString& errorMessage) {
    m_configLoaded = false;
    m_configuredUsername.clear();
    m_configuredPassword.clear();

    QFile file(m_configPath);
    if (!file.exists()) {
        errorMessage = QStringLiteral(
            "Administrator configuration file not found at:\n%1\n\n"
            "Copy data/admin_config.example.txt to data/admin_config.txt "
            "and set username=... and password=... before signing in.")
            .arg(QDir::toNativeSeparators(m_configPath));
        return false;
    }

    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        errorMessage = QStringLiteral(
            "Unable to open administrator configuration file: %1")
            .arg(file.errorString());
        return false;
    }

    QTextStream in(&file);
    while (!in.atEnd()) {
        const QString line = in.readLine().trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) {
            continue;
        }

        const int sepIndex = line.indexOf(QLatin1Char('='));
        if (sepIndex <= 0) {
            continue;
        }

        const QString key = line.left(sepIndex).trimmed().toLower();
        const QString value = line.mid(sepIndex + 1).trimmed();

        if (key == QStringLiteral("username")) {
            m_configuredUsername = value;
        } else if (key == QStringLiteral("password")) {
            m_configuredPassword = value;
        }
    }

    file.close();

    if (m_configuredUsername.isEmpty() || m_configuredPassword.isEmpty()) {
        errorMessage = QStringLiteral(
            "Administrator configuration file is invalid or incomplete.\n"
            "Ensure both 'username=' and 'password=' are set in data/admin_config.txt.");
        return false;
    }

    m_configLoaded = true;
    errorMessage.clear();
    return true;
}

AuthResult AuthManager::authenticate(const QString& username, const QString& password) {
    const QString cleanUsername = username.trimmed();

    if (cleanUsername.isEmpty() && password.isEmpty()) {
        return {false, QStringLiteral("Please enter both username and password."), QString()};
    }
    if (cleanUsername.isEmpty()) {
        return {false, QStringLiteral("Username cannot be empty."), QString()};
    }
    if (password.isEmpty()) {
        return {false, QStringLiteral("Password cannot be empty."), QString()};
    }

    // Load (or reload) configuration if not already loaded
    QString configError;
    if (!m_configLoaded && !loadConfiguration(configError)) {
        return {false, configError, QString()};
    }

    // Validate credentials (strict case-sensitive comparison for password)
    if (cleanUsername != m_configuredUsername || password != m_configuredPassword) {
        m_isAuthenticated = false;
        m_currentUsername.clear();
        return {false, QStringLiteral("Invalid username or password. Please try again."), QString()};
    }

    m_isAuthenticated = true;
    m_currentUsername = cleanUsername;
    return {true, QStringLiteral("Authentication successful."), m_currentUsername};
}

void AuthManager::logout() {
    m_isAuthenticated = false;
    m_currentUsername.clear();
}

bool AuthManager::changePassword(const QString& currentPassword,
                                 const QString& newPassword,
                                 const QString& confirmPassword,
                                 QString* errorMessage) {
    QString configError;
    if (!m_configLoaded && !loadConfiguration(configError)) {
        if (errorMessage) {
            *errorMessage = configError;
        }
        return false;
    }

    if (currentPassword != m_configuredPassword) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Current password is incorrect.");
        }
        return false;
    }

    if (newPassword.trimmed().length() < 6) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("New password must be at least 6 characters long.");
        }
        return false;
    }

    if (newPassword.contains(QLatin1Char('\n')) || newPassword.contains(QLatin1Char('\r'))) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("New password cannot contain newline characters.");
        }
        return false;
    }

    if (newPassword != confirmPassword) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("New password and confirmation do not match.");
        }
        return false;
    }

    if (newPassword == currentPassword) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("New password must be different from the current password.");
        }
        return false;
    }

    QSaveFile file(m_configPath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to update administrator configuration: %1")
                                .arg(file.errorString());
        }
        return false;
    }

    QTextStream out(&file);
    out << "# CyberShield - Local Demonstration Administrator Configuration\n";
    out << "# NOTICE: Local plain-text credentials are for offline student demonstration only.\n";
    out << "username=" << m_configuredUsername << '\n';
    out << "password=" << newPassword << '\n';
    out.flush();

    if (!file.commit()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Failed to save updated credentials: %1")
                                .arg(file.errorString());
        }
        return false;
    }

    m_configuredPassword = newPassword;
    return true;
}

bool AuthManager::isAuthenticated() const {
    return m_isAuthenticated;
}

QString AuthManager::currentUsername() const {
    return m_currentUsername;
}

QString AuthManager::configPath() const {
    return m_configPath;
}

} // namespace CyberShield

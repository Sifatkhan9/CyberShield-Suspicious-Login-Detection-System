#ifndef AUTHMANAGER_H
#define AUTHMANAGER_H

#include <QString>

namespace CyberShield {

/**
 * @brief Result returned by AuthManager::authenticate().
 */
struct AuthResult {
    bool success = false;
    QString message;
    QString username;
};

/**
 * @brief Handles local administrator configuration loading, credential
 *        validation, and in-memory session state.
 *
 * Kept completely separate from UI widgets so authentication logic can be
 * tested and maintained independently.
 */
class AuthManager {
public:
    explicit AuthManager(const QString& configPath = QString());

    /**
     * @brief Loads administrator credentials from the local configuration file.
     * @param errorMessage Receives a human-readable error if loading fails.
     * @return true if valid non-empty credentials were loaded.
     */
    bool loadConfiguration(QString& errorMessage);

    /**
     * @brief Validates user-entered credentials against the loaded configuration.
     */
    AuthResult authenticate(const QString& username, const QString& password);

    /**
     * @brief Validates current password and updates local demo admin_config.txt.
     */
    bool changePassword(const QString& currentPassword,
                        const QString& newPassword,
                        const QString& confirmPassword,
                        QString* errorMessage = nullptr);

    /**
     * @brief Ends the current authenticated session.
     */
    void logout();

    bool isAuthenticated() const;
    QString currentUsername() const;
    QString configPath() const;

private:
    QString resolveDefaultConfigPath() const;

    QString m_configPath;
    QString m_configuredUsername;
    QString m_configuredPassword;
    bool m_configLoaded = false;

    bool m_isAuthenticated = false;
    QString m_currentUsername;
};

} // namespace CyberShield

#endif // AUTHMANAGER_H

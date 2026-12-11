#ifndef USERMANAGER_H
#define USERMANAGER_H

#include "Models/LoginRecord.h"
#include "Models/User.h"

#include <QString>
#include <optional>
#include <vector>

namespace CyberShield {

/**
 * @brief Search and filter options for querying registered users.
 */
struct UserFilterCriteria {
    enum class StatusFilter {
        All,
        ActiveOnly,
        InactiveOnly
    };

    QString searchQuery;
    StatusFilter status = StatusFilter::All;
};

/**
 * @brief Aggregated authentication metrics for a single user calculated from LoginRecords.
 */
struct UserLoginStats {
    int totalAttempts = 0;
    int successfulAttempts = 0;
    int failedAttempts = 0;
    QString lastLogin; // Empty if user has no recorded login attempts
};

/**
 * @brief Manages local storage, CRUD operations, validation, search/filtering,
 *        and login statistics calculation for CyberShield users (data/users.txt).
 */
class UserManager {
public:
    explicit UserManager(const QString& usersFilePath = QString());

    bool loadUsers(QString* errorMessage = nullptr);
    bool saveUsers(QString* errorMessage = nullptr) const;

    bool addUser(User user, QString* errorMessage = nullptr);
    bool updateUser(const User& updatedUser, QString* errorMessage = nullptr);
    bool setUserActive(const QString& userId, bool active, QString* errorMessage = nullptr);
    bool deleteUser(const QString& userId, QString* errorMessage = nullptr);

    std::optional<User> findById(const QString& userId) const;
    std::optional<User> findByUsername(const QString& username) const;
    bool usernameExists(const QString& username,
                        const QString& excludeUserId = QString()) const;

    std::vector<User> filterUsers(const UserFilterCriteria& criteria) const;

    const std::vector<User>& allUsers() const;
    bool isFileAvailable() const;
    int malformedLineCount() const;
    QString filePath() const;
    QString generateNextUserId() const;

    static bool isValidEmail(const QString& email);
    static bool validateUser(const User& user, QString* errorMessage = nullptr);
    static UserLoginStats calculateLoginStats(const QString& username,
                                              const std::vector<LoginRecord>& loginRecords);

private:
    QString resolveDefaultFilePath() const;

    QString m_filePath;
    std::vector<User> m_users;
    bool m_fileAvailable = false;
    int m_malformedLines = 0;
};

} // namespace CyberShield

#endif // USERMANAGER_H

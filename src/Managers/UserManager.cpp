#include "Managers/UserManager.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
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

int extractNumericUserId(const QString& userId) {
    if (userId.startsWith(QStringLiteral("USR-"), Qt::CaseInsensitive)) {
        bool ok = false;
        const int num = userId.mid(4).toInt(&ok);
        if (ok && num > 0) {
            return num;
        }
    }
    return 0;
}

QString formatUserId(int number) {
    return QStringLiteral("USR-%1").arg(number, 4, 10, QLatin1Char('0'));
}

} // namespace

UserManager::UserManager(const QString& usersFilePath)
    : m_filePath(usersFilePath.isEmpty() ? resolveDefaultFilePath() : usersFilePath) {
}

QString UserManager::resolveDefaultFilePath() const {
    const QString appDirPath =
        QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("data/users.txt"));
    if (QFileInfo::exists(appDirPath)) {
        return appDirPath;
    }

    const QString cwdPath = QDir::current().filePath(QStringLiteral("data/users.txt"));
    if (QFileInfo::exists(cwdPath)) {
        return cwdPath;
    }

    return appDirPath;
}

bool UserManager::isValidEmail(const QString& email) {
    const QString trimmed = email.trimmed();
    if (trimmed.isEmpty()) {
        return true; // Email is optional
    }
    static const QRegularExpression kEmailRegex(
        QStringLiteral(R"(^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$)")
    );
    return kEmailRegex.match(trimmed).hasMatch();
}

bool UserManager::validateUser(const User& user, QString* errorMessage) {
    if (user.username.trimmed().isEmpty()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Username is required.");
        }
        return false;
    }

    if (user.username.contains(QLatin1Char(' '))) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Username cannot contain spaces.");
        }
        return false;
    }

    if (!isValidEmail(user.email)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Please enter a valid email address (e.g., user@example.com).");
        }
        return false;
    }

    return true;
}

bool UserManager::loadUsers(QString* errorMessage) {
    m_users.clear();
    m_fileAvailable = false;
    m_malformedLines = 0;

    QFile file(m_filePath);
    if (!file.exists()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Users file not found at %1.").arg(m_filePath);
        }
        return false;
    }

    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Unable to open users file: %1").arg(file.errorString());
        }
        return false;
    }

    m_fileAvailable = true;
    QSet<QString> seenIds;
    QSet<QString> seenUsernames;
    int nextAutoNum = 1;
    std::vector<User> loaded;

    QTextStream in(&file);
    while (!in.atEnd()) {
        const QString line = in.readLine().trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) {
            continue;
        }

        const QStringList parts = line.split(QLatin1Char('|'));
        User user;
        QString statusUpper;

        if (parts.size() >= 5 &&
            parts[0].trimmed().startsWith(QStringLiteral("USR-"), Qt::CaseInsensitive)) {
            // Canonical Phase 6 format: userId|username|fullName|email|status|notes
            user.userId = parts[0].trimmed().toUpper();
            user.username = parts[1].trimmed();
            user.fullName = parts[2].trimmed();
            user.email = parts[3].trimmed();
            statusUpper = parts[4].trimmed().toUpper();
            if (parts.size() >= 6) {
                user.notes = parts[5].trimmed();
            }
        } else if (parts.size() >= 2) {
            // Backward-compatible legacy format: username|status
            user.username = parts[0].trimmed();
            statusUpper = parts[1].trimmed().toUpper();
        } else {
            ++m_malformedLines;
            continue;
        }

        if (user.username.isEmpty() ||
            (statusUpper != QStringLiteral("ACTIVE") &&
             statusUpper != QStringLiteral("INACTIVE"))) {
            ++m_malformedLines;
            continue;
        }

        // Prevent duplicate usernames from malformed manual edits
        const QString lowerName = user.username.toLower();
        if (seenUsernames.contains(lowerName)) {
            ++m_malformedLines;
            continue;
        }
        seenUsernames.insert(lowerName);

        user.active = (statusUpper == QStringLiteral("ACTIVE"));

        const int idNum = extractNumericUserId(user.userId);
        if (idNum >= nextAutoNum) {
            nextAutoNum = idNum + 1;
        }

        loaded.push_back(user);
    }
    file.close();

    // Ensure unique non-empty IDs
    for (auto& user : loaded) {
        if (user.userId.isEmpty() || seenIds.contains(user.userId)) {
            while (seenIds.contains(formatUserId(nextAutoNum))) {
                ++nextAutoNum;
            }
            user.userId = formatUserId(nextAutoNum++);
        }
        seenIds.insert(user.userId);
    }

    m_users = std::move(loaded);
    return true;
}

bool UserManager::saveUsers(QString* errorMessage) const {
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
            *errorMessage = QStringLiteral("Unable to save users file: %1").arg(file.errorString());
        }
        return false;
    }

    QTextStream out(&file);
    out << "# CyberShield Users Data File\n";
    out << "# Format: user_id|username|full_name|email|status|notes\n";

    for (const auto& u : m_users) {
        out << sanitizeField(u.userId) << '|'
            << sanitizeField(u.username) << '|'
            << sanitizeField(u.fullName) << '|'
            << sanitizeField(u.email) << '|'
            << u.statusText() << '|'
            << sanitizeField(u.notes) << '\n';
    }

    file.close();
    return true;
}

bool UserManager::addUser(User user, QString* errorMessage) {
    user.username = sanitizeField(user.username);
    user.fullName = sanitizeField(user.fullName);
    user.email = sanitizeField(user.email);
    user.notes = sanitizeField(user.notes);

    if (!validateUser(user, errorMessage)) {
        return false;
    }

    if (usernameExists(user.username)) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("Username \"%1\" already exists. Choose a unique username.")
                                .arg(user.username);
        }
        return false;
    }

    if (user.userId.isEmpty() || findById(user.userId).has_value()) {
        user.userId = generateNextUserId();
    }

    m_users.push_back(user);
    if (!saveUsers(errorMessage)) {
        m_users.pop_back();
        return false;
    }

    m_fileAvailable = true;
    return true;
}

bool UserManager::updateUser(const User& updatedUser, QString* errorMessage) {
    auto it = std::find_if(m_users.begin(), m_users.end(),
                           [&](const User& u) { return u.userId == updatedUser.userId; });
    if (it == m_users.end()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("User %1 was not found.").arg(updatedUser.userId);
        }
        return false;
    }

    User sanitized = *it; // Preserve stable userId and username
    sanitized.fullName = sanitizeField(updatedUser.fullName);
    sanitized.email = sanitizeField(updatedUser.email);
    sanitized.active = updatedUser.active;
    sanitized.notes = sanitizeField(updatedUser.notes);

    if (!validateUser(sanitized, errorMessage)) {
        return false;
    }

    const User backup = *it;
    *it = sanitized;

    if (!saveUsers(errorMessage)) {
        *it = backup;
        return false;
    }

    return true;
}

bool UserManager::setUserActive(const QString& userId, bool active, QString* errorMessage) {
    auto opt = findById(userId);
    if (!opt.has_value()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("User %1 was not found.").arg(userId);
        }
        return false;
    }

    User updated = *opt;
    updated.active = active;
    return updateUser(updated, errorMessage);
}

bool UserManager::deleteUser(const QString& userId, QString* errorMessage) {
    auto it = std::find_if(m_users.begin(), m_users.end(),
                           [&](const User& u) { return u.userId == userId; });
    if (it == m_users.end()) {
        if (errorMessage) {
            *errorMessage = QStringLiteral("User %1 was not found.").arg(userId);
        }
        return false;
    }

    const User backup = *it;
    const auto idx = std::distance(m_users.begin(), it);
    m_users.erase(it);

    if (!saveUsers(errorMessage)) {
        m_users.insert(m_users.begin() + idx, backup);
        return false;
    }

    return true;
}

std::optional<User> UserManager::findById(const QString& userId) const {
    for (const auto& u : m_users) {
        if (u.userId == userId) {
            return u;
        }
    }
    return std::nullopt;
}

std::optional<User> UserManager::findByUsername(const QString& username) const {
    for (const auto& u : m_users) {
        if (u.username.compare(username.trimmed(), Qt::CaseInsensitive) == 0) {
            return u;
        }
    }
    return std::nullopt;
}

bool UserManager::usernameExists(const QString& username, const QString& excludeUserId) const {
    const QString clean = username.trimmed();
    for (const auto& u : m_users) {
        if (!excludeUserId.isEmpty() && u.userId == excludeUserId) {
            continue;
        }
        if (u.username.compare(clean, Qt::CaseInsensitive) == 0) {
            return true;
        }
    }
    return false;
}

std::vector<User> UserManager::filterUsers(const UserFilterCriteria& criteria) const {
    std::vector<User> results;
    const QString query = criteria.searchQuery.trimmed();

    for (const auto& u : m_users) {
        if (criteria.status == UserFilterCriteria::StatusFilter::ActiveOnly && !u.active) {
            continue;
        }
        if (criteria.status == UserFilterCriteria::StatusFilter::InactiveOnly && u.active) {
            continue;
        }

        if (!query.isEmpty()) {
            const bool match =
                u.username.contains(query, Qt::CaseInsensitive) ||
                u.fullName.contains(query, Qt::CaseInsensitive) ||
                u.email.contains(query, Qt::CaseInsensitive) ||
                u.userId.contains(query, Qt::CaseInsensitive);
            if (!match) {
                continue;
            }
        }

        results.push_back(u);
    }

    return results;
}

const std::vector<User>& UserManager::allUsers() const {
    return m_users;
}

bool UserManager::isFileAvailable() const {
    return m_fileAvailable;
}

int UserManager::malformedLineCount() const {
    return m_malformedLines;
}

QString UserManager::filePath() const {
    return m_filePath;
}

QString UserManager::generateNextUserId() const {
    int maxNum = 0;
    QSet<QString> existing;
    for (const auto& u : m_users) {
        existing.insert(u.userId);
        const int num = extractNumericUserId(u.userId);
        if (num > maxNum) {
            maxNum = num;
        }
    }

    int candidate = maxNum + 1;
    while (existing.contains(formatUserId(candidate))) {
        ++candidate;
    }
    return formatUserId(candidate);
}

UserLoginStats UserManager::calculateLoginStats(const QString& username,
                                                const std::vector<LoginRecord>& loginRecords) {
    UserLoginStats stats;
    const QString cleanUser = username.trimmed();
    if (cleanUser.isEmpty()) {
        return stats;
    }

    // loginRecords from LogManager are already sorted newest-first
    for (const auto& rec : loginRecords) {
        if (rec.username.compare(cleanUser, Qt::CaseInsensitive) != 0) {
            continue;
        }

        ++stats.totalAttempts;
        if (rec.successful) {
            ++stats.successfulAttempts;
        } else {
            ++stats.failedAttempts;
        }

        if (stats.lastLogin.isEmpty()) {
            stats.lastLogin = QStringLiteral("%1 %2").arg(rec.date, rec.time);
        }
    }

    return stats;
}

} // namespace CyberShield

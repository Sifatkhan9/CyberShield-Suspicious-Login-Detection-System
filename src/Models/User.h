#ifndef USER_H
#define USER_H

#include <QString>

namespace CyberShield {

/**
 * @brief Represents a registered user account monitored by CyberShield.
 */
struct User {
    QString userId;
    QString username;
    QString fullName;
    QString email;
    bool active = true;
    QString notes;

    QString statusText() const {
        return active ? QStringLiteral("ACTIVE") : QStringLiteral("INACTIVE");
    }
};

} // namespace CyberShield

#endif // USER_H

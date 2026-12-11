#ifndef USERDETAILSDIALOG_H
#define USERDETAILSDIALOG_H

#include "Managers/UserManager.h"
#include "Models/User.h"

#include <QDialog>

namespace CyberShield {

/**
 * @brief Read-only modal dialog showing a user's profile and real login statistics.
 */
class UserDetailsDialog : public QDialog {
    Q_OBJECT

public:
    explicit UserDetailsDialog(const User& user,
                               const UserLoginStats& stats,
                               QWidget* parent = nullptr);

private:
    void setupUi(const User& user, const UserLoginStats& stats);
};

} // namespace CyberShield

#endif // USERDETAILSDIALOG_H

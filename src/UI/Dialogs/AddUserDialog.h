#ifndef ADDUSERDIALOG_H
#define ADDUSERDIALOG_H

#include "Models/User.h"

#include <QDialog>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;

namespace CyberShield {

class UserManager;

/**
 * @brief Modal dialog for registering a new monitored user account.
 */
class AddUserDialog : public QDialog {
    Q_OBJECT

public:
    explicit AddUserDialog(const UserManager* userManager = nullptr,
                           QWidget* parent = nullptr);

    User user() const;

private slots:
    void handleSubmit();
    void clearError();

private:
    void setupUi();
    void showError(const QString& message);

    const UserManager* m_userManager = nullptr;
    QLineEdit* m_usernameEdit = nullptr;
    QLineEdit* m_fullNameEdit = nullptr;
    QLineEdit* m_emailEdit = nullptr;
    QComboBox* m_statusCombo = nullptr;
    QPlainTextEdit* m_notesEdit = nullptr;
    QLabel* m_errorLabel = nullptr;
    User m_resultUser;
};

} // namespace CyberShield

#endif // ADDUSERDIALOG_H

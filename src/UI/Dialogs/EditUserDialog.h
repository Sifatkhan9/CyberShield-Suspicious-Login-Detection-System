#ifndef EDITUSERDIALOG_H
#define EDITUSERDIALOG_H

#include "Models/User.h"

#include <QDialog>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;

namespace CyberShield {

/**
 * @brief Modal dialog for editing an existing user's profile and status
 *        while preserving their stable User ID and Username.
 */
class EditUserDialog : public QDialog {
    Q_OBJECT

public:
    explicit EditUserDialog(const User& existingUser, QWidget* parent = nullptr);

    User updatedUser() const;

private slots:
    void handleSubmit();
    void clearError();

private:
    void setupUi();
    void showError(const QString& message);

    User m_user;
    QLineEdit* m_fullNameEdit = nullptr;
    QLineEdit* m_emailEdit = nullptr;
    QComboBox* m_statusCombo = nullptr;
    QPlainTextEdit* m_notesEdit = nullptr;
    QLabel* m_errorLabel = nullptr;
};

} // namespace CyberShield

#endif // EDITUSERDIALOG_H

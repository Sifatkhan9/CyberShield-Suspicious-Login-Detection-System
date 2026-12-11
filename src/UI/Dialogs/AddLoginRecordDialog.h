#ifndef ADDLOGINRECORDDIALOG_H
#define ADDLOGINRECORDDIALOG_H

#include "Models/LoginRecord.h"

#include <QDialog>

class QComboBox;
class QDateEdit;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QTimeEdit;

namespace CyberShield {

/**
 * @brief Dialog for manually adding a simulated authentication record
 *        with field validation.
 */
class AddLoginRecordDialog : public QDialog {
    Q_OBJECT

public:
    explicit AddLoginRecordDialog(QWidget* parent = nullptr);

    LoginRecord record() const;

private slots:
    void handleSubmit();
    void clearError();

private:
    void setupUi();
    void showError(const QString& message);

    QLineEdit* m_usernameEdit = nullptr;
    QDateEdit* m_dateEdit = nullptr;
    QTimeEdit* m_timeEdit = nullptr;
    QComboBox* m_statusCombo = nullptr;
    QPlainTextEdit* m_notesEdit = nullptr;
    QLabel* m_errorLabel = nullptr;
    LoginRecord m_resultRecord;
};

} // namespace CyberShield

#endif // ADDLOGINRECORDDIALOG_H

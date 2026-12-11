#ifndef LOGINWINDOW_H
#define LOGINWINDOW_H

#include <QString>
#include <QWidget>

class QFrame;
class QLabel;
class QLineEdit;
class QPushButton;

namespace CyberShield {

class AuthManager;

/**
 * @brief Administrator login window with a two-panel cybersecurity layout.
 *
 * Delegates credential validation to AuthManager and emits loginSucceeded()
 * only when authentication succeeds.
 */
class LoginWindow : public QWidget {
    Q_OBJECT

public:
    explicit LoginWindow(AuthManager* authManager, QWidget* parent = nullptr);
    ~LoginWindow() override = default;

    /**
     * @brief Clears sensitive fields and resets the form for a new session.
     */
    void resetForm();

signals:
    void loginSucceeded(const QString& username);

private slots:
    void handleLoginAttempt();
    void togglePasswordVisibility();
    void clearError();

private:
    void configureWindow();
    void setupUi();
    QFrame* createBrandPanel();
    QWidget* createFormPanel();
    QFrame* createFeaturePill(const QString& text, QWidget* parent);
    void showError(const QString& message);

    AuthManager* m_authManager = nullptr;
    QLineEdit* m_usernameInput = nullptr;
    QLineEdit* m_passwordInput = nullptr;
    QPushButton* m_togglePasswordBtn = nullptr;
    QPushButton* m_loginButton = nullptr;
    QLabel* m_errorLabel = nullptr;
    bool m_passwordVisible = false;
};

} // namespace CyberShield

#endif // LOGINWINDOW_H

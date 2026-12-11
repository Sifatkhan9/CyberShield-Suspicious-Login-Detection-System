#include "Core/AuthManager.h"
#include "Managers/SettingsManager.h"
#include "UI/LoginWindow.h"
#include "UI/MainWindow.h"

#include <QApplication>
#include <QDebug>
#include <QFile>
#include <QFont>
#include <QFontDatabase>
#include <QObject>
#include <QTextStream>
#include <memory>

namespace {

/**
 * @brief Configures the default application font (Inter with Segoe UI fallback).
 */
void configureApplicationFont(QApplication& app, int fontSizePt) {
    QFont font;
    const QStringList families = QFontDatabase::families();

    if (families.contains(QStringLiteral("Inter"), Qt::CaseInsensitive)) {
        font.setFamily(QStringLiteral("Inter"));
    } else {
        font.setFamily(QStringLiteral("Segoe UI"));
    }

    font.setPointSize(fontSizePt);
    app.setFont(font);
}

/**
 * @brief Loads and applies the global dark theme QSS stylesheet.
 */
void loadGlobalStylesheet(QApplication& app) {
    QFile styleFile(QStringLiteral(":/styles/dark_theme.qss"));

    if (!styleFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
        qWarning() << "CyberShield: Failed to load embedded stylesheet:"
                   << styleFile.errorString();
        return;
    }

    QTextStream stream(&styleFile);
    app.setStyleSheet(stream.readAll());
    styleFile.close();
}

} // namespace

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);

    // Configure application identity
    QApplication::setApplicationName(QStringLiteral("CyberShield"));
    QApplication::setApplicationDisplayName(QStringLiteral("CyberShield"));
    QApplication::setApplicationVersion(QStringLiteral("1.0.0"));
    QApplication::setOrganizationName(QStringLiteral("CyberShield"));

    // Load saved settings on startup (falls back to defaults if missing/corrupted)
    CyberShield::SettingsManager startupSettings;
    startupSettings.loadSettings();

    // Apply typography and global dark theme
    configureApplicationFont(app, startupSettings.settings().fontSizePt);
    loadGlobalStylesheet(app);

    // Initialize authentication manager and login window
    CyberShield::AuthManager authManager;
    CyberShield::LoginWindow loginWindow(&authManager);

    // Single lazily-created MainWindow prevents duplicate dashboard windows
    // and ensures the dashboard is never accessible before authentication.
    std::unique_ptr<CyberShield::MainWindow> mainWindow;

    QObject::connect(&loginWindow, &CyberShield::LoginWindow::loginSucceeded,
                     &app, [&](const QString& /*username*/) {
                         if (!authManager.isAuthenticated()) {
                             return;
                         }

                         if (!mainWindow) {
                             mainWindow = std::make_unique<CyberShield::MainWindow>(&authManager);
                             QObject::connect(mainWindow.get(), &CyberShield::MainWindow::logoutRequested,
                                              &app, [&]() {
                                                  authManager.logout();
                                                  mainWindow->hide();
                                                  loginWindow.resetForm();
                                                  loginWindow.show();
                                                  loginWindow.raise();
                                                  loginWindow.activateWindow();
                                              });
                         }

                         mainWindow->resetToDefaultPage();
                         loginWindow.hide();
                         mainWindow->show();
                         mainWindow->raise();
                         mainWindow->activateWindow();
                     });

    // Application always starts in an unauthenticated state at the Login screen
    loginWindow.show();

    return app.exec();
}

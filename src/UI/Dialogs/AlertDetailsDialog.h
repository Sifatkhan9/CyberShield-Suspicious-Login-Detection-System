#ifndef ALERTDETAILSDIALOG_H
#define ALERTDETAILSDIALOG_H

#include "Managers/AlertManager.h"
#include "Managers/LogManager.h"
#include "Models/SecurityFinding.h"

#include <QDialog>

class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTextEdit;

namespace CyberShield {

/**
 * @brief Modal alert investigation dialog displaying full finding metadata,
 *        linked login record access, status transition controls, and
 *        append-only timestamped investigation notes.
 */
class AlertDetailsDialog : public QDialog {
    Q_OBJECT

public:
    explicit AlertDetailsDialog(AlertManager* alertManager,
                                LogManager* logManager,
                                const QString& alertId,
                                QWidget* parent = nullptr);

    bool wasModified() const;

private slots:
    void handleAcknowledge();
    void handleResolve();
    void handleReopen();
    void handleAddNote();
    void handleViewRelatedRecord();

private:
    void setupUi();
    void refreshDisplay();

    AlertManager* m_alertManager = nullptr;
    LogManager* m_logManager = nullptr;
    QString m_alertId;
    SecurityFinding m_alert;
    bool m_modified = false;

    QLabel* m_statusBadge = nullptr;
    QLabel* m_updatedAtLabel = nullptr;
    QTextEdit* m_notesHistory = nullptr;
    QPlainTextEdit* m_newNoteEdit = nullptr;
    QLabel* m_noteErrorLabel = nullptr;
    QPushButton* m_ackBtn = nullptr;
    QPushButton* m_resolveBtn = nullptr;
    QPushButton* m_reopenBtn = nullptr;
};

} // namespace CyberShield

#endif // ALERTDETAILSDIALOG_H

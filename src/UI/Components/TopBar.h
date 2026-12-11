#ifndef TOPBAR_H
#define TOPBAR_H

#include <QString>
#include <QWidget>

class QLabel;
class QLineEdit;

namespace CyberShield {

/**
 * @brief Top header bar displaying the active page title, description,
 *        global search box, notifications trigger, and administrator profile.
 */
class TopBar : public QWidget {
    Q_OBJECT

public:
    explicit TopBar(QWidget* parent = nullptr);

    void setPageInfo(const QString& title, const QString& description);

signals:
    void searchTextChanged(const QString& text);
    void notificationsClicked();

private:
    void setupUi();

    QLabel* m_titleLabel = nullptr;
    QLabel* m_descriptionLabel = nullptr;
    QLineEdit* m_searchEdit = nullptr;
};

} // namespace CyberShield

#endif // TOPBAR_H

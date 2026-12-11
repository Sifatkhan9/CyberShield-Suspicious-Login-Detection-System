#ifndef STATCARD_H
#define STATCARD_H

#include <QFrame>
#include <QString>

class QLabel;

namespace CyberShield {

/**
 * @brief Reusable metric card widget displaying a title, icon, large value,
 *        and subtle accent indicator.
 */
class StatCard : public QFrame {
    Q_OBJECT

public:
    explicit StatCard(const QString& title,
                      const QString& value,
                      const QString& iconPath,
                      const QString& accentColorHex,
                      const QString& caption = QStringLiteral("Sample UI Data"),
                      QWidget* parent = nullptr);

    void setValue(const QString& value);
    void setCaption(const QString& caption);

private:
    QLabel* m_valueLabel = nullptr;
    QLabel* m_captionLabel = nullptr;
};

} // namespace CyberShield

#endif // STATCARD_H

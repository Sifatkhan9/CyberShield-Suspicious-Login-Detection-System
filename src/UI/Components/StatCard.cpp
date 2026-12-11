#include "UI/Components/StatCard.h"

#include <QColor>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QSizePolicy>
#include <QVBoxLayout>

namespace CyberShield {

StatCard::StatCard(const QString& title,
                   const QString& value,
                   const QString& iconPath,
                   const QString& accentColorHex,
                   const QString& caption,
                   QWidget* parent)
    : QFrame(parent) {
    setProperty("card", true);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    setMinimumHeight(132);

    auto* mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(20, 18, 20, 18);
    mainLayout->setSpacing(10);

    // Top row: metric title on the left, tinted icon badge on the right
    auto* topRow = new QHBoxLayout();
    topRow->setSpacing(12);

    auto* titleLabel = new QLabel(title, this);
    titleLabel->setObjectName(QStringLiteral("statTitle"));
    titleLabel->setWordWrap(true);
    topRow->addWidget(titleLabel, 1);

    auto* iconBadge = new QLabel(this);
    iconBadge->setFixedSize(38, 38);
    iconBadge->setAlignment(Qt::AlignCenter);

    const QColor accent(accentColorHex);
    iconBadge->setStyleSheet(
        QStringLiteral("background-color: rgba(%1, %2, %3, 0.14);"
                       "border: 1px solid rgba(%1, %2, %3, 0.30);"
                       "border-radius: 9px;")
            .arg(accent.red())
            .arg(accent.green())
            .arg(accent.blue()));

    const QIcon icon(iconPath);
    const QPixmap pixmap = icon.pixmap(20, 20);
    if (!pixmap.isNull()) {
        iconBadge->setPixmap(pixmap);
    } else {
        iconBadge->setText(QStringLiteral("\u25CF"));
        iconBadge->setStyleSheet(iconBadge->styleSheet() +
                                 QStringLiteral("color: %1; font-size: 16px;").arg(accentColorHex));
    }

    topRow->addWidget(iconBadge, 0, Qt::AlignTop);
    mainLayout->addLayout(topRow);

    // Large metric value
    m_valueLabel = new QLabel(value, this);
    m_valueLabel->setObjectName(QStringLiteral("statValue"));
    mainLayout->addWidget(m_valueLabel);

    // Subtle accent bar + caption
    auto* bottomRow = new QHBoxLayout();
    bottomRow->setSpacing(8);

    auto* accentDot = new QLabel(QStringLiteral("\u25CF"), this);
    accentDot->setStyleSheet(QStringLiteral("color: %1; font-size: 9px;").arg(accentColorHex));
    bottomRow->addWidget(accentDot);

    m_captionLabel = new QLabel(caption, this);
    m_captionLabel->setObjectName(QStringLiteral("mutedText"));
    bottomRow->addWidget(m_captionLabel, 1);

    mainLayout->addLayout(bottomRow);
}

void StatCard::setValue(const QString& value) {
    if (m_valueLabel) {
        m_valueLabel->setText(value);
    }
}

void StatCard::setCaption(const QString& caption) {
    if (m_captionLabel) {
        m_captionLabel->setText(caption);
    }
}

} // namespace CyberShield

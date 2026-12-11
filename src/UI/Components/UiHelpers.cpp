#include "UI/Components/UiHelpers.h"

#include <QAbstractItemView>
#include <QColor>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QMessageBox>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QTableWidget>
#include <QWidget>

namespace CyberShield {
namespace UiHelpers {

namespace {
QPixmap renderFallbackShield(int size) {
    QPixmap pixmap(size, size);
    pixmap.fill(Qt::transparent);

    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing, true);

    const qreal scale = static_cast<qreal>(size) / 96.0;
    painter.scale(scale, scale);

    QPainterPath outerShield;
    outerShield.moveTo(48, 8);
    outerShield.lineTo(16, 20);
    outerShield.lineTo(16, 46);
    outerShield.cubicTo(16, 66.5, 29.8, 83.4, 48, 89);
    outerShield.cubicTo(66.2, 83.4, 80, 66.5, 80, 46);
    outerShield.lineTo(80, 20);
    outerShield.closeSubpath();

    painter.setBrush(QColor(QStringLiteral("#182235")));
    painter.setPen(QPen(QColor(QStringLiteral("#3B82F6")), 3.5, Qt::SolidLine,
                        Qt::RoundCap, Qt::RoundJoin));
    painter.drawPath(outerShield);

    QPainterPath checkPath;
    checkPath.moveTo(36, 48.5);
    checkPath.lineTo(44.5, 57);
    checkPath.lineTo(61, 39.5);

    painter.setBrush(Qt::NoBrush);
    painter.setPen(QPen(QColor(QStringLiteral("#06B6D4")), 4.5, Qt::SolidLine,
                        Qt::RoundCap, Qt::RoundJoin));
    painter.drawPath(checkPath);

    return pixmap;
}
} // namespace

QPixmap loadShieldLogo(int size) {
    const QIcon svgIcon(QStringLiteral(":/icons/cybershield_logo.svg"));
    QPixmap pixmap = svgIcon.pixmap(size, size);
    if (pixmap.isNull()) {
        return renderFallbackShield(size);
    }
    return pixmap;
}

void configureStandardTable(QTableWidget* table, const QStringList& headers) {
    table->setColumnCount(headers.size());
    table->setHorizontalHeaderLabels(headers);
    table->verticalHeader()->setVisible(false);
    table->verticalHeader()->setDefaultSectionSize(46);
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    table->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setAlternatingRowColors(true);
    table->setShowGrid(false);
    table->setFocusPolicy(Qt::NoFocus);
}

QWidget* createStatusBadgeCell(const QString& text,
                               const QString& badgeType,
                               QWidget* parent) {
    auto* container = new QWidget(parent);
    auto* layout = new QHBoxLayout(container);
    layout->setContentsMargins(6, 4, 6, 4);
    layout->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);

    auto* badge = new QLabel(text, container);
    badge->setProperty("badge", badgeType);
    badge->setAlignment(Qt::AlignCenter);
    layout->addWidget(badge);

    return container;
}

void showPhasePlaceholder(QWidget* parent, const QString& featureName) {
    QMessageBox::information(
        parent,
        QStringLiteral("CyberShield \u2014 Feature Preview"),
        QStringLiteral("%1 is a Phase 2 UI placeholder.\n\n"
                       "Backend logic and local data persistence will be "
                       "implemented in upcoming phases.")
            .arg(featureName));
}

} // namespace UiHelpers
} // namespace CyberShield

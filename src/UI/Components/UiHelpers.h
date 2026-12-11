#ifndef UIHELPERS_H
#define UIHELPERS_H

#include <QPixmap>
#include <QString>
#include <QStringList>

class QTableWidget;
class QWidget;

namespace CyberShield {

/**
 * @brief Reusable UI helper functions shared across CyberShield pages and components.
 */
namespace UiHelpers {

/**
 * @brief Loads the CyberShield SVG logo, falling back to vector QPainter rendering
 *        if the optional Qt6::Svg plugin is not available.
 */
QPixmap loadShieldLogo(int size);

/**
 * @brief Applies consistent CyberShield styling and behavior to a QTableWidget.
 */
void configureStandardTable(QTableWidget* table, const QStringList& headers);

/**
 * @brief Creates a pill-shaped status badge wrapped in a centered cell container.
 * @param text      Display text (e.g., "SUCCESS", "FAILED", "HIGH").
 * @param badgeType QSS badge property ("success", "danger", "warning", or "info").
 */
QWidget* createStatusBadgeCell(const QString& text,
                               const QString& badgeType,
                               QWidget* parent = nullptr);

/**
 * @brief Displays a clear informational dialog for Phase 2 UI placeholders.
 */
void showPhasePlaceholder(QWidget* parent, const QString& featureName);

} // namespace UiHelpers
} // namespace CyberShield

#endif // UIHELPERS_H

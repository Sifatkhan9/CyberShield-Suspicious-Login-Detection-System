#include "UI/Components/ChartWidgets.h"

#include <QColor>
#include <QFont>
#include <QPainter>
#include <QPen>
#include <QRectF>
#include <algorithm>
#include <cmath>

namespace CyberShield {

namespace {
const QColor kBgSurface(QStringLiteral("#111827"));
const QColor kGridColor(QStringLiteral("#263449"));
const QColor kTextPrimary(QStringLiteral("#F8FAFC"));
const QColor kTextMuted(QStringLiteral("#94A3B8"));
const QColor kSuccessGreen(QStringLiteral("#22C55E"));
const QColor kDangerRed(QStringLiteral("#EF4444"));
const QColor kWarningAmber(QStringLiteral("#F59E0B"));
const QColor kPrimaryBlue(QStringLiteral("#3B82F6"));

void drawEmptyMessage(QPainter& painter, const QRect& rect, const QString& message) {
    painter.setPen(kTextMuted);
    QFont f = painter.font();
    f.setPointSize(10);
    painter.setFont(f);
    painter.drawText(rect, Qt::AlignCenter | Qt::TextWordWrap, message);
}
} // namespace

// ============================================================================
// LoginActivityChartWidget
// ============================================================================

LoginActivityChartWidget::LoginActivityChartWidget(QWidget* parent)
    : QWidget(parent) {
    setMinimumHeight(250);
}

void LoginActivityChartWidget::setData(const std::vector<DailyLoginStat>& data) {
    m_data = data;
    update();
}

void LoginActivityChartWidget::paintEvent(QPaintEvent*) {
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing, true);

    const QRect fullRect = rect().adjusted(2, 2, -2, -2);
    painter.setBrush(kBgSurface);
    painter.setPen(QPen(kGridColor, 1));
    painter.drawRoundedRect(fullRect, 10, 10);

    if (m_data.empty()) {
        drawEmptyMessage(painter, fullRect.adjusted(20, 20, -20, -20),
                         QStringLiteral("No login activity recorded for the selected date range."));
        return;
    }

    // Legend at top-right
    QFont smallFont = painter.font();
    smallFont.setPointSize(9);
    painter.setFont(smallFont);

    const int legendY = fullRect.top() + 14;
    const int legendRight = fullRect.right() - 16;

    painter.setBrush(kDangerRed);
    painter.setPen(Qt::NoPen);
    painter.drawRoundedRect(legendRight - 58, legendY + 2, 10, 10, 2, 2);
    painter.setPen(kTextMuted);
    painter.drawText(legendRight - 44, legendY + 11, QStringLiteral("Failed"));

    painter.setBrush(kSuccessGreen);
    painter.setPen(Qt::NoPen);
    painter.drawRoundedRect(legendRight - 140, legendY + 2, 10, 10, 2, 2);
    painter.setPen(kTextMuted);
    painter.drawText(legendRight - 126, legendY + 11, QStringLiteral("Success"));

    // Plot area
    const QRect plotRect(fullRect.left() + 44, fullRect.top() + 36,
                         fullRect.width() - 62, fullRect.height() - 72);
    if (plotRect.width() <= 20 || plotRect.height() <= 20) {
        return;
    }

    int maxVal = 1;
    for (const auto& d : m_data) {
        maxVal = std::max({maxVal, d.successful, d.failed});
    }
    // Round up maxVal to a clean step
    const int gridLines = 4;
    const int yMax = std::max(gridLines, ((maxVal + gridLines - 1) / gridLines) * gridLines);

    // Horizontal gridlines & Y-axis labels
    for (int i = 0; i <= gridLines; ++i) {
        const double ratio = static_cast<double>(i) / gridLines;
        const int y = plotRect.bottom() - static_cast<int>(ratio * plotRect.height());
        painter.setPen(QPen(kGridColor, 1, Qt::DashLine));
        painter.drawLine(plotRect.left(), y, plotRect.right(), y);

        const int val = static_cast<int>(std::round(ratio * yMax));
        painter.setPen(kTextMuted);
        painter.drawText(QRect(fullRect.left() + 4, y - 8, 34, 16),
                         Qt::AlignRight | Qt::AlignVCenter, QString::number(val));
    }

    // Bars (display up to the latest 14 dates cleanly if very many days exist)
    const size_t maxBars = 14;
    const size_t startIdx = (m_data.size() > maxBars) ? (m_data.size() - maxBars) : 0;
    const size_t count = m_data.size() - startIdx;

    const double slotWidth = static_cast<double>(plotRect.width()) / static_cast<double>(count);
    const double barWidth = std::clamp(slotWidth * 0.28, 6.0, 22.0);
    const double pairGap = 3.0;

    for (size_t i = 0; i < count; ++i) {
        const auto& d = m_data[startIdx + i];
        const double centerX = plotRect.left() + (static_cast<double>(i) + 0.5) * slotWidth;

        const double succH = (static_cast<double>(d.successful) / yMax) * plotRect.height();
        const double failH = (static_cast<double>(d.failed) / yMax) * plotRect.height();

        if (d.successful > 0) {
            QRectF r(centerX - barWidth - pairGap * 0.5, plotRect.bottom() - succH,
                     barWidth, succH);
            painter.setBrush(kSuccessGreen);
            painter.setPen(Qt::NoPen);
            painter.drawRoundedRect(r, 3, 3);
        }

        if (d.failed > 0) {
            QRectF r(centerX + pairGap * 0.5, plotRect.bottom() - failH,
                     barWidth, failH);
            painter.setBrush(kDangerRed);
            painter.setPen(Qt::NoPen);
            painter.drawRoundedRect(r, 3, 3);
        }

        // X-axis date label (MM-dd for compactness)
        const QString shortDate = (d.date.size() >= 10) ? d.date.mid(5, 5) : d.date;
        painter.setPen(kTextMuted);
        painter.drawText(
            QRectF(centerX - slotWidth * 0.5, plotRect.bottom() + 6, slotWidth, 20),
            Qt::AlignHCenter | Qt::AlignTop, shortDate);
    }
}

// ============================================================================
// StatusDonutChartWidget
// ============================================================================

StatusDonutChartWidget::StatusDonutChartWidget(QWidget* parent)
    : QWidget(parent) {
    setMinimumHeight(250);
}

void StatusDonutChartWidget::setData(int successfulCount, int failedCount) {
    m_successful = std::max(0, successfulCount);
    m_failed = std::max(0, failedCount);
    update();
}

void StatusDonutChartWidget::paintEvent(QPaintEvent*) {
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing, true);

    const QRect fullRect = rect().adjusted(2, 2, -2, -2);
    painter.setBrush(kBgSurface);
    painter.setPen(QPen(kGridColor, 1));
    painter.drawRoundedRect(fullRect, 10, 10);

    const int total = m_successful + m_failed;
    if (total == 0) {
        drawEmptyMessage(painter, fullRect.adjusted(20, 20, -20, -20),
                         QStringLiteral("No login attempts to display."));
        return;
    }

    const int diameter = std::min(fullRect.width() - 40, fullRect.height() - 88);
    if (diameter < 60) {
        return;
    }

    const QRectF ringRect(
        fullRect.center().x() - diameter / 2.0,
        fullRect.top() + 18,
        diameter,
        diameter);

    const double succRatio = static_cast<double>(m_successful) / total;
    const double failRatio = static_cast<double>(m_failed) / total;

    const int succSpan = static_cast<int>(std::round(succRatio * 360.0 * 16.0));
    const int failSpan = (360 * 16) - succSpan;

    const qreal thickness = std::max(14.0, diameter * 0.16);
    QRectF arcRect = ringRect.adjusted(thickness / 2.0, thickness / 2.0,
                                       -thickness / 2.0, -thickness / 2.0);

    if (succSpan > 0) {
        painter.setPen(QPen(kSuccessGreen, thickness, Qt::SolidLine, Qt::FlatCap));
        painter.drawArc(arcRect, 90 * 16, -succSpan);
    }
    if (failSpan > 0) {
        painter.setPen(QPen(kDangerRed, thickness, Qt::SolidLine, Qt::FlatCap));
        painter.drawArc(arcRect, 90 * 16 - succSpan, -failSpan);
    }

    // Center total count
    QFont bigFont = painter.font();
    bigFont.setPointSize(16);
    bigFont.setBold(true);
    painter.setFont(bigFont);
    painter.setPen(kTextPrimary);
    painter.drawText(ringRect.adjusted(0, -10, 0, -10), Qt::AlignCenter, QString::number(total));

    QFont subFont = painter.font();
    subFont.setPointSize(9);
    subFont.setBold(false);
    painter.setFont(subFont);
    painter.setPen(kTextMuted);
    painter.drawText(ringRect.adjusted(0, 18, 0, 18), Qt::AlignCenter, QStringLiteral("Total"));

    // Bottom legend with percentages
    const int legY = static_cast<int>(ringRect.bottom()) + 16;
    const QString succText = QStringLiteral("Success: %1 (%2%)")
                                 .arg(m_successful)
                                 .arg(QString::number(succRatio * 100.0, 'f', 1));
    const QString failText = QStringLiteral("Failed: %1 (%2%)")
                                 .arg(m_failed)
                                 .arg(QString::number(failRatio * 100.0, 'f', 1));

    painter.setBrush(kSuccessGreen);
    painter.setPen(Qt::NoPen);
    painter.drawRoundedRect(fullRect.left() + 18, legY, 10, 10, 2, 2);
    painter.setPen(kTextPrimary);
    painter.drawText(fullRect.left() + 34, legY + 9, succText);

    painter.setBrush(kDangerRed);
    painter.setPen(Qt::NoPen);
    painter.drawRoundedRect(fullRect.left() + 18, legY + 20, 10, 10, 2, 2);
    painter.setPen(kTextPrimary);
    painter.drawText(fullRect.left() + 34, legY + 29, failText);
}

// ============================================================================
// RuleBreakdownChartWidget
// ============================================================================

RuleBreakdownChartWidget::RuleBreakdownChartWidget(QWidget* parent)
    : QWidget(parent) {
    setMinimumHeight(220);
}

void RuleBreakdownChartWidget::setData(const std::vector<RuleCountStat>& data) {
    m_data = data;
    update();
}

void RuleBreakdownChartWidget::paintEvent(QPaintEvent*) {
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing, true);

    const QRect fullRect = rect().adjusted(2, 2, -2, -2);
    painter.setBrush(kBgSurface);
    painter.setPen(QPen(kGridColor, 1));
    painter.drawRoundedRect(fullRect, 10, 10);

    if (m_data.empty()) {
        drawEmptyMessage(painter, fullRect.adjusted(20, 20, -20, -20),
                         QStringLiteral("No suspicious findings recorded for the selected period."));
        return;
    }

    int maxCount = 1;
    for (const auto& item : m_data) {
        maxCount = std::max(maxCount, item.count);
    }

    const int paddingX = 18;
    const int paddingTop = 18;
    const int rowHeight = 36;

    QFont f = painter.font();
    f.setPointSize(9);
    painter.setFont(f);

    for (size_t i = 0; i < m_data.size(); ++i) {
        const int y = paddingTop + static_cast<int>(i) * rowHeight;
        if (y + rowHeight > fullRect.bottom() - 6) {
            break;
        }

        const auto& item = m_data[i];
        const QColor barColor =
            (item.riskLevel == RiskLevel::High)
                ? kDangerRed
                : (item.riskLevel == RiskLevel::Medium ? kWarningAmber : kPrimaryBlue);

        painter.setPen(kTextPrimary);
        painter.drawText(QRect(fullRect.left() + paddingX, y, fullRect.width() - 90, 16),
                         Qt::AlignLeft | Qt::AlignVCenter, item.ruleName);

        painter.setPen(kTextMuted);
        painter.drawText(QRect(fullRect.right() - 68, y, 50, 16),
                         Qt::AlignRight | Qt::AlignVCenter, QString::number(item.count));

        const int barTrackW = fullRect.width() - 2 * paddingX;
        const QRectF trackRect(fullRect.left() + paddingX, y + 20, barTrackW, 8);
        painter.setBrush(QColor(QStringLiteral("#182235")));
        painter.setPen(Qt::NoPen);
        painter.drawRoundedRect(trackRect, 4, 4);

        const double fillW = std::max(6.0, (static_cast<double>(item.count) / maxCount) * barTrackW);
        painter.setBrush(barColor);
        painter.drawRoundedRect(QRectF(trackRect.left(), trackRect.top(), fillW, 8), 4, 4);
    }
}

} // namespace CyberShield

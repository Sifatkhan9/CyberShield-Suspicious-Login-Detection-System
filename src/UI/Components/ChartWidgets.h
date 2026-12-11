#ifndef CHARTWIDGETS_H
#define CHARTWIDGETS_H

#include "Managers/AnalyticsManager.h"

#include <QWidget>
#include <vector>

namespace CyberShield {

/**
 * @brief Custom Qt-painted grouped bar chart displaying daily Successful vs.
 *        Failed login counts.
 */
class LoginActivityChartWidget : public QWidget {
    Q_OBJECT

public:
    explicit LoginActivityChartWidget(QWidget* parent = nullptr);

    void setData(const std::vector<DailyLoginStat>& data);

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    std::vector<DailyLoginStat> m_data;
};

/**
 * @brief Custom Qt-painted donut chart displaying Successful vs. Failed login proportions.
 */
class StatusDonutChartWidget : public QWidget {
    Q_OBJECT

public:
    explicit StatusDonutChartWidget(QWidget* parent = nullptr);

    void setData(int successfulCount, int failedCount);

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    int m_successful = 0;
    int m_failed = 0;
};

/**
 * @brief Custom Qt-painted horizontal bar chart displaying findings grouped by detection rule.
 */
class RuleBreakdownChartWidget : public QWidget {
    Q_OBJECT

public:
    explicit RuleBreakdownChartWidget(QWidget* parent = nullptr);

    void setData(const std::vector<RuleCountStat>& data);

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    std::vector<RuleCountStat> m_data;
};

} // namespace CyberShield

#endif // CHARTWIDGETS_H

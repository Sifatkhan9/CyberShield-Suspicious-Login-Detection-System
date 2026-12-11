#include "UI/Pages/DashboardPage.h"

#include "Managers/DetectionManager.h"
#include "Managers/LogManager.h"
#include "Managers/SettingsManager.h"
#include "Managers/UserManager.h"
#include "UI/Components/StatCard.h"
#include "UI/Components/UiHelpers.h"

#include <QDateTime>
#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLocale>
#include <QMessageBox>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollArea>
#include <QSize>
#include <QStackedWidget>
#include <QStyle>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>

namespace CyberShield {

namespace {
constexpr int kMaxRecentRows = 8;
constexpr int kClockIntervalMs = 30000;

void updateBadgeStyle(QLabel* label, const QString& badgeType) {
    if (!label) {
        return;
    }
    label->setProperty("badge", badgeType);
    label->style()->unpolish(label);
    label->style()->polish(label);
}
} // namespace

DashboardPage::DashboardPage(DashboardManager* externalManager, QWidget* parent)
    : QWidget(parent) {
    if (externalManager) {
        m_manager = externalManager;
    } else {
        m_ownedManager = std::make_unique<DashboardManager>();
        m_manager = m_ownedManager.get();
    }

    setupUi();

    m_clockTimer = new QTimer(this);
    connect(m_clockTimer, &QTimer::timeout, this, &DashboardPage::refreshDashboard);

    SettingsManager initialSettings;
    initialSettings.loadSettings();
    applySettings(initialSettings.settings());

    refreshDashboard();
}

void DashboardPage::setupUi() {
    auto* outerLayout = new QVBoxLayout(this);
    outerLayout->setContentsMargins(0, 0, 0, 0);

    auto* scrollArea = new QScrollArea(this);
    scrollArea->setWidgetResizable(true);
    scrollArea->setFrameShape(QFrame::NoFrame);

    auto* content = new QWidget(scrollArea);
    auto* mainLayout = new QVBoxLayout(content);
    mainLayout->setContentsMargins(28, 24, 28, 28);
    mainLayout->setSpacing(20);

    // ----- A. Page Header -----
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(12);

    auto* headingGroup = new QVBoxLayout();
    headingGroup->setSpacing(4);

    auto* heading = new QLabel(QStringLiteral("Dashboard"), content);
    heading->setObjectName(QStringLiteral("pageHeading"));
    headingGroup->addWidget(heading);

    auto* subtitle = new QLabel(
        QStringLiteral("Monitor authentication activity and security events."), content);
    subtitle->setObjectName(QStringLiteral("pageSubtitle"));
    headingGroup->addWidget(subtitle);

    headerRow->addLayout(headingGroup, 1);

    // Right header controls: System status + Date/Time + Refresh
    m_systemStatusBadge = new QLabel(QStringLiteral("\u25CF  System Active"), content);
    m_systemStatusBadge->setObjectName(QStringLiteral("systemStatusBadge"));
    m_systemStatusBadge->setProperty("badge", QStringLiteral("success"));
    headerRow->addWidget(m_systemStatusBadge, 0, Qt::AlignVCenter);

    m_dateTimeLabel = new QLabel(content);
    m_dateTimeLabel->setObjectName(QStringLiteral("dashboardDateTime"));
    headerRow->addWidget(m_dateTimeLabel, 0, Qt::AlignVCenter);

    auto* refreshButton = new QPushButton(QStringLiteral("  Refresh"), content);
    refreshButton->setObjectName(QStringLiteral("refreshButton"));
    refreshButton->setProperty("variant", QStringLiteral("secondary"));
    refreshButton->setIcon(QIcon(QStringLiteral(":/icons/refresh.svg")));
    refreshButton->setIconSize(QSize(15, 15));
    refreshButton->setCursor(Qt::PointingHandCursor);
    connect(refreshButton, &QPushButton::clicked, this, &DashboardPage::refreshDashboard);
    headerRow->addWidget(refreshButton, 0, Qt::AlignVCenter);

    auto* scanButton = new QPushButton(QStringLiteral("  Run Security Scan"), content);
    scanButton->setObjectName(QStringLiteral("runSecurityScanButton"));
    scanButton->setIcon(QIcon(QStringLiteral(":/icons/alerts.svg")));
    scanButton->setIconSize(QSize(15, 15));
    scanButton->setCursor(Qt::PointingHandCursor);
    connect(scanButton, &QPushButton::clicked, this, &DashboardPage::handleRunSecurityScan);
    headerRow->addWidget(scanButton, 0, Qt::AlignVCenter);

    mainLayout->addLayout(headerRow);

    // ----- B. Four Functional Statistic Cards -----
    auto* cardsRow = new QHBoxLayout();
    cardsRow->setSpacing(16);

    m_totalCard = new StatCard(
        QStringLiteral("Total Login Attempts"),
        QStringLiteral("0"),
        QStringLiteral(":/icons/activity.svg"),
        QStringLiteral("#3B82F6"),
        QStringLiteral("All recorded attempts"),
        content);
    cardsRow->addWidget(m_totalCard);

    m_successCard = new StatCard(
        QStringLiteral("Successful Logins"),
        QStringLiteral("0"),
        QStringLiteral(":/icons/check_circle.svg"),
        QStringLiteral("#22C55E"),
        QStringLiteral("0% of total attempts"),
        content);
    cardsRow->addWidget(m_successCard);

    m_failedCard = new StatCard(
        QStringLiteral("Failed Logins"),
        QStringLiteral("0"),
        QStringLiteral(":/icons/x_circle.svg"),
        QStringLiteral("#EF4444"),
        QStringLiteral("0% of total attempts"),
        content);
    cardsRow->addWidget(m_failedCard);

    m_suspiciousCard = new StatCard(
        QStringLiteral("Suspicious Activities"),
        QStringLiteral("0"),
        QStringLiteral(":/icons/warning.svg"),
        QStringLiteral("#F59E0B"),
        QStringLiteral("Recorded security alerts"),
        content);
    cardsRow->addWidget(m_suspiciousCard);

    mainLayout->addLayout(cardsRow);

    // ----- C & D. Recent Login Activity + Security Overview -----
    auto* middleRow = new QHBoxLayout();
    middleRow->setSpacing(18);

    middleRow->addWidget(createRecentActivityCard(), 14);
    middleRow->addWidget(createSecurityOverviewCard(), 7);

    mainLayout->addLayout(middleRow);

    // ----- E. Quick Actions -----
    mainLayout->addWidget(createQuickActionsCard());
    mainLayout->addStretch(1);

    scrollArea->setWidget(content);
    outerLayout->addWidget(scrollArea);
}

QFrame* DashboardPage::createRecentActivityCard() {
    auto* card = new QFrame(this);
    card->setProperty("card", true);

    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(20, 18, 20, 20);
    layout->setSpacing(14);

    // Card header with title + View All button
    auto* headerRow = new QHBoxLayout();
    auto* titleGroup = new QVBoxLayout();
    titleGroup->setSpacing(2);

    auto* title = new QLabel(QStringLiteral("Recent Login Activity"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    titleGroup->addWidget(title);

    m_recentCountLabel = new QLabel(QStringLiteral("Showing latest records"), card);
    m_recentCountLabel->setObjectName(QStringLiteral("mutedText"));
    titleGroup->addWidget(m_recentCountLabel);

    headerRow->addLayout(titleGroup, 1);

    auto* viewAllBtn = new QPushButton(QStringLiteral("View All"), card);
    viewAllBtn->setObjectName(QStringLiteral("viewAllButton"));
    viewAllBtn->setProperty("variant", QStringLiteral("secondary"));
    viewAllBtn->setCursor(Qt::PointingHandCursor);
    connect(viewAllBtn, &QPushButton::clicked, this, [this]() {
        emit navigateToPage(PageId::LoginRecords);
    });
    headerRow->addWidget(viewAllBtn, 0, Qt::AlignVCenter);

    layout->addLayout(headerRow);

    // Stacked container: Index 0 = Empty state, Index 1 = Table
    m_recentContentStack = new QStackedWidget(card);

    auto* emptyFrame = new QFrame(m_recentContentStack);
    emptyFrame->setObjectName(QStringLiteral("emptyStateBox"));
    emptyFrame->setMinimumHeight(230);
    auto* emptyLayout = new QVBoxLayout(emptyFrame);
    emptyLayout->setAlignment(Qt::AlignCenter);
    emptyLayout->setSpacing(8);

    auto* emptyTitle = new QLabel(QStringLiteral("No Login Records Yet"), emptyFrame);
    emptyTitle->setObjectName(QStringLiteral("sectionTitle"));
    emptyTitle->setAlignment(Qt::AlignCenter);
    emptyLayout->addWidget(emptyTitle);

    auto* emptyDesc = new QLabel(
        QStringLiteral("No authentication entries were found in data/logins.txt.\n"
                       "Add login records (or copy sample lines from data/demo_logins.txt) "
                       "and click Refresh."),
        emptyFrame);
    emptyDesc->setObjectName(QStringLiteral("mutedText"));
    emptyDesc->setAlignment(Qt::AlignCenter);
    emptyDesc->setWordWrap(true);
    emptyLayout->addWidget(emptyDesc);

    m_recentContentStack->addWidget(emptyFrame);

    m_recentTable = new QTableWidget(m_recentContentStack);
    m_recentTable->setObjectName(QStringLiteral("recentActivityTable"));
    UiHelpers::configureStandardTable(
        m_recentTable,
        {QStringLiteral("Username"), QStringLiteral("Date"), QStringLiteral("Time"),
         QStringLiteral("IP Address"), QStringLiteral("Login Status"),
         QStringLiteral("Risk Status")});
    m_recentTable->setMinimumHeight(240);
    m_recentContentStack->addWidget(m_recentTable);

    layout->addWidget(m_recentContentStack);
    return card;
}

QFrame* DashboardPage::createSecurityOverviewCard() {
    auto* card = new QFrame(this);
    card->setProperty("card", true);

    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(20, 18, 20, 20);
    layout->setSpacing(14);

    // Header + overall status pill
    auto* headerRow = new QHBoxLayout();
    auto* title = new QLabel(QStringLiteral("Security Overview"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    headerRow->addWidget(title);
    headerRow->addStretch(1);

    m_securityStatusBadge = new QLabel(QStringLiteral("Secure"), card);
    m_securityStatusBadge->setObjectName(QStringLiteral("securityStatusBadge"));
    m_securityStatusBadge->setProperty("badge", QStringLiteral("success"));
    headerRow->addWidget(m_securityStatusBadge);

    layout->addLayout(headerRow);

    layout->addWidget(createProgressRow(
        QStringLiteral("Successful Logins"),
        QStringLiteral("#22C55E"),
        m_successBreakdownValue,
        m_successBreakdownBar,
        card));

    layout->addWidget(createProgressRow(
        QStringLiteral("Failed Logins"),
        QStringLiteral("#F59E0B"),
        m_failedBreakdownValue,
        m_failedBreakdownBar,
        card));

    layout->addWidget(createProgressRow(
        QStringLiteral("Suspicious Activities"),
        QStringLiteral("#EF4444"),
        m_suspiciousBreakdownValue,
        m_suspiciousBreakdownBar,
        card));

    layout->addStretch(1);

    auto* divider = new QFrame(card);
    divider->setObjectName(QStringLiteral("divider"));
    divider->setFrameShape(QFrame::HLine);
    layout->addWidget(divider);

    m_securitySummaryLabel = new QLabel(card);
    m_securitySummaryLabel->setObjectName(QStringLiteral("mutedText"));
    m_securitySummaryLabel->setWordWrap(true);
    layout->addWidget(m_securitySummaryLabel);

    return card;
}

QFrame* DashboardPage::createQuickActionsCard() {
    auto* card = new QFrame(this);
    card->setProperty("card", true);

    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(20, 18, 20, 18);
    layout->setSpacing(12);

    auto* title = new QLabel(QStringLiteral("Quick Actions"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    layout->addWidget(title);

    auto* btnRow = new QHBoxLayout();
    btnRow->setSpacing(12);

    auto addShortcut = [&](const QString& text, const QString& iconPath,
                           const QString& objName, PageId target) {
        auto* btn = new QPushButton(QStringLiteral("  ") + text, card);
        btn->setObjectName(objName);
        btn->setProperty("variant", QStringLiteral("secondary"));
        btn->setIcon(QIcon(iconPath));
        btn->setIconSize(QSize(16, 16));
        btn->setMinimumHeight(40);
        btn->setCursor(Qt::PointingHandCursor);
        connect(btn, &QPushButton::clicked, this, [this, target]() {
            emit navigateToPage(target);
        });
        btnRow->addWidget(btn, 1);
    };

    addShortcut(QStringLiteral("View Login Records"),
                QStringLiteral(":/icons/login_records.svg"),
                QStringLiteral("quickActionLoginRecords"),
                PageId::LoginRecords);

    addShortcut(QStringLiteral("Manage Users"),
                QStringLiteral(":/icons/users.svg"),
                QStringLiteral("quickActionManageUsers"),
                PageId::UserManagement);

    addShortcut(QStringLiteral("View Security Alerts"),
                QStringLiteral(":/icons/alerts.svg"),
                QStringLiteral("quickActionSecurityAlerts"),
                PageId::SecurityAlerts);

    addShortcut(QStringLiteral("Generate Report"),
                QStringLiteral(":/icons/reports.svg"),
                QStringLiteral("quickActionGenerateReport"),
                PageId::Reports);

    layout->addLayout(btnRow);
    return card;
}

QWidget* DashboardPage::createProgressRow(const QString& label,
                                          const QString& barColorHex,
                                          QLabel*& valueLabelOut,
                                          QProgressBar*& barOut,
                                          QWidget* parent) {
    auto* container = new QWidget(parent);
    auto* layout = new QVBoxLayout(container);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(6);

    auto* topRow = new QHBoxLayout();
    auto* dot = new QLabel(QStringLiteral("\u25CF"), container);
    dot->setStyleSheet(QStringLiteral("color: %1; font-size: 10px;").arg(barColorHex));
    topRow->addWidget(dot);

    auto* nameLabel = new QLabel(label, container);
    nameLabel->setObjectName(QStringLiteral("profileName"));
    topRow->addWidget(nameLabel);
    topRow->addStretch(1);

    valueLabelOut = new QLabel(QStringLiteral("0"), container);
    valueLabelOut->setObjectName(QStringLiteral("mutedText"));
    topRow->addWidget(valueLabelOut);
    layout->addLayout(topRow);

    barOut = new QProgressBar(container);
    barOut->setRange(0, 100);
    barOut->setValue(0);
    barOut->setTextVisible(false);
    barOut->setFixedHeight(8);
    barOut->setStyleSheet(
        QStringLiteral("QProgressBar { background-color: #111827; border: none; border-radius: 4px; }"
                       "QProgressBar::chunk { background-color: %1; border-radius: 4px; }")
            .arg(barColorHex));
    layout->addWidget(barOut);

    return container;
}

void DashboardPage::applySettings(const AppSettings& settings) {
    m_dateFormat = settings.dateFormat;
    m_use24HourTime = settings.use24HourTime;
    updateDateTimeLabel();

    if (m_clockTimer) {
        if (settings.dashboardRefreshSeconds > 0) {
            m_clockTimer->start(settings.dashboardRefreshSeconds * 1000);
        } else {
            m_clockTimer->stop();
        }
    }
}

void DashboardPage::updateDateTimeLabel() {
    if (!m_dateTimeLabel) {
        return;
    }
    const QDateTime now = QDateTime::currentDateTime();
    const QString timeFmt = m_use24HourTime ? QStringLiteral("HH:mm") : QStringLiteral("hh:mm AP");
    m_dateTimeLabel->setText(
        QStringLiteral("%1  \u2022  %2")
            .arg(now.date().toString(m_dateFormat), now.time().toString(timeFmt)));
}

void DashboardPage::refreshDashboard() {
    updateDateTimeLabel();
    if (!m_manager) {
        return;
    }

    const DashboardSummary summary = m_manager->loadSummary(kMaxRecentRows);
    applySummaryToUi(summary);
}

void DashboardPage::applySummaryToUi(const DashboardSummary& summary) {
    const QLocale locale;

    // System status indicator
    if (summary.loginsFileAvailable) {
        m_systemStatusBadge->setText(QStringLiteral("\u25CF  Monitoring Active"));
        updateBadgeStyle(m_systemStatusBadge, QStringLiteral("success"));
    } else {
        m_systemStatusBadge->setText(QStringLiteral("\u25CF  Data File Missing"));
        updateBadgeStyle(m_systemStatusBadge, QStringLiteral("warning"));
    }

    // KPI Cards
    const int total = summary.totalLoginAttempts;
    const int successPct = (total > 0) ? qRound((summary.successfulLogins * 100.0) / total) : 0;
    const int failedPct = (total > 0) ? qRound((summary.failedLogins * 100.0) / total) : 0;

    m_totalCard->setValue(locale.toString(total));
    m_totalCard->setCaption(total == 0
                                ? QStringLiteral("No login records found")
                                : QStringLiteral("From local logins.txt"));

    m_successCard->setValue(locale.toString(summary.successfulLogins));
    m_successCard->setCaption(QStringLiteral("%1% of total attempts").arg(successPct));

    m_failedCard->setValue(locale.toString(summary.failedLogins));
    m_failedCard->setCaption(QStringLiteral("%1% of total attempts").arg(failedPct));

    m_suspiciousCard->setValue(locale.toString(summary.suspiciousActivities));
    m_suspiciousCard->setCaption(
        summary.suspiciousActivities == 0
            ? QStringLiteral("No unresolved findings")
            : QStringLiteral("High: %1  \u2022  Medium: %2")
                  .arg(summary.highRiskFindings)
                  .arg(summary.mediumRiskFindings));

    // Recent Login Activity
    populateRecentTable(summary.recentLogins);

    // Security Overview
    m_securityStatusBadge->setText(summary.securityStatusLabel);
    switch (summary.securityLevel) {
        case SecurityLevel::Secure:
            updateBadgeStyle(m_securityStatusBadge, QStringLiteral("success"));
            break;
        case SecurityLevel::AttentionRequired:
            updateBadgeStyle(m_securityStatusBadge, QStringLiteral("warning"));
            break;
        case SecurityLevel::HighRisk:
            updateBadgeStyle(m_securityStatusBadge, QStringLiteral("danger"));
            break;
    }

    m_successBreakdownValue->setText(
        QStringLiteral("%1 (%2%)").arg(locale.toString(summary.successfulLogins)).arg(successPct));
    m_successBreakdownBar->setValue(successPct);

    m_failedBreakdownValue->setText(
        QStringLiteral("%1 (%2%)").arg(locale.toString(summary.failedLogins)).arg(failedPct));
    m_failedBreakdownBar->setValue(failedPct);

    const int suspiciousPct =
        (total > 0)
            ? std::min(100, qRound((summary.suspiciousActivities * 100.0) / total))
            : (summary.suspiciousActivities > 0 ? 100 : 0);
    m_suspiciousBreakdownValue->setText(
        QStringLiteral("%1 (H:%2 / M:%3)")
            .arg(locale.toString(summary.suspiciousActivities))
            .arg(summary.highRiskFindings)
            .arg(summary.mediumRiskFindings));
    m_suspiciousBreakdownBar->setValue(suspiciousPct);

    m_securitySummaryLabel->setText(summary.securitySummaryText);
}

void DashboardPage::handleRunSecurityScan() {
    LogManager logManager(m_manager ? m_manager->loginsFilePath() : QString());
    UserManager userManager;
    DetectionManager detectionManager(m_manager ? m_manager->findingsFilePath() : QString());

    const ScanResult result = detectionManager.runSecurityScan(logManager, userManager);
    if (!result.success) {
        QMessageBox::warning(
            this,
            QStringLiteral("Security Scan Failed"),
            result.errorMessage);
        return;
    }

    refreshDashboard();
    emit scanCompleted();

    QMessageBox::information(
        this,
        QStringLiteral("Security Scan Completed"),
        QStringLiteral("Security scan completed successfully.\n\n"
                       "\u2022  Records analyzed: %1\n"
                       "\u2022  New findings generated: %2\n"
                       "\u2022  Unresolved High-Risk findings: %3\n"
                       "\u2022  Unresolved Medium-Risk findings: %4\n"
                       "\u2022  Total stored findings: %5")
            .arg(result.recordsAnalyzed)
            .arg(result.newFindingsGenerated)
            .arg(result.highRiskFindings)
            .arg(result.mediumRiskFindings)
            .arg(result.totalFindings));
}

void DashboardPage::populateRecentTable(const std::vector<LoginActivityItem>& records) {
    m_recentTable->clearContents();
    m_recentTable->setRowCount(0);

    if (records.empty()) {
        m_recentCountLabel->setText(QStringLiteral("0 records available"));
        m_recentContentStack->setCurrentIndex(0);
        return;
    }

    m_recentCountLabel->setText(
        QStringLiteral("Showing %1 newest record(s)").arg(records.size()));
    m_recentTable->setRowCount(static_cast<int>(records.size()));

    for (int i = 0; i < static_cast<int>(records.size()); ++i) {
        const auto& rec = records[static_cast<size_t>(i)];

        m_recentTable->setItem(i, 0, new QTableWidgetItem(rec.username));
        m_recentTable->setItem(i, 1, new QTableWidgetItem(rec.date));
        m_recentTable->setItem(i, 2, new QTableWidgetItem(rec.time));

        // Do not invent IP address or risk status if not stored in the file
        const QString ipDisplay =
            rec.ipAddress.isEmpty() ? QStringLiteral("\u2014") : rec.ipAddress;
        auto* ipItem = new QTableWidgetItem(ipDisplay);
        if (rec.ipAddress.isEmpty()) {
            ipItem->setForeground(QColor(QStringLiteral("#94A3B8")));
        }
        m_recentTable->setItem(i, 3, ipItem);

        const bool isSuccess = (rec.loginStatus == QStringLiteral("SUCCESS"));
        m_recentTable->setCellWidget(
            i, 4,
            UiHelpers::createStatusBadgeCell(
                rec.loginStatus,
                isSuccess ? QStringLiteral("success") : QStringLiteral("danger"),
                m_recentTable));

        if (rec.riskStatus.isEmpty()) {
            auto* riskItem = new QTableWidgetItem(QStringLiteral("\u2014"));
            riskItem->setForeground(QColor(QStringLiteral("#94A3B8")));
            m_recentTable->setItem(i, 5, riskItem);
        } else {
            const QString upper = rec.riskStatus.toUpper();
            QString riskBadge = QStringLiteral("info");
            if (upper == QStringLiteral("HIGH")) {
                riskBadge = QStringLiteral("danger");
            } else if (upper == QStringLiteral("MEDIUM")) {
                riskBadge = QStringLiteral("warning");
            } else if (upper == QStringLiteral("LOW") || upper == QStringLiteral("NORMAL")) {
                riskBadge = QStringLiteral("success");
            }
            m_recentTable->setCellWidget(
                i, 5, UiHelpers::createStatusBadgeCell(upper, riskBadge, m_recentTable));
        }
    }

    m_recentContentStack->setCurrentIndex(1);
}

} // namespace CyberShield

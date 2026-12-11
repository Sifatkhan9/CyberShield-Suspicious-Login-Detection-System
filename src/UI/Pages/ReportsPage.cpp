#include "UI/Pages/ReportsPage.h"

#include "UI/Components/ChartWidgets.h"
#include "UI/Components/StatCard.h"
#include "UI/Components/UiHelpers.h"

#include <QComboBox>
#include <QDate>
#include <QDateEdit>
#include <QDateTime>
#include <QFileDialog>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLocale>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollArea>
#include <QStackedWidget>
#include <QStyle>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

namespace CyberShield {

ReportsPage::ReportsPage(AnalyticsManager* externalManager, QWidget* parent)
    : QWidget(parent) {
    if (externalManager) {
        m_manager = externalManager;
    } else {
        m_ownedManager = std::make_unique<AnalyticsManager>();
        m_manager = m_ownedManager.get();
    }

    setupUi();
    generateReport();
}

void ReportsPage::setupUi() {
    auto* outerLayout = new QVBoxLayout(this);
    outerLayout->setContentsMargins(0, 0, 0, 0);

    auto* scrollArea = new QScrollArea(this);
    scrollArea->setWidgetResizable(true);
    scrollArea->setFrameShape(QFrame::NoFrame);

    auto* content = new QWidget(scrollArea);
    auto* mainLayout = new QVBoxLayout(content);
    mainLayout->setContentsMargins(28, 24, 28, 28);
    mainLayout->setSpacing(20);

    // ----- Header Row -----
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(12);

    auto* headingGroup = new QVBoxLayout();
    headingGroup->setSpacing(4);

    auto* heading = new QLabel(QStringLiteral("Reports & Analytics"), content);
    heading->setObjectName(QStringLiteral("pageHeading"));
    headingGroup->addWidget(heading);

    auto* subtitle = new QLabel(
        QStringLiteral("Analyze authentication activity, monitor security trends, and generate security reports."),
        content);
    subtitle->setObjectName(QStringLiteral("pageSubtitle"));
    headingGroup->addWidget(subtitle);

    headerRow->addLayout(headingGroup, 1);

    auto* exportCsvBtn = new QPushButton(QStringLiteral("Export CSV"), content);
    exportCsvBtn->setObjectName(QStringLiteral("exportCsvButton"));
    exportCsvBtn->setProperty("variant", QStringLiteral("secondary"));
    exportCsvBtn->setCursor(Qt::PointingHandCursor);
    connect(exportCsvBtn, &QPushButton::clicked, this, &ReportsPage::handleExportCsv);
    headerRow->addWidget(exportCsvBtn, 0, Qt::AlignVCenter);

    auto* exportPdfBtn = new QPushButton(QStringLiteral("Export PDF"), content);
    exportPdfBtn->setObjectName(QStringLiteral("exportPdfButton"));
    exportPdfBtn->setCursor(Qt::PointingHandCursor);
    connect(exportPdfBtn, &QPushButton::clicked, this, &ReportsPage::handleExportPdf);
    headerRow->addWidget(exportPdfBtn, 0, Qt::AlignVCenter);

    mainLayout->addLayout(headerRow);

    // ----- A. Filters Card -----
    mainLayout->addWidget(createFiltersCard(content));

    // ----- B. Four Analytics Summary Cards -----
    auto* cardsRow = new QHBoxLayout();
    cardsRow->setSpacing(16);

    m_totalLoginsCard = new StatCard(
        QStringLiteral("Total Login Attempts"), QStringLiteral("0"),
        QStringLiteral(":/icons/activity.svg"), QStringLiteral("#3B82F6"),
        QStringLiteral("Selected period"), content);
    cardsRow->addWidget(m_totalLoginsCard);

    m_successLoginsCard = new StatCard(
        QStringLiteral("Successful Logins"), QStringLiteral("0"),
        QStringLiteral(":/icons/check_circle.svg"), QStringLiteral("#22C55E"),
        QStringLiteral("0.0% of attempts"), content);
    cardsRow->addWidget(m_successLoginsCard);

    m_failedLoginsCard = new StatCard(
        QStringLiteral("Failed Logins"), QStringLiteral("0"),
        QStringLiteral(":/icons/x_circle.svg"), QStringLiteral("#EF4444"),
        QStringLiteral("0.0% of attempts"), content);
    cardsRow->addWidget(m_failedLoginsCard);

    m_suspiciousCard = new StatCard(
        QStringLiteral("Suspicious Activities"), QStringLiteral("0"),
        QStringLiteral(":/icons/warning.svg"), QStringLiteral("#F59E0B"),
        QStringLiteral("Findings in period"), content);
    cardsRow->addWidget(m_suspiciousCard);

    mainLayout->addLayout(cardsRow);

    // ----- C. Charts Row 1: Login Activity + Status Distribution -----
    auto* chartsRow1 = new QHBoxLayout();
    chartsRow1->setSpacing(18);

    auto* activityCard = new QFrame(content);
    activityCard->setProperty("card", true);
    auto* actLayout = new QVBoxLayout(activityCard);
    actLayout->setContentsMargins(20, 18, 20, 18);
    actLayout->setSpacing(10);
    auto* actTitle = new QLabel(QStringLiteral("Login Activity Over Time"), activityCard);
    actTitle->setObjectName(QStringLiteral("sectionTitle"));
    actLayout->addWidget(actTitle);
    m_activityChart = new LoginActivityChartWidget(activityCard);
    actLayout->addWidget(m_activityChart);
    chartsRow1->addWidget(activityCard, 13);

    auto* donutCard = new QFrame(content);
    donutCard->setProperty("card", true);
    auto* donutLayout = new QVBoxLayout(donutCard);
    donutLayout->setContentsMargins(20, 18, 20, 18);
    donutLayout->setSpacing(10);
    auto* donutTitle = new QLabel(QStringLiteral("Login Status Distribution"), donutCard);
    donutTitle->setObjectName(QStringLiteral("sectionTitle"));
    donutLayout->addWidget(donutTitle);
    m_donutChart = new StatusDonutChartWidget(donutCard);
    donutLayout->addWidget(m_donutChart);
    chartsRow1->addWidget(donutCard, 7);

    mainLayout->addLayout(chartsRow1);

    // ----- D. Suspicious Activity Analysis Row -----
    auto* chartsRow2 = new QHBoxLayout();
    chartsRow2->setSpacing(18);

    auto* ruleCard = new QFrame(content);
    ruleCard->setProperty("card", true);
    auto* ruleLayout = new QVBoxLayout(ruleCard);
    ruleLayout->setContentsMargins(20, 18, 20, 18);
    ruleLayout->setSpacing(10);
    auto* ruleTitle = new QLabel(QStringLiteral("Suspicious Findings by Detection Rule"), ruleCard);
    ruleTitle->setObjectName(QStringLiteral("sectionTitle"));
    ruleLayout->addWidget(ruleTitle);
    m_ruleChart = new RuleBreakdownChartWidget(ruleCard);
    ruleLayout->addWidget(m_ruleChart);
    chartsRow2->addWidget(ruleCard, 12);

    chartsRow2->addWidget(createSecuritySummaryCard(content), 8);
    mainLayout->addLayout(chartsRow2);

    // ----- E. Top Active Users Table -----
    mainLayout->addWidget(createUserActivityCard(content));
    mainLayout->addStretch(1);

    scrollArea->setWidget(content);
    outerLayout->addWidget(scrollArea);
}

QFrame* ReportsPage::createFiltersCard(QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setProperty("card", true);
    auto* vBox = new QVBoxLayout(card);
    vBox->setContentsMargins(16, 14, 16, 14);
    vBox->setSpacing(10);

    auto* row1 = new QHBoxLayout();
    row1->setSpacing(12);

    auto* rangeLbl = new QLabel(QStringLiteral("Date Range:"), card);
    rangeLbl->setObjectName(QStringLiteral("mutedText"));
    row1->addWidget(rangeLbl);

    m_presetCombo = new QComboBox(card);
    m_presetCombo->setObjectName(QStringLiteral("reportPresetCombo"));
    m_presetCombo->addItems({
        QStringLiteral("Today"),
        QStringLiteral("Last 7 Days"),
        QStringLiteral("Last 30 Days"),
        QStringLiteral("Last 90 Days"),
        QStringLiteral("Custom Range")
    });
    m_presetCombo->setCurrentIndex(2); // Last 30 Days
    m_presetCombo->setMinimumWidth(145);
    connect(m_presetCombo, &QComboBox::currentIndexChanged,
            this, &ReportsPage::handlePresetChanged);
    row1->addWidget(m_presetCombo);

    m_fromDateEdit = new QDateEdit(QDate::currentDate().addDays(-29), card);
    m_fromDateEdit->setObjectName(QStringLiteral("reportFromDate"));
    m_fromDateEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    m_fromDateEdit->setCalendarPopup(true);
    m_fromDateEdit->setEnabled(false);
    row1->addWidget(m_fromDateEdit);

    auto* toLbl = new QLabel(QStringLiteral("to"), card);
    toLbl->setObjectName(QStringLiteral("mutedText"));
    row1->addWidget(toLbl);

    m_toDateEdit = new QDateEdit(QDate::currentDate(), card);
    m_toDateEdit->setObjectName(QStringLiteral("reportToDate"));
    m_toDateEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    m_toDateEdit->setCalendarPopup(true);
    m_toDateEdit->setEnabled(false);
    row1->addWidget(m_toDateEdit);

    auto* catLbl = new QLabel(QStringLiteral("Category:"), card);
    catLbl->setObjectName(QStringLiteral("mutedText"));
    row1->addWidget(catLbl);

    m_categoryCombo = new QComboBox(card);
    m_categoryCombo->setObjectName(QStringLiteral("reportCategoryCombo"));
    m_categoryCombo->addItems({
        QStringLiteral("Login Activity"),
        QStringLiteral("Failed Login Analysis"),
        QStringLiteral("Suspicious Activity"),
        QStringLiteral("User Activity"),
        QStringLiteral("Security Alerts")
    });
    m_categoryCombo->setMinimumWidth(165);
    row1->addWidget(m_categoryCombo);

    row1->addStretch(1);

    auto* resetBtn = new QPushButton(QStringLiteral("Reset Filters"), card);
    resetBtn->setObjectName(QStringLiteral("resetReportFiltersButton"));
    resetBtn->setProperty("variant", QStringLiteral("secondary"));
    resetBtn->setCursor(Qt::PointingHandCursor);
    connect(resetBtn, &QPushButton::clicked, this, &ReportsPage::resetFilters);
    row1->addWidget(resetBtn);

    auto* genBtn = new QPushButton(QStringLiteral("Generate Report"), card);
    genBtn->setObjectName(QStringLiteral("generateReportButton"));
    genBtn->setCursor(Qt::PointingHandCursor);
    connect(genBtn, &QPushButton::clicked, this, &ReportsPage::generateReport);
    row1->addWidget(genBtn);

    vBox->addLayout(row1);

    m_noticeLabel = new QLabel(card);
    m_noticeLabel->setObjectName(QStringLiteral("mutedText"));
    m_noticeLabel->setWordWrap(true);
    m_noticeLabel->setVisible(false);
    vBox->addWidget(m_noticeLabel);

    return card;
}

QFrame* ReportsPage::createSecuritySummaryCard(QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setProperty("card", true);

    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(20, 18, 20, 18);
    layout->setSpacing(12);

    auto* headerRow = new QHBoxLayout();
    auto* title = new QLabel(QStringLiteral("Security Findings Summary"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    headerRow->addWidget(title);
    headerRow->addStretch(1);

    m_overallStatusBadge = new QLabel(QStringLiteral("Secure"), card);
    m_overallStatusBadge->setProperty("badge", QStringLiteral("success"));
    headerRow->addWidget(m_overallStatusBadge);
    layout->addLayout(headerRow);

    auto* form = new QFormLayout();
    form->setHorizontalSpacing(18);
    form->setVerticalSpacing(9);

    auto addMetric = [&](const QString& label, QLabel*& outVal) {
        outVal = new QLabel(QStringLiteral("0"), card);
        outVal->setObjectName(QStringLiteral("profileName"));
        form->addRow(label, outVal);
    };

    addMetric(QStringLiteral("Total Findings:"), m_totalFindingsVal);
    addMetric(QStringLiteral("High-Risk Findings:"), m_highFindingsVal);
    addMetric(QStringLiteral("Medium-Risk Findings:"), m_mediumFindingsVal);
    addMetric(QStringLiteral("Unresolved Alerts:"), m_unresolvedVal);
    addMetric(QStringLiteral("Resolved Alerts:"), m_resolvedVal);
    layout->addLayout(form);

    layout->addStretch(1);

    auto* divider = new QFrame(card);
    divider->setObjectName(QStringLiteral("divider"));
    divider->setFrameShape(QFrame::HLine);
    layout->addWidget(divider);

    m_periodSummaryLabel = new QLabel(card);
    m_periodSummaryLabel->setObjectName(QStringLiteral("mutedText"));
    m_periodSummaryLabel->setWordWrap(true);
    layout->addWidget(m_periodSummaryLabel);

    return card;
}

QFrame* ReportsPage::createUserActivityCard(QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setProperty("card", true);

    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(20, 18, 20, 18);
    layout->setSpacing(12);

    auto* headerRow = new QHBoxLayout();
    auto* title = new QLabel(QStringLiteral("Top Active Usernames"), card);
    title->setObjectName(QStringLiteral("sectionTitle"));
    headerRow->addWidget(title);
    headerRow->addStretch(1);

    auto* sub = new QLabel(QStringLiteral("Sorted by total login attempts (Top 10)"), card);
    sub->setObjectName(QStringLiteral("mutedText"));
    headerRow->addWidget(sub);
    layout->addLayout(headerRow);

    m_usersStack = new QStackedWidget(card);

    auto* emptyBox = new QFrame(m_usersStack);
    emptyBox->setObjectName(QStringLiteral("emptyStateBox"));
    emptyBox->setMinimumHeight(140);
    auto* emptyLayout = new QVBoxLayout(emptyBox);
    emptyLayout->setAlignment(Qt::AlignCenter);
    auto* emptyLbl = new QLabel(
        QStringLiteral("No user login activity recorded in the selected date range."), emptyBox);
    emptyLbl->setObjectName(QStringLiteral("mutedText"));
    emptyLayout->addWidget(emptyLbl);
    m_usersStack->addWidget(emptyBox);

    m_usersTable = new QTableWidget(m_usersStack);
    m_usersTable->setObjectName(QStringLiteral("reportTopUsersTable"));
    UiHelpers::configureStandardTable(
        m_usersTable,
        {QStringLiteral("Username"), QStringLiteral("Account Type"),
         QStringLiteral("Total Attempts"), QStringLiteral("Successful"),
         QStringLiteral("Failed"), QStringLiteral("Suspicious Findings")});
    m_usersTable->setMinimumHeight(200);
    m_usersStack->addWidget(m_usersTable);

    layout->addWidget(m_usersStack);
    return card;
}

void ReportsPage::handlePresetChanged(int index) {
    const bool isCustom = (index == static_cast<int>(DateRangePreset::CustomRange));
    m_fromDateEdit->setEnabled(isCustom);
    m_toDateEdit->setEnabled(isCustom);
}

void ReportsPage::resetFilters() {
    m_presetCombo->setCurrentIndex(2); // Last 30 Days
    m_categoryCombo->setCurrentIndex(0);
    m_fromDateEdit->setDate(QDate::currentDate().addDays(-29));
    m_toDateEdit->setDate(QDate::currentDate());
    m_fromDateEdit->setEnabled(false);
    m_toDateEdit->setEnabled(false);
    generateReport();
}

void ReportsPage::generateReport() {
    if (!m_manager) {
        return;
    }

    ReportFilter filter;
    filter.preset = static_cast<DateRangePreset>(m_presetCombo->currentIndex());
    filter.category = static_cast<ReportCategory>(m_categoryCombo->currentIndex());
    filter.fromDate = m_fromDateEdit->date();
    filter.toDate = m_toDateEdit->date();

    QString errorMessage;
    const AnalyticsReport report = m_manager->generateReport(filter, &errorMessage);
    if (!errorMessage.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Invalid Report Filter"), errorMessage);
        return;
    }

    m_currentReport = report;
    applyReportToUi(report);
}

void ReportsPage::applyReportToUi(const AnalyticsReport& report) {
    const QLocale locale;

    // Notice banner for empty period or excluded invalid timestamps
    QStringList notices;
    if (report.totalLoginAttempts == 0 && report.totalFindings == 0) {
        notices.append(QStringLiteral("No login records or security findings exist for %1 to %2.")
                           .arg(report.effectiveFromDate.toString(QStringLiteral("yyyy-MM-dd")),
                                report.effectiveToDate.toString(QStringLiteral("yyyy-MM-dd"))));
    }
    if (report.invalidTimestampRecordsExcluded > 0) {
        notices.append(QStringLiteral("%1 record(s) with invalid dates were excluded from date-based charts.")
                           .arg(report.invalidTimestampRecordsExcluded));
    }
    if (notices.isEmpty()) {
        m_noticeLabel->setVisible(false);
    } else {
        m_noticeLabel->setText(notices.join(QStringLiteral("  ")));
        m_noticeLabel->setVisible(true);
    }

    // KPI Cards
    m_totalLoginsCard->setValue(locale.toString(report.totalLoginAttempts));
    m_successLoginsCard->setValue(locale.toString(report.successfulLogins));
    m_successLoginsCard->setCaption(
        QStringLiteral("%1% of attempts").arg(QString::number(report.successPercentage, 'f', 1)));

    m_failedLoginsCard->setValue(locale.toString(report.failedLogins));
    m_failedLoginsCard->setCaption(
        QStringLiteral("%1% of attempts").arg(QString::number(report.failedPercentage, 'f', 1)));

    m_suspiciousCard->setValue(locale.toString(report.totalFindings));
    m_suspiciousCard->setCaption(
        QStringLiteral("High: %1  \u2022  Medium: %2")
            .arg(report.highRiskFindings)
            .arg(report.mediumRiskFindings));

    // Charts
    m_activityChart->setData(report.dailyActivity);
    m_donutChart->setData(report.successfulLogins, report.failedLogins);
    m_ruleChart->setData(report.findingsByRule);

    // Security summary card
    m_overallStatusBadge->setText(report.overallSecurityStatus);
    QString badgeType = QStringLiteral("success");
    if (report.overallSecurityStatus == QStringLiteral("High Risk")) {
        badgeType = QStringLiteral("danger");
    } else if (report.overallSecurityStatus == QStringLiteral("Attention Required")) {
        badgeType = QStringLiteral("warning");
    }
    m_overallStatusBadge->setProperty("badge", badgeType);
    m_overallStatusBadge->style()->unpolish(m_overallStatusBadge);
    m_overallStatusBadge->style()->polish(m_overallStatusBadge);

    m_totalFindingsVal->setText(locale.toString(report.totalFindings));
    m_highFindingsVal->setText(locale.toString(report.highRiskFindings));
    m_mediumFindingsVal->setText(locale.toString(report.mediumRiskFindings));
    m_unresolvedVal->setText(locale.toString(report.unresolvedAlerts));
    m_resolvedVal->setText(locale.toString(report.resolvedAlerts));
    m_periodSummaryLabel->setText(
        QStringLiteral("Period: %1 to %2  \u2022  Generated: %3")
            .arg(report.effectiveFromDate.toString(QStringLiteral("yyyy-MM-dd")),
                 report.effectiveToDate.toString(QStringLiteral("yyyy-MM-dd")),
                 report.generatedAt));

    // Top Active Users table
    if (report.topUsers.empty()) {
        m_usersTable->setRowCount(0);
        m_usersStack->setCurrentIndex(0);
    } else {
        m_usersTable->setRowCount(static_cast<int>(report.topUsers.size()));
        for (int r = 0; r < static_cast<int>(report.topUsers.size()); ++r) {
            const auto& u = report.topUsers[static_cast<size_t>(r)];
            m_usersTable->setItem(r, 0, new QTableWidgetItem(u.username));
            m_usersTable->setCellWidget(
                r, 1,
                UiHelpers::createStatusBadgeCell(
                    u.isRegistered ? QStringLiteral("REGISTERED") : QStringLiteral("UNKNOWN"),
                    u.isRegistered ? QStringLiteral("info") : QStringLiteral("danger"),
                    m_usersTable));
            m_usersTable->setItem(r, 2, new QTableWidgetItem(QString::number(u.totalAttempts)));
            m_usersTable->setItem(r, 3, new QTableWidgetItem(QString::number(u.successfulAttempts)));
            m_usersTable->setItem(r, 4, new QTableWidgetItem(QString::number(u.failedAttempts)));
            m_usersTable->setItem(r, 5, new QTableWidgetItem(QString::number(u.suspiciousFindings)));
        }
        m_usersStack->setCurrentIndex(1);
    }
}

void ReportsPage::handleExportCsv() {
    const QString suggested = QStringLiteral("CyberShield_Report_%1.csv")
                                  .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmm")));
    const QString filePath = QFileDialog::getSaveFileName(
        this, QStringLiteral("Export Report to CSV"), suggested,
        QStringLiteral("CSV Files (*.csv)"));
    if (filePath.isEmpty()) {
        return;
    }

    QString err;
    if (!AnalyticsManager::exportToCsv(m_currentReport, filePath, &err)) {
        QMessageBox::warning(this, QStringLiteral("CSV Export Failed"), err);
        return;
    }

    QMessageBox::information(
        this, QStringLiteral("CSV Export Complete"),
        QStringLiteral("Report exported successfully to:\n%1").arg(filePath));
}

void ReportsPage::handleExportPdf() {
    const QString suggested = QStringLiteral("CyberShield_Report_%1.pdf")
                                  .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmm")));
    const QString filePath = QFileDialog::getSaveFileName(
        this, QStringLiteral("Export Report to PDF"), suggested,
        QStringLiteral("PDF Files (*.pdf)"));
    if (filePath.isEmpty()) {
        return;
    }

    QString err;
    if (!AnalyticsManager::exportToPdf(m_currentReport, filePath, &err)) {
        QMessageBox::warning(this, QStringLiteral("PDF Export Failed"), err);
        return;
    }

    QMessageBox::information(
        this, QStringLiteral("PDF Export Complete"),
        QStringLiteral("PDF report generated successfully at:\n%1").arg(filePath));
}

} // namespace CyberShield

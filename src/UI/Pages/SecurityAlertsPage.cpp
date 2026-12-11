#include "UI/Pages/SecurityAlertsPage.h"

#include "Managers/UserManager.h"
#include "UI/Components/StatCard.h"
#include "UI/Components/UiHelpers.h"
#include "UI/Dialogs/AlertDetailsDialog.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDate>
#include <QDateEdit>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollArea>
#include <QSize>
#include <QStackedWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <algorithm>

namespace CyberShield {

SecurityAlertsPage::SecurityAlertsPage(AlertManager* externalAlertManager,
                                       LogManager* externalLogManager,
                                       QWidget* parent)
    : QWidget(parent) {
    if (externalAlertManager) {
        m_alertManager = externalAlertManager;
    } else {
        m_ownedAlertManager = std::make_unique<AlertManager>();
        m_alertManager = m_ownedAlertManager.get();
    }

    if (externalLogManager) {
        m_logManager = externalLogManager;
    } else {
        m_ownedLogManager = std::make_unique<LogManager>();
        m_logManager = m_ownedLogManager.get();
    }

    setupUi();
    reloadAlerts();
}

void SecurityAlertsPage::setupUi() {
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

    auto* heading = new QLabel(QStringLiteral("Security Alerts"), content);
    heading->setObjectName(QStringLiteral("pageHeading"));
    headingGroup->addWidget(heading);

    auto* subtitle = new QLabel(
        QStringLiteral("Monitor, investigate, and manage suspicious authentication activities."),
        content);
    subtitle->setObjectName(QStringLiteral("pageSubtitle"));
    headingGroup->addWidget(subtitle);

    headerRow->addLayout(headingGroup, 1);

    auto* refreshBtn = new QPushButton(QStringLiteral("  Refresh"), content);
    refreshBtn->setObjectName(QStringLiteral("refreshAlertsButton"));
    refreshBtn->setProperty("variant", QStringLiteral("secondary"));
    refreshBtn->setIcon(QIcon(QStringLiteral(":/icons/refresh.svg")));
    refreshBtn->setIconSize(QSize(15, 15));
    refreshBtn->setCursor(Qt::PointingHandCursor);
    connect(refreshBtn, &QPushButton::clicked, this, &SecurityAlertsPage::reloadAlerts);
    headerRow->addWidget(refreshBtn, 0, Qt::AlignVCenter);

    auto* scanBtn = new QPushButton(QStringLiteral("  Run Security Scan"), content);
    scanBtn->setObjectName(QStringLiteral("alertsRunScanButton"));
    scanBtn->setIcon(QIcon(QStringLiteral(":/icons/alerts.svg")));
    scanBtn->setIconSize(QSize(15, 15));
    scanBtn->setCursor(Qt::PointingHandCursor);
    connect(scanBtn, &QPushButton::clicked, this, &SecurityAlertsPage::handleRunScan);
    headerRow->addWidget(scanBtn, 0, Qt::AlignVCenter);

    mainLayout->addLayout(headerRow);

    // ----- A. Summary Cards -----
    auto* cardsRow = new QHBoxLayout();
    cardsRow->setSpacing(16);

    m_totalAlertsCard = new StatCard(
        QStringLiteral("Total Alerts"), QStringLiteral("0"),
        QStringLiteral(":/icons/activity.svg"), QStringLiteral("#3B82F6"),
        QStringLiteral("All stored findings"), content);
    cardsRow->addWidget(m_totalAlertsCard);

    m_highRiskCard = new StatCard(
        QStringLiteral("High-Risk Alerts"), QStringLiteral("0"),
        QStringLiteral(":/icons/x_circle.svg"), QStringLiteral("#EF4444"),
        QStringLiteral("High severity findings"), content);
    cardsRow->addWidget(m_highRiskCard);

    m_mediumRiskCard = new StatCard(
        QStringLiteral("Medium-Risk Alerts"), QStringLiteral("0"),
        QStringLiteral(":/icons/warning.svg"), QStringLiteral("#F59E0B"),
        QStringLiteral("Medium severity findings"), content);
    cardsRow->addWidget(m_mediumRiskCard);

    m_unresolvedCard = new StatCard(
        QStringLiteral("Unresolved Alerts"), QStringLiteral("0"),
        QStringLiteral(":/icons/alerts.svg"), QStringLiteral("#06B6D4"),
        QStringLiteral("New & Acknowledged"), content);
    cardsRow->addWidget(m_unresolvedCard);

    mainLayout->addLayout(cardsRow);

    // ----- B. Search & Filter Toolbar -----
    auto* filterCard = new QFrame(content);
    filterCard->setProperty("card", true);
    auto* filterVBox = new QVBoxLayout(filterCard);
    filterVBox->setContentsMargins(16, 14, 16, 14);
    filterVBox->setSpacing(10);

    auto* topFilterRow = new QHBoxLayout();
    topFilterRow->setSpacing(12);

    m_searchInput = new QLineEdit(filterCard);
    m_searchInput->setObjectName(QStringLiteral("alertsSearchInput"));
    m_searchInput->setPlaceholderText(
        QStringLiteral("Search by username, description, rule, or alert ID..."));
    m_searchInput->setClearButtonEnabled(true);
    connect(m_searchInput, &QLineEdit::textChanged,
            this, &SecurityAlertsPage::applyFiltersAndSort);
    topFilterRow->addWidget(m_searchInput, 2);

    m_riskFilter = new QComboBox(filterCard);
    m_riskFilter->setObjectName(QStringLiteral("alertsRiskFilter"));
    m_riskFilter->addItems({
        QStringLiteral("All Risk Levels"),
        QStringLiteral("High"),
        QStringLiteral("Medium"),
        QStringLiteral("Low")
    });
    m_riskFilter->setMinimumWidth(140);
    connect(m_riskFilter, &QComboBox::currentIndexChanged,
            this, &SecurityAlertsPage::applyFiltersAndSort);
    topFilterRow->addWidget(m_riskFilter);

    m_statusFilter = new QComboBox(filterCard);
    m_statusFilter->setObjectName(QStringLiteral("alertsStatusFilter"));
    m_statusFilter->addItems({
        QStringLiteral("All Statuses"),
        QStringLiteral("New"),
        QStringLiteral("Acknowledged"),
        QStringLiteral("Resolved")
    });
    m_statusFilter->setMinimumWidth(145);
    connect(m_statusFilter, &QComboBox::currentIndexChanged,
            this, &SecurityAlertsPage::applyFiltersAndSort);
    topFilterRow->addWidget(m_statusFilter);

    m_sortCombo = new QComboBox(filterCard);
    m_sortCombo->setObjectName(QStringLiteral("alertsSortCombo"));
    m_sortCombo->addItems({
        QStringLiteral("Sort: Newest First"),
        QStringLiteral("Sort: Risk (High-Low)"),
        QStringLiteral("Sort: Status")
    });
    m_sortCombo->setMinimumWidth(165);
    connect(m_sortCombo, &QComboBox::currentIndexChanged,
            this, &SecurityAlertsPage::applyFiltersAndSort);
    topFilterRow->addWidget(m_sortCombo);

    auto* resetBtn = new QPushButton(QStringLiteral("Reset Filters"), filterCard);
    resetBtn->setObjectName(QStringLiteral("resetAlertsFiltersButton"));
    resetBtn->setProperty("variant", QStringLiteral("secondary"));
    resetBtn->setCursor(Qt::PointingHandCursor);
    connect(resetBtn, &QPushButton::clicked, this, &SecurityAlertsPage::resetFilters);
    topFilterRow->addWidget(resetBtn);

    filterVBox->addLayout(topFilterRow);

    // Date range row
    auto* dateRow = new QHBoxLayout();
    dateRow->setSpacing(10);

    m_dateRangeCheck = new QCheckBox(QStringLiteral("Filter by Date Range:"), filterCard);
    m_dateRangeCheck->setObjectName(QStringLiteral("alertsDateRangeCheck"));
    dateRow->addWidget(m_dateRangeCheck);

    auto* fromLbl = new QLabel(QStringLiteral("From"), filterCard);
    fromLbl->setObjectName(QStringLiteral("mutedText"));
    dateRow->addWidget(fromLbl);

    m_fromDateEdit = new QDateEdit(QDate::currentDate().addMonths(-1), filterCard);
    m_fromDateEdit->setObjectName(QStringLiteral("alertsFromDate"));
    m_fromDateEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    m_fromDateEdit->setCalendarPopup(true);
    m_fromDateEdit->setEnabled(false);
    dateRow->addWidget(m_fromDateEdit);

    auto* toLbl = new QLabel(QStringLiteral("To"), filterCard);
    toLbl->setObjectName(QStringLiteral("mutedText"));
    dateRow->addWidget(toLbl);

    m_toDateEdit = new QDateEdit(QDate::currentDate(), filterCard);
    m_toDateEdit->setObjectName(QStringLiteral("alertsToDate"));
    m_toDateEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    m_toDateEdit->setCalendarPopup(true);
    m_toDateEdit->setEnabled(false);
    dateRow->addWidget(m_toDateEdit);

    dateRow->addStretch(1);

    connect(m_dateRangeCheck, &QCheckBox::toggled, this, [this](bool checked) {
        m_fromDateEdit->setEnabled(checked);
        m_toDateEdit->setEnabled(checked);
        applyFiltersAndSort();
    });
    connect(m_fromDateEdit, &QDateEdit::dateChanged,
            this, &SecurityAlertsPage::applyFiltersAndSort);
    connect(m_toDateEdit, &QDateEdit::dateChanged,
            this, &SecurityAlertsPage::applyFiltersAndSort);

    filterVBox->addLayout(dateRow);
    mainLayout->addWidget(filterCard);

    // ----- C. Alerts Table Card -----
    auto* tableCard = new QFrame(content);
    tableCard->setProperty("card", true);
    auto* tableLayout = new QVBoxLayout(tableCard);
    tableLayout->setContentsMargins(20, 18, 20, 18);
    tableLayout->setSpacing(12);

    auto* tableHeader = new QHBoxLayout();
    auto* tableTitle = new QLabel(QStringLiteral("Security Findings & Alerts"), tableCard);
    tableTitle->setObjectName(QStringLiteral("sectionTitle"));
    tableHeader->addWidget(tableTitle);
    tableHeader->addStretch(1);

    m_countLabel = new QLabel(QStringLiteral("0 alerts"), tableCard);
    m_countLabel->setObjectName(QStringLiteral("mutedText"));
    tableHeader->addWidget(m_countLabel);
    tableLayout->addLayout(tableHeader);

    m_tableStack = new QStackedWidget(tableCard);

    auto* emptyBox = new QFrame(m_tableStack);
    emptyBox->setObjectName(QStringLiteral("emptyStateBox"));
    emptyBox->setMinimumHeight(260);
    auto* emptyLayout = new QVBoxLayout(emptyBox);
    emptyLayout->setAlignment(Qt::AlignCenter);
    emptyLayout->setSpacing(8);

    m_emptyTitleLabel = new QLabel(QStringLiteral("No Security Alerts Recorded"), emptyBox);
    m_emptyTitleLabel->setObjectName(QStringLiteral("sectionTitle"));
    m_emptyTitleLabel->setAlignment(Qt::AlignCenter);
    emptyLayout->addWidget(m_emptyTitleLabel);

    m_emptyDescLabel = new QLabel(
        QStringLiteral("No suspicious findings are stored yet.\n"
                       "Click \"Run Security Scan\" to analyze stored login records."),
        emptyBox);
    m_emptyDescLabel->setObjectName(QStringLiteral("mutedText"));
    m_emptyDescLabel->setAlignment(Qt::AlignCenter);
    m_emptyDescLabel->setWordWrap(true);
    emptyLayout->addWidget(m_emptyDescLabel);

    m_tableStack->addWidget(emptyBox);

    m_table = new QTableWidget(m_tableStack);
    m_table->setObjectName(QStringLiteral("securityAlertsTable"));
    UiHelpers::configureStandardTable(
        m_table,
        {QStringLiteral("Alert ID"), QStringLiteral("Username"),
         QStringLiteral("Detection Rule"), QStringLiteral("Description"),
         QStringLiteral("Risk Level"), QStringLiteral("Date & Time"),
         QStringLiteral("Status"), QStringLiteral("Actions")});
    m_table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(7, QHeaderView::Fixed);
    m_table->setColumnWidth(7, 250);
    m_table->setMinimumHeight(340);

    connect(m_table, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        if (auto* idItem = m_table->item(row, 0)) {
            handleViewDetails(idItem->text());
        }
    });

    m_tableStack->addWidget(m_table);
    tableLayout->addWidget(m_tableStack);
    mainLayout->addWidget(tableCard, 1);

    scrollArea->setWidget(content);
    outerLayout->addWidget(scrollArea);
}

void SecurityAlertsPage::reloadAlerts() {
    if (m_alertManager) {
        m_alertManager->reload();
    }
    updateSummaryCards();
    applyFiltersAndSort();
}

void SecurityAlertsPage::updateSummaryCards() {
    if (!m_alertManager) {
        return;
    }

    const AlertStats stats = m_alertManager->calculateStats();
    const QLocale locale;

    m_totalAlertsCard->setValue(locale.toString(stats.totalAlerts));
    m_highRiskCard->setValue(locale.toString(stats.highRiskAlerts));
    m_mediumRiskCard->setValue(locale.toString(stats.mediumRiskAlerts));
    m_unresolvedCard->setValue(locale.toString(stats.unresolvedAlerts));
    m_unresolvedCard->setCaption(
        QStringLiteral("%1 resolved in history").arg(locale.toString(stats.resolvedAlerts)));
}

void SecurityAlertsPage::applyFiltersAndSort() {
    if (!m_alertManager) {
        return;
    }

    AlertFilterCriteria criteria;
    criteria.searchQuery = m_searchInput->text();

    if (m_riskFilter->currentIndex() == 1) {
        criteria.risk = AlertFilterCriteria::RiskFilter::High;
    } else if (m_riskFilter->currentIndex() == 2) {
        criteria.risk = AlertFilterCriteria::RiskFilter::Medium;
    } else if (m_riskFilter->currentIndex() == 3) {
        criteria.risk = AlertFilterCriteria::RiskFilter::Low;
    }

    if (m_statusFilter->currentIndex() == 1) {
        criteria.status = AlertFilterCriteria::StatusFilter::New;
    } else if (m_statusFilter->currentIndex() == 2) {
        criteria.status = AlertFilterCriteria::StatusFilter::Acknowledged;
    } else if (m_statusFilter->currentIndex() == 3) {
        criteria.status = AlertFilterCriteria::StatusFilter::Resolved;
    }

    criteria.useDateRange = m_dateRangeCheck->isChecked();
    criteria.fromDate = m_fromDateEdit->date();
    criteria.toDate = m_toDateEdit->date();

    m_displayedAlerts = m_alertManager->filterAlerts(criteria);

    const int sortMode = m_sortCombo->currentIndex();
    if (sortMode == 1) {
        std::stable_sort(m_displayedAlerts.begin(), m_displayedAlerts.end(),
                         [](const SecurityFinding& a, const SecurityFinding& b) {
                             return static_cast<int>(a.riskLevel) > static_cast<int>(b.riskLevel);
                         });
    } else if (sortMode == 2) {
        std::stable_sort(m_displayedAlerts.begin(), m_displayedAlerts.end(),
                         [](const SecurityFinding& a, const SecurityFinding& b) {
                             return static_cast<int>(a.reviewStatus) < static_cast<int>(b.reviewStatus);
                         });
    }

    renderTable();
}

void SecurityAlertsPage::resetFilters() {
    m_searchInput->clear();
    m_riskFilter->setCurrentIndex(0);
    m_statusFilter->setCurrentIndex(0);
    m_sortCombo->setCurrentIndex(0);
    m_dateRangeCheck->setChecked(false);
    m_fromDateEdit->setDate(QDate::currentDate().addMonths(-1));
    m_toDateEdit->setDate(QDate::currentDate());
    applyFiltersAndSort();
}

void SecurityAlertsPage::renderTable() {
    const int shown = static_cast<int>(m_displayedAlerts.size());
    const int total = m_alertManager ? static_cast<int>(m_alertManager->allAlerts().size()) : 0;

    m_countLabel->setText(
        QStringLiteral("Showing %1 of %2 alert(s)").arg(shown).arg(total));

    if (shown == 0) {
        if (total == 0) {
            m_emptyTitleLabel->setText(QStringLiteral("No Security Alerts Recorded"));
            m_emptyDescLabel->setText(QStringLiteral(
                "No suspicious findings are stored yet.\n"
                "Click \"Run Security Scan\" to analyze stored login records."));
        } else {
            m_emptyTitleLabel->setText(QStringLiteral("No Matching Alerts"));
            m_emptyDescLabel->setText(QStringLiteral(
                "No security alerts match your current search or filters.\n"
                "Try adjusting the filters or click \"Reset Filters\"."));
        }
        m_table->setRowCount(0);
        m_tableStack->setCurrentIndex(0);
        return;
    }

    m_table->setRowCount(shown);
    for (int r = 0; r < shown; ++r) {
        const auto& a = m_displayedAlerts[static_cast<size_t>(r)];

        m_table->setItem(r, 0, new QTableWidgetItem(a.findingId));
        m_table->setItem(r, 1, new QTableWidgetItem(a.username));
        m_table->setItem(r, 2, new QTableWidgetItem(a.detectionRule));
        m_table->setItem(r, 3, new QTableWidgetItem(a.description));

        const QString riskBadge =
            (a.riskLevel == RiskLevel::High) ? QStringLiteral("danger")
                                             : (a.riskLevel == RiskLevel::Medium
                                                    ? QStringLiteral("warning")
                                                    : QStringLiteral("info"));
        m_table->setCellWidget(
            r, 4, UiHelpers::createStatusBadgeCell(a.riskLevelText(), riskBadge, m_table));

        m_table->setItem(r, 5, new QTableWidgetItem(a.detectedAt));

        const QString statusBadge =
            (a.reviewStatus == ReviewStatus::Resolved)
                ? QStringLiteral("success")
                : (a.reviewStatus == ReviewStatus::Acknowledged
                       ? QStringLiteral("warning")
                       : QStringLiteral("info"));
        m_table->setCellWidget(
            r, 6, UiHelpers::createStatusBadgeCell(a.reviewStatusText(), statusBadge, m_table));

        // Actions cell
        auto* actionBox = new QWidget(m_table);
        auto* actionRow = new QHBoxLayout(actionBox);
        actionRow->setContentsMargins(4, 4, 4, 4);
        actionRow->setSpacing(5);

        const QString idCopy = a.findingId;

        auto* detailsBtn = new QPushButton(QStringLiteral("Details"), actionBox);
        detailsBtn->setObjectName(QStringLiteral("tableActionBtn"));
        detailsBtn->setProperty("variant", QStringLiteral("secondary"));
        detailsBtn->setCursor(Qt::PointingHandCursor);
        connect(detailsBtn, &QPushButton::clicked, this, [this, idCopy]() {
            handleViewDetails(idCopy);
        });
        actionRow->addWidget(detailsBtn);

        if (a.reviewStatus == ReviewStatus::New) {
            auto* ackBtn = new QPushButton(QStringLiteral("Ack"), actionBox);
            ackBtn->setObjectName(QStringLiteral("tableActionBtn"));
            ackBtn->setProperty("variant", QStringLiteral("secondary"));
            ackBtn->setToolTip(QStringLiteral("Acknowledge alert"));
            ackBtn->setCursor(Qt::PointingHandCursor);
            connect(ackBtn, &QPushButton::clicked, this, [this, idCopy]() {
                handleAcknowledge(idCopy);
            });
            actionRow->addWidget(ackBtn);
        }

        if (a.reviewStatus != ReviewStatus::Resolved) {
            auto* resolveBtn = new QPushButton(QStringLiteral("Resolve"), actionBox);
            resolveBtn->setObjectName(QStringLiteral("tableActionBtn"));
            resolveBtn->setCursor(Qt::PointingHandCursor);
            connect(resolveBtn, &QPushButton::clicked, this, [this, idCopy]() {
                handleResolve(idCopy);
            });
            actionRow->addWidget(resolveBtn);
        }

        actionRow->addStretch(1);
        m_table->setCellWidget(r, 7, actionBox);
    }

    m_tableStack->setCurrentIndex(1);
}

void SecurityAlertsPage::handleRunScan() {
    if (!m_alertManager || !m_logManager) {
        return;
    }

    UserManager userManager;
    const ScanResult result = m_alertManager->runScan(*m_logManager, userManager);
    if (!result.success) {
        QMessageBox::warning(this, QStringLiteral("Security Scan Failed"), result.errorMessage);
        return;
    }

    updateSummaryCards();
    applyFiltersAndSort();
    emit alertsChanged();

    QMessageBox::information(
        this,
        QStringLiteral("Security Scan Completed"),
        QStringLiteral("Security scan completed successfully.\n\n"
                       "\u2022  Records analyzed: %1\n"
                       "\u2022  New alerts generated: %2\n"
                       "\u2022  Unresolved High-Risk alerts: %3\n"
                       "\u2022  Unresolved Medium-Risk alerts: %4")
            .arg(result.recordsAnalyzed)
            .arg(result.newFindingsGenerated)
            .arg(result.highRiskFindings)
            .arg(result.mediumRiskFindings));
}

void SecurityAlertsPage::handleViewDetails(const QString& alertId) {
    if (!m_alertManager) {
        return;
    }

    AlertDetailsDialog dialog(m_alertManager, m_logManager, alertId, this);
    dialog.exec();

    if (dialog.wasModified()) {
        updateSummaryCards();
        applyFiltersAndSort();
        emit alertsChanged();
    }
}

void SecurityAlertsPage::handleAcknowledge(const QString& alertId) {
    if (!m_alertManager) {
        return;
    }
    QString err;
    if (!m_alertManager->acknowledgeAlert(alertId, &err)) {
        QMessageBox::warning(this, QStringLiteral("Acknowledge Failed"), err);
        return;
    }

    updateSummaryCards();
    applyFiltersAndSort();
    emit alertsChanged();
}

void SecurityAlertsPage::handleResolve(const QString& alertId) {
    if (!m_alertManager) {
        return;
    }
    QString err;
    if (!m_alertManager->resolveAlert(alertId, &err)) {
        QMessageBox::warning(this, QStringLiteral("Resolve Failed"), err);
        return;
    }

    updateSummaryCards();
    applyFiltersAndSort();
    emit alertsChanged();
}

} // namespace CyberShield

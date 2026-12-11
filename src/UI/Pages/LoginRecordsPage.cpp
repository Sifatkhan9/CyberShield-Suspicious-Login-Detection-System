#include "UI/Pages/LoginRecordsPage.h"

#include "UI/Components/StatCard.h"
#include "UI/Components/UiHelpers.h"
#include "UI/Dialogs/AddLoginRecordDialog.h"
#include "UI/Dialogs/LoginRecordDetailsDialog.h"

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

namespace {
constexpr int kPageSize = 20;
} // namespace

LoginRecordsPage::LoginRecordsPage(LogManager* externalManager,
                                   QWidget* parent,
                                   DetectionManager* externalDetectionManager)
    : QWidget(parent) {
    if (externalManager) {
        m_manager = externalManager;
    } else {
        m_ownedManager = std::make_unique<LogManager>();
        m_manager = m_ownedManager.get();
    }

    if (externalDetectionManager) {
        m_detectionManager = externalDetectionManager;
    } else {
        m_ownedDetectionManager = std::make_unique<DetectionManager>();
        m_detectionManager = m_ownedDetectionManager.get();
    }

    setupUi();
    reloadRecords();
}

void LoginRecordsPage::setupUi() {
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

    auto* heading = new QLabel(QStringLiteral("Login Records"), content);
    heading->setObjectName(QStringLiteral("pageHeading"));
    headingGroup->addWidget(heading);

    auto* subtitle = new QLabel(
        QStringLiteral("Monitor and investigate authentication activity across your system."),
        content);
    subtitle->setObjectName(QStringLiteral("pageSubtitle"));
    headingGroup->addWidget(subtitle);

    headerRow->addLayout(headingGroup, 1);

    auto* refreshBtn = new QPushButton(QStringLiteral("  Refresh"), content);
    refreshBtn->setObjectName(QStringLiteral("refreshRecordsButton"));
    refreshBtn->setProperty("variant", QStringLiteral("secondary"));
    refreshBtn->setIcon(QIcon(QStringLiteral(":/icons/refresh.svg")));
    refreshBtn->setIconSize(QSize(15, 15));
    refreshBtn->setCursor(Qt::PointingHandCursor);
    connect(refreshBtn, &QPushButton::clicked, this, &LoginRecordsPage::reloadRecords);
    headerRow->addWidget(refreshBtn, 0, Qt::AlignVCenter);

    auto* addButton = new QPushButton(QStringLiteral("+ Add Record"), content);
    addButton->setObjectName(QStringLiteral("addRecordButton"));
    addButton->setCursor(Qt::PointingHandCursor);
    connect(addButton, &QPushButton::clicked, this, &LoginRecordsPage::handleAddRecord);
    headerRow->addWidget(addButton, 0, Qt::AlignVCenter);

    mainLayout->addLayout(headerRow);

    // ----- A. Summary Cards -----
    auto* cardsRow = new QHBoxLayout();
    cardsRow->setSpacing(16);

    m_totalCard = new StatCard(
        QStringLiteral("Total Records"), QStringLiteral("0"),
        QStringLiteral(":/icons/activity.svg"), QStringLiteral("#3B82F6"),
        QStringLiteral("Stored in logins.txt"), content);
    cardsRow->addWidget(m_totalCard);

    m_successCard = new StatCard(
        QStringLiteral("Successful Logins"), QStringLiteral("0"),
        QStringLiteral(":/icons/check_circle.svg"), QStringLiteral("#22C55E"),
        QStringLiteral("0% of records"), content);
    cardsRow->addWidget(m_successCard);

    m_failedCard = new StatCard(
        QStringLiteral("Failed Logins"), QStringLiteral("0"),
        QStringLiteral(":/icons/x_circle.svg"), QStringLiteral("#EF4444"),
        QStringLiteral("0% of records"), content);
    cardsRow->addWidget(m_failedCard);

    m_suspiciousCard = new StatCard(
        QStringLiteral("Suspicious Records"), QStringLiteral("0"),
        QStringLiteral(":/icons/warning.svg"), QStringLiteral("#F59E0B"),
        QStringLiteral("Flagged records"), content);
    cardsRow->addWidget(m_suspiciousCard);

    mainLayout->addLayout(cardsRow);

    // ----- B. Search & Filter Toolbar -----
    auto* filterCard = new QFrame(content);
    filterCard->setProperty("card", true);
    auto* filterVBox = new QVBoxLayout(filterCard);
    filterVBox->setContentsMargins(16, 14, 16, 14);
    filterVBox->setSpacing(10);

    // Row 1: Search + Status + Suspicious + Reset
    auto* topFilterRow = new QHBoxLayout();
    topFilterRow->setSpacing(12);

    m_searchInput = new QLineEdit(filterCard);
    m_searchInput->setObjectName(QStringLiteral("recordsSearchInput"));
    m_searchInput->setPlaceholderText(QStringLiteral("Search by username or record ID..."));
    m_searchInput->setClearButtonEnabled(true);
    connect(m_searchInput, &QLineEdit::textChanged, this, &LoginRecordsPage::applyFilters);
    topFilterRow->addWidget(m_searchInput, 2);

    m_statusFilter = new QComboBox(filterCard);
    m_statusFilter->setObjectName(QStringLiteral("recordsStatusFilter"));
    m_statusFilter->addItems({
        QStringLiteral("All Statuses"),
        QStringLiteral("Successful"),
        QStringLiteral("Failed")
    });
    m_statusFilter->setMinimumWidth(145);
    connect(m_statusFilter, &QComboBox::currentIndexChanged,
            this, &LoginRecordsPage::applyFilters);
    topFilterRow->addWidget(m_statusFilter);

    m_suspiciousFilter = new QComboBox(filterCard);
    m_suspiciousFilter->setObjectName(QStringLiteral("recordsSuspiciousFilter"));
    m_suspiciousFilter->addItems({
        QStringLiteral("All Risk Levels"),
        QStringLiteral("Suspicious Only"),
        QStringLiteral("Normal / Unflagged")
    });
    m_suspiciousFilter->setMinimumWidth(165);
    connect(m_suspiciousFilter, &QComboBox::currentIndexChanged,
            this, &LoginRecordsPage::applyFilters);
    topFilterRow->addWidget(m_suspiciousFilter);

    auto* resetBtn = new QPushButton(QStringLiteral("Reset Filters"), filterCard);
    resetBtn->setObjectName(QStringLiteral("resetFiltersButton"));
    resetBtn->setProperty("variant", QStringLiteral("secondary"));
    resetBtn->setCursor(Qt::PointingHandCursor);
    connect(resetBtn, &QPushButton::clicked, this, &LoginRecordsPage::resetFilters);
    topFilterRow->addWidget(resetBtn);

    filterVBox->addLayout(topFilterRow);

    // Row 2: Date Range filter
    auto* dateFilterRow = new QHBoxLayout();
    dateFilterRow->setSpacing(10);

    m_dateRangeCheck = new QCheckBox(QStringLiteral("Filter by Date Range:"), filterCard);
    m_dateRangeCheck->setObjectName(QStringLiteral("recordsDateRangeCheck"));
    dateFilterRow->addWidget(m_dateRangeCheck);

    auto* fromLbl = new QLabel(QStringLiteral("From"), filterCard);
    fromLbl->setObjectName(QStringLiteral("mutedText"));
    dateFilterRow->addWidget(fromLbl);

    m_fromDateEdit = new QDateEdit(QDate::currentDate().addMonths(-1), filterCard);
    m_fromDateEdit->setObjectName(QStringLiteral("recordsFromDate"));
    m_fromDateEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    m_fromDateEdit->setCalendarPopup(true);
    m_fromDateEdit->setEnabled(false);
    dateFilterRow->addWidget(m_fromDateEdit);

    auto* toLbl = new QLabel(QStringLiteral("To"), filterCard);
    toLbl->setObjectName(QStringLiteral("mutedText"));
    dateFilterRow->addWidget(toLbl);

    m_toDateEdit = new QDateEdit(QDate::currentDate(), filterCard);
    m_toDateEdit->setObjectName(QStringLiteral("recordsToDate"));
    m_toDateEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    m_toDateEdit->setCalendarPopup(true);
    m_toDateEdit->setEnabled(false);
    dateFilterRow->addWidget(m_toDateEdit);

    dateFilterRow->addStretch(1);

    connect(m_dateRangeCheck, &QCheckBox::toggled, this, [this](bool checked) {
        m_fromDateEdit->setEnabled(checked);
        m_toDateEdit->setEnabled(checked);
        applyFilters();
    });
    connect(m_fromDateEdit, &QDateEdit::dateChanged, this, &LoginRecordsPage::applyFilters);
    connect(m_toDateEdit, &QDateEdit::dateChanged, this, &LoginRecordsPage::applyFilters);

    filterVBox->addLayout(dateFilterRow);
    mainLayout->addWidget(filterCard);

    // ----- C. Login Records Table Card -----
    auto* tableCard = new QFrame(content);
    tableCard->setProperty("card", true);
    auto* tableLayout = new QVBoxLayout(tableCard);
    tableLayout->setContentsMargins(20, 18, 20, 18);
    tableLayout->setSpacing(12);

    auto* tableHeader = new QHBoxLayout();
    auto* tableTitle = new QLabel(QStringLiteral("Authentication Log"), tableCard);
    tableTitle->setObjectName(QStringLiteral("sectionTitle"));
    tableHeader->addWidget(tableTitle);
    tableHeader->addStretch(1);

    m_resultsCountLabel = new QLabel(QStringLiteral("0 records"), tableCard);
    m_resultsCountLabel->setObjectName(QStringLiteral("mutedText"));
    tableHeader->addWidget(m_resultsCountLabel);
    tableLayout->addLayout(tableHeader);

    // Stacked container: 0 = Empty State, 1 = Table
    m_tableStack = new QStackedWidget(tableCard);

    auto* emptyBox = new QFrame(m_tableStack);
    emptyBox->setObjectName(QStringLiteral("emptyStateBox"));
    emptyBox->setMinimumHeight(260);
    auto* emptyLayout = new QVBoxLayout(emptyBox);
    emptyLayout->setAlignment(Qt::AlignCenter);
    emptyLayout->setSpacing(8);

    m_emptyTitleLabel = new QLabel(QStringLiteral("No Login Records Found"), emptyBox);
    m_emptyTitleLabel->setObjectName(QStringLiteral("sectionTitle"));
    m_emptyTitleLabel->setAlignment(Qt::AlignCenter);
    emptyLayout->addWidget(m_emptyTitleLabel);

    m_emptyDescLabel = new QLabel(
        QStringLiteral("Click \"+ Add Record\" to log a simulated authentication event."),
        emptyBox);
    m_emptyDescLabel->setObjectName(QStringLiteral("mutedText"));
    m_emptyDescLabel->setAlignment(Qt::AlignCenter);
    m_emptyDescLabel->setWordWrap(true);
    emptyLayout->addWidget(m_emptyDescLabel);

    m_tableStack->addWidget(emptyBox);

    m_table = new QTableWidget(m_tableStack);
    m_table->setObjectName(QStringLiteral("loginRecordsTable"));
    UiHelpers::configureStandardTable(
        m_table,
        {QStringLiteral("Record ID"), QStringLiteral("Username"),
         QStringLiteral("Date"), QStringLiteral("Time"),
         QStringLiteral("Status"), QStringLiteral("Suspicious Status"),
         QStringLiteral("Actions")});
    m_table->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Fixed);
    m_table->setColumnWidth(6, 170);
    m_table->setMinimumHeight(320);

    connect(m_table, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        if (auto* idItem = m_table->item(row, 0)) {
            handleViewDetails(idItem->text());
        }
    });

    m_tableStack->addWidget(m_table);
    tableLayout->addWidget(m_tableStack);

    // Simple Pagination Bar
    auto* paginationRow = new QHBoxLayout();
    m_pageInfoLabel = new QLabel(QStringLiteral("Page 1 of 1"), tableCard);
    m_pageInfoLabel->setObjectName(QStringLiteral("mutedText"));
    paginationRow->addWidget(m_pageInfoLabel);
    paginationRow->addStretch(1);

    m_prevPageBtn = new QPushButton(QStringLiteral("Previous"), tableCard);
    m_prevPageBtn->setProperty("variant", QStringLiteral("secondary"));
    m_prevPageBtn->setCursor(Qt::PointingHandCursor);
    connect(m_prevPageBtn, &QPushButton::clicked, this, &LoginRecordsPage::handlePrevPage);
    paginationRow->addWidget(m_prevPageBtn);

    m_nextPageBtn = new QPushButton(QStringLiteral("Next"), tableCard);
    m_nextPageBtn->setProperty("variant", QStringLiteral("secondary"));
    m_nextPageBtn->setCursor(Qt::PointingHandCursor);
    connect(m_nextPageBtn, &QPushButton::clicked, this, &LoginRecordsPage::handleNextPage);
    paginationRow->addWidget(m_nextPageBtn);

    tableLayout->addLayout(paginationRow);
    mainLayout->addWidget(tableCard, 1);

    scrollArea->setWidget(content);
    outerLayout->addWidget(scrollArea);
}

void LoginRecordsPage::reloadRecords() {
    if (!m_manager) {
        return;
    }

    m_manager->loadRecords();
    if (m_detectionManager) {
        m_detectionManager->loadFindings();
    }
    updateSummaryCards();
    applyFilters();
}

void LoginRecordsPage::updateSummaryCards() {
    if (!m_manager) {
        return;
    }

    const auto& all = m_manager->allRecords();
    const int total = static_cast<int>(all.size());
    int successCount = 0;
    int failedCount = 0;
    int suspiciousCount = 0;

    for (const auto& rec : all) {
        if (rec.successful) {
            ++successCount;
        } else {
            ++failedCount;
        }
        const bool hasFindings =
            m_detectionManager && !m_detectionManager->findingsForRecord(rec.recordId).empty();
        if (rec.isSuspicious() || hasFindings) {
            ++suspiciousCount;
        }
    }

    const QLocale locale;
    const int successPct = (total > 0) ? qRound((successCount * 100.0) / total) : 0;
    const int failedPct = (total > 0) ? qRound((failedCount * 100.0) / total) : 0;

    m_totalCard->setValue(locale.toString(total));
    m_successCard->setValue(locale.toString(successCount));
    m_successCard->setCaption(QStringLiteral("%1% of total records").arg(successPct));
    m_failedCard->setValue(locale.toString(failedCount));
    m_failedCard->setCaption(QStringLiteral("%1% of total records").arg(failedPct));
    m_suspiciousCard->setValue(locale.toString(suspiciousCount));
}

void LoginRecordsPage::applyFilters() {
    if (!m_manager) {
        return;
    }

    LoginFilterCriteria criteria;
    criteria.searchQuery = m_searchInput->text();

    if (m_statusFilter->currentIndex() == 1) {
        criteria.status = LoginFilterCriteria::StatusFilter::Successful;
    } else if (m_statusFilter->currentIndex() == 2) {
        criteria.status = LoginFilterCriteria::StatusFilter::Failed;
    }

    if (m_suspiciousFilter->currentIndex() == 1) {
        criteria.suspicious = LoginFilterCriteria::SuspiciousFilter::SuspiciousOnly;
    } else if (m_suspiciousFilter->currentIndex() == 2) {
        criteria.suspicious = LoginFilterCriteria::SuspiciousFilter::NormalOnly;
    }

    criteria.useDateRange = m_dateRangeCheck->isChecked();
    criteria.fromDate = m_fromDateEdit->date();
    criteria.toDate = m_toDateEdit->date();

    // Filter base criteria via LogManager, then apply detection-linked suspicious filter
    const auto suspiciousMode = criteria.suspicious;
    criteria.suspicious = LoginFilterCriteria::SuspiciousFilter::All;

    auto baseFiltered = m_manager->filterRecords(criteria);
    m_filteredRecords.clear();
    for (const auto& rec : baseFiltered) {
        const bool isFlagged =
            rec.isSuspicious() ||
            (m_detectionManager && !m_detectionManager->findingsForRecord(rec.recordId).empty());
        if (suspiciousMode == LoginFilterCriteria::SuspiciousFilter::SuspiciousOnly && !isFlagged) {
            continue;
        }
        if (suspiciousMode == LoginFilterCriteria::SuspiciousFilter::NormalOnly && isFlagged) {
            continue;
        }
        m_filteredRecords.push_back(rec);
    }

    m_currentPage = 1;
    renderCurrentPage();
}

void LoginRecordsPage::resetFilters() {
    m_searchInput->clear();
    m_statusFilter->setCurrentIndex(0);
    m_suspiciousFilter->setCurrentIndex(0);
    m_dateRangeCheck->setChecked(false);
    m_fromDateEdit->setDate(QDate::currentDate().addMonths(-1));
    m_toDateEdit->setDate(QDate::currentDate());
    applyFilters();
}

void LoginRecordsPage::renderCurrentPage() {
    const int totalFiltered = static_cast<int>(m_filteredRecords.size());
    const int totalAll = m_manager ? static_cast<int>(m_manager->allRecords().size()) : 0;

    m_resultsCountLabel->setText(
        QStringLiteral("Showing %1 of %2 record(s)").arg(totalFiltered).arg(totalAll));

    if (totalFiltered == 0) {
        if (totalAll == 0) {
            m_emptyTitleLabel->setText(QStringLiteral("No Login Records Stored Yet"));
            m_emptyDescLabel->setText(QStringLiteral(
                "No authentication records exist in data/logins.txt.\n"
                "Click \"+ Add Record\" to add a simulated login entry."));
        } else {
            m_emptyTitleLabel->setText(QStringLiteral("No Matching Records"));
            m_emptyDescLabel->setText(QStringLiteral(
                "No records match your current search or filter settings.\n"
                "Try adjusting the filters or click \"Reset Filters\"."));
        }
        m_table->setRowCount(0);
        m_tableStack->setCurrentIndex(0);
        m_pageInfoLabel->setText(QStringLiteral("Page 1 of 1"));
        m_prevPageBtn->setEnabled(false);
        m_nextPageBtn->setEnabled(false);
        return;
    }

    const int totalPages = std::max(1, (totalFiltered + kPageSize - 1) / kPageSize);
    m_currentPage = std::clamp(m_currentPage, 1, totalPages);

    const int startIdx = (m_currentPage - 1) * kPageSize;
    const int endIdx = std::min(startIdx + kPageSize, totalFiltered);
    const int rowCount = endIdx - startIdx;

    m_table->setRowCount(rowCount);
    for (int r = 0; r < rowCount; ++r) {
        const auto& rec = m_filteredRecords[static_cast<size_t>(startIdx + r)];

        m_table->setItem(r, 0, new QTableWidgetItem(rec.recordId));
        m_table->setItem(r, 1, new QTableWidgetItem(rec.username));
        m_table->setItem(r, 2, new QTableWidgetItem(rec.date));
        m_table->setItem(r, 3, new QTableWidgetItem(rec.time));

        m_table->setCellWidget(
            r, 4,
            UiHelpers::createStatusBadgeCell(
                rec.statusText(),
                rec.successful ? QStringLiteral("success") : QStringLiteral("danger"),
                m_table));

        const auto linkedFindings =
            m_detectionManager ? m_detectionManager->findingsForRecord(rec.recordId)
                               : std::vector<SecurityFinding>{};
        if (!linkedFindings.empty()) {
            RiskLevel highest = RiskLevel::Low;
            for (const auto& f : linkedFindings) {
                if (static_cast<int>(f.riskLevel) > static_cast<int>(highest)) {
                    highest = f.riskLevel;
                }
            }
            SecurityFinding tmp;
            tmp.riskLevel = highest;
            QString label = tmp.riskLevelText();
            if (linkedFindings.size() > 1) {
                label += QStringLiteral(" (%1)").arg(linkedFindings.size());
            }
            const QString badgeType =
                (highest == RiskLevel::High) ? QStringLiteral("danger")
                                             : (highest == RiskLevel::Medium
                                                    ? QStringLiteral("warning")
                                                    : QStringLiteral("info"));
            m_table->setCellWidget(
                r, 5, UiHelpers::createStatusBadgeCell(label, badgeType, m_table));
        } else if (rec.riskStatus.isEmpty()) {
            auto* unanalyzed = new QTableWidgetItem(QStringLiteral("Unflagged"));
            unanalyzed->setForeground(QColor(QStringLiteral("#94A3B8")));
            m_table->setItem(r, 5, unanalyzed);
        } else {
            m_table->setCellWidget(
                r, 5,
                UiHelpers::createStatusBadgeCell(
                    rec.riskStatus.toUpper(),
                    rec.isSuspicious() ? QStringLiteral("warning") : QStringLiteral("info"),
                    m_table));
        }

        // Action cell: Details + Delete buttons
        auto* actionContainer = new QWidget(m_table);
        auto* actionLayout = new QHBoxLayout(actionContainer);
        actionLayout->setContentsMargins(4, 4, 4, 4);
        actionLayout->setSpacing(6);

        auto* detailsBtn = new QPushButton(QStringLiteral("Details"), actionContainer);
        detailsBtn->setObjectName(QStringLiteral("tableActionBtn"));
        detailsBtn->setProperty("variant", QStringLiteral("secondary"));
        detailsBtn->setCursor(Qt::PointingHandCursor);
        const QString idCopy = rec.recordId;
        connect(detailsBtn, &QPushButton::clicked, this, [this, idCopy]() {
            handleViewDetails(idCopy);
        });
        actionLayout->addWidget(detailsBtn);

        auto* deleteBtn = new QPushButton(QStringLiteral("Delete"), actionContainer);
        deleteBtn->setObjectName(QStringLiteral("tableDeleteBtn"));
        deleteBtn->setProperty("variant", QStringLiteral("danger"));
        deleteBtn->setCursor(Qt::PointingHandCursor);
        connect(deleteBtn, &QPushButton::clicked, this, [this, idCopy]() {
            handleDeleteRecord(idCopy);
        });
        actionLayout->addWidget(deleteBtn);

        m_table->setCellWidget(r, 6, actionContainer);
    }

    m_tableStack->setCurrentIndex(1);
    m_pageInfoLabel->setText(QStringLiteral("Page %1 of %2").arg(m_currentPage).arg(totalPages));
    m_prevPageBtn->setEnabled(m_currentPage > 1);
    m_nextPageBtn->setEnabled(m_currentPage < totalPages);
}

void LoginRecordsPage::handleAddRecord() {
    AddLoginRecordDialog dialog(this);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    QString errorMessage;
    if (!m_manager->addRecord(dialog.record(), &errorMessage)) {
        QMessageBox::warning(this, QStringLiteral("Save Failed"), errorMessage);
        return;
    }

    updateSummaryCards();
    applyFilters();
    emit recordsChanged();
}

void LoginRecordsPage::handleViewDetails(const QString& recordId) {
    if (!m_manager) {
        return;
    }
    const auto recOpt = m_manager->findById(recordId);
    if (!recOpt.has_value()) {
        return;
    }

    const auto linkedFindings =
        m_detectionManager ? m_detectionManager->findingsForRecord(recOpt->recordId)
                           : std::vector<SecurityFinding>{};
    LoginRecordDetailsDialog dialog(*recOpt, linkedFindings, this);
    dialog.exec();
}

void LoginRecordsPage::handleDeleteRecord(const QString& recordId) {
    if (!m_manager) {
        return;
    }
    const auto recOpt = m_manager->findById(recordId);
    if (!recOpt.has_value()) {
        return;
    }

    const auto reply = QMessageBox::question(
        this,
        QStringLiteral("Confirm Record Deletion"),
        QStringLiteral("Delete login record %1 for user \"%2\" (%3 %4)?\n\n"
                       "Note: This permanently removes the entry from the local "
                       "project data file.")
            .arg(recOpt->recordId, recOpt->username, recOpt->date, recOpt->time),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);

    if (reply != QMessageBox::Yes) {
        return;
    }

    QString errorMessage;
    if (!m_manager->deleteRecord(recordId, &errorMessage)) {
        QMessageBox::warning(this, QStringLiteral("Delete Failed"), errorMessage);
        return;
    }

    updateSummaryCards();
    applyFilters();
    emit recordsChanged();
}

void LoginRecordsPage::handlePrevPage() {
    if (m_currentPage > 1) {
        --m_currentPage;
        renderCurrentPage();
    }
}

void LoginRecordsPage::handleNextPage() {
    ++m_currentPage;
    renderCurrentPage();
}

} // namespace CyberShield

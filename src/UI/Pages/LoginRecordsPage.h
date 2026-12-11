#ifndef LOGINRECORDSPAGE_H
#define LOGINRECORDSPAGE_H

#include "Managers/DetectionManager.h"
#include "Managers/LogManager.h"

#include <QWidget>
#include <memory>
#include <vector>

class QCheckBox;
class QComboBox;
class QDateEdit;
class QLabel;
class QLineEdit;
class QPushButton;
class QStackedWidget;
class QTableWidget;

namespace CyberShield {

class StatCard;

/**
 * @brief Full Login Record Management page supporting loading, adding,
 *        deleting, viewing details, searching, combined filtering, and pagination.
 */
class LoginRecordsPage : public QWidget {
    Q_OBJECT

public:
    explicit LoginRecordsPage(LogManager* externalManager = nullptr,
                              QWidget* parent = nullptr,
                              DetectionManager* externalDetectionManager = nullptr);
    ~LoginRecordsPage() override = default;

public slots:
    void reloadRecords();

signals:
    void recordsChanged();

private slots:
    void applyFilters();
    void resetFilters();
    void handleAddRecord();
    void handleViewDetails(const QString& recordId);
    void handleDeleteRecord(const QString& recordId);
    void handlePrevPage();
    void handleNextPage();

private:
    void setupUi();
    void updateSummaryCards();
    void renderCurrentPage();

    std::unique_ptr<LogManager> m_ownedManager;
    std::unique_ptr<DetectionManager> m_ownedDetectionManager;
    LogManager* m_manager = nullptr;
    DetectionManager* m_detectionManager = nullptr;
    std::vector<LoginRecord> m_filteredRecords;
    int m_currentPage = 1;

    // Summary cards
    StatCard* m_totalCard = nullptr;
    StatCard* m_successCard = nullptr;
    StatCard* m_failedCard = nullptr;
    StatCard* m_suspiciousCard = nullptr;

    // Filter controls
    QLineEdit* m_searchInput = nullptr;
    QComboBox* m_statusFilter = nullptr;
    QComboBox* m_suspiciousFilter = nullptr;
    QCheckBox* m_dateRangeCheck = nullptr;
    QDateEdit* m_fromDateEdit = nullptr;
    QDateEdit* m_toDateEdit = nullptr;

    // Table & pagination
    QLabel* m_resultsCountLabel = nullptr;
    QStackedWidget* m_tableStack = nullptr;
    QLabel* m_emptyTitleLabel = nullptr;
    QLabel* m_emptyDescLabel = nullptr;
    QTableWidget* m_table = nullptr;
    QLabel* m_pageInfoLabel = nullptr;
    QPushButton* m_prevPageBtn = nullptr;
    QPushButton* m_nextPageBtn = nullptr;
};

} // namespace CyberShield

#endif // LOGINRECORDSPAGE_H

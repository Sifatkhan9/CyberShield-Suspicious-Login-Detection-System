#ifndef LOGMANAGER_H
#define LOGMANAGER_H

#include "Models/LoginRecord.h"

#include <QDate>
#include <QString>
#include <optional>
#include <vector>

namespace CyberShield {

/**
 * @brief Filter parameters for searching and filtering login records.
 */
struct LoginFilterCriteria {
    enum class StatusFilter {
        All,
        Successful,
        Failed
    };

    enum class SuspiciousFilter {
        All,
        SuspiciousOnly,
        NormalOnly
    };

    QString searchQuery;
    StatusFilter status = StatusFilter::All;
    SuspiciousFilter suspicious = SuspiciousFilter::All;
    bool useDateRange = false;
    QDate fromDate;
    QDate toDate;
};

/**
 * @brief Manages loading, saving, adding, deleting, searching, and filtering
 *        LoginRecord entries in local text-file storage (data/logins.txt).
 */
class LogManager {
public:
    explicit LogManager(const QString& loginsFilePath = QString());

    /**
     * @brief Loads records from disk into memory (newest first).
     */
    bool loadRecords(QString* errorMessage = nullptr);

    /**
     * @brief Writes all in-memory records back to disk.
     */
    bool saveRecords(QString* errorMessage = nullptr) const;

    /**
     * @brief Validates, assigns a unique ID, adds, and saves a new login record.
     */
    bool addRecord(LoginRecord record, QString* errorMessage = nullptr);

    /**
     * @brief Deletes the record with the given ID and persists changes to disk.
     */
    bool deleteRecord(const QString& recordId, QString* errorMessage = nullptr);

    /**
     * @brief Finds a single record by its unique recordId.
     */
    std::optional<LoginRecord> findById(const QString& recordId) const;

    /**
     * @brief Returns records matching all specified search and filter criteria.
     */
    std::vector<LoginRecord> filterRecords(const LoginFilterCriteria& criteria) const;

    const std::vector<LoginRecord>& allRecords() const;
    bool isFileAvailable() const;
    int malformedLineCount() const;
    QString filePath() const;
    QString generateNextRecordId() const;

    static bool validateRecord(const LoginRecord& record, QString* errorMessage = nullptr);

private:
    QString resolveDefaultFilePath() const;
    void sortNewestFirst();

    QString m_filePath;
    std::vector<LoginRecord> m_records;
    bool m_fileAvailable = false;
    int m_malformedLines = 0;
};

} // namespace CyberShield

#endif // LOGMANAGER_H

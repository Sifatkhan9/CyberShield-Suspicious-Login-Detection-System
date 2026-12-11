#ifndef LOGINRECORDDETAILSDIALOG_H
#define LOGINRECORDDETAILSDIALOG_H

#include "Models/LoginRecord.h"
#include "Models/SecurityFinding.h"

#include <QDialog>
#include <vector>

namespace CyberShield {

/**
 * @brief Read-only modal dialog displaying all available details of a LoginRecord
 *        along with any associated SecurityFindings.
 */
class LoginRecordDetailsDialog : public QDialog {
    Q_OBJECT

public:
    explicit LoginRecordDetailsDialog(const LoginRecord& record,
                                      const std::vector<SecurityFinding>& findings = {},
                                      QWidget* parent = nullptr);

private:
    void setupUi(const LoginRecord& record,
                 const std::vector<SecurityFinding>& findings);
};

} // namespace CyberShield

#endif // LOGINRECORDDETAILSDIALOG_H

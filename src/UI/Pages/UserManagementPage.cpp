#include "UI/Pages/UserManagementPage.h"

#include "UI/Components/StatCard.h"
#include "UI/Components/UiHelpers.h"
#include "UI/Dialogs/AddUserDialog.h"
#include "UI/Dialogs/EditUserDialog.h"
#include "UI/Dialogs/UserDetailsDialog.h"

#include <QColor>
#include <QComboBox>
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

UserManagementPage::UserManagementPage(UserManager* externalUserManager,
                                       LogManager* externalLogManager,
                                       QWidget* parent)
    : QWidget(parent) {
    if (externalUserManager) {
        m_userManager = externalUserManager;
    } else {
        m_ownedUserManager = std::make_unique<UserManager>();
        m_userManager = m_ownedUserManager.get();
    }

    if (externalLogManager) {
        m_logManager = externalLogManager;
    } else {
        m_ownedLogManager = std::make_unique<LogManager>();
        m_logManager = m_ownedLogManager.get();
    }

    setupUi();
    reloadData();
}

void UserManagementPage::setupUi() {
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

    auto* heading = new QLabel(QStringLiteral("User Management"), content);
    heading->setObjectName(QStringLiteral("pageHeading"));
    headingGroup->addWidget(heading);

    auto* subtitle = new QLabel(
        QStringLiteral("Manage registered users and monitor their account activity."),
        content);
    subtitle->setObjectName(QStringLiteral("pageSubtitle"));
    headingGroup->addWidget(subtitle);

    headerRow->addLayout(headingGroup, 1);

    auto* refreshBtn = new QPushButton(QStringLiteral("  Refresh"), content);
    refreshBtn->setObjectName(QStringLiteral("refreshUsersButton"));
    refreshBtn->setProperty("variant", QStringLiteral("secondary"));
    refreshBtn->setIcon(QIcon(QStringLiteral(":/icons/refresh.svg")));
    refreshBtn->setIconSize(QSize(15, 15));
    refreshBtn->setCursor(Qt::PointingHandCursor);
    connect(refreshBtn, &QPushButton::clicked, this, &UserManagementPage::reloadData);
    headerRow->addWidget(refreshBtn, 0, Qt::AlignVCenter);

    auto* addButton = new QPushButton(QStringLiteral("+ Add New User"), content);
    addButton->setObjectName(QStringLiteral("addUserButton"));
    addButton->setCursor(Qt::PointingHandCursor);
    connect(addButton, &QPushButton::clicked, this, &UserManagementPage::handleAddUser);
    headerRow->addWidget(addButton, 0, Qt::AlignVCenter);

    mainLayout->addLayout(headerRow);

    // ----- A. Summary Cards -----
    auto* cardsRow = new QHBoxLayout();
    cardsRow->setSpacing(16);

    m_totalUsersCard = new StatCard(
        QStringLiteral("Total Users"), QStringLiteral("0"),
        QStringLiteral(":/icons/users.svg"), QStringLiteral("#3B82F6"),
        QStringLiteral("Registered in users.txt"), content);
    cardsRow->addWidget(m_totalUsersCard);

    m_activeUsersCard = new StatCard(
        QStringLiteral("Active Users"), QStringLiteral("0"),
        QStringLiteral(":/icons/check_circle.svg"), QStringLiteral("#22C55E"),
        QStringLiteral("0% of total users"), content);
    cardsRow->addWidget(m_activeUsersCard);

    m_inactiveUsersCard = new StatCard(
        QStringLiteral("Inactive Users"), QStringLiteral("0"),
        QStringLiteral(":/icons/warning.svg"), QStringLiteral("#F59E0B"),
        QStringLiteral("0% of total users"), content);
    cardsRow->addWidget(m_inactiveUsersCard);

    m_failedUsersCard = new StatCard(
        QStringLiteral("Users with Failed Logins"), QStringLiteral("0"),
        QStringLiteral(":/icons/x_circle.svg"), QStringLiteral("#EF4444"),
        QStringLiteral("Matched against logins.txt"), content);
    cardsRow->addWidget(m_failedUsersCard);

    mainLayout->addLayout(cardsRow);

    // ----- Search, Filter & Sort Toolbar -----
    auto* filterCard = new QFrame(content);
    filterCard->setProperty("card", true);
    auto* filterRow = new QHBoxLayout(filterCard);
    filterRow->setContentsMargins(16, 14, 16, 14);
    filterRow->setSpacing(12);

    m_searchInput = new QLineEdit(filterCard);
    m_searchInput->setObjectName(QStringLiteral("usersSearchInput"));
    m_searchInput->setPlaceholderText(
        QStringLiteral("Search by username, full name, email, or user ID..."));
    m_searchInput->setClearButtonEnabled(true);
    connect(m_searchInput, &QLineEdit::textChanged,
            this, &UserManagementPage::applyFiltersAndSort);
    filterRow->addWidget(m_searchInput, 2);

    m_statusFilter = new QComboBox(filterCard);
    m_statusFilter->setObjectName(QStringLiteral("usersStatusFilter"));
    m_statusFilter->addItems({
        QStringLiteral("All Statuses"),
        QStringLiteral("Active"),
        QStringLiteral("Inactive")
    });
    m_statusFilter->setMinimumWidth(140);
    connect(m_statusFilter, &QComboBox::currentIndexChanged,
            this, &UserManagementPage::applyFiltersAndSort);
    filterRow->addWidget(m_statusFilter);

    m_sortCombo = new QComboBox(filterCard);
    m_sortCombo->setObjectName(QStringLiteral("usersSortCombo"));
    m_sortCombo->addItems({
        QStringLiteral("Sort: User ID"),
        QStringLiteral("Sort: Username (A-Z)"),
        QStringLiteral("Sort: Login Attempts"),
        QStringLiteral("Sort: Account Status")
    });
    m_sortCombo->setMinimumWidth(185);
    connect(m_sortCombo, &QComboBox::currentIndexChanged,
            this, &UserManagementPage::applyFiltersAndSort);
    filterRow->addWidget(m_sortCombo);

    auto* resetBtn = new QPushButton(QStringLiteral("Reset Filters"), filterCard);
    resetBtn->setObjectName(QStringLiteral("resetUsersFiltersButton"));
    resetBtn->setProperty("variant", QStringLiteral("secondary"));
    resetBtn->setCursor(Qt::PointingHandCursor);
    connect(resetBtn, &QPushButton::clicked, this, &UserManagementPage::resetFilters);
    filterRow->addWidget(resetBtn);

    mainLayout->addWidget(filterCard);

    // ----- B. Users Table Card -----
    auto* tableCard = new QFrame(content);
    tableCard->setProperty("card", true);
    auto* tableLayout = new QVBoxLayout(tableCard);
    tableLayout->setContentsMargins(20, 18, 20, 18);
    tableLayout->setSpacing(12);

    auto* tableHeader = new QHBoxLayout();
    auto* tableTitle = new QLabel(QStringLiteral("Registered User Accounts"), tableCard);
    tableTitle->setObjectName(QStringLiteral("sectionTitle"));
    tableHeader->addWidget(tableTitle);
    tableHeader->addStretch(1);

    m_countLabel = new QLabel(QStringLiteral("0 users"), tableCard);
    m_countLabel->setObjectName(QStringLiteral("mutedText"));
    tableHeader->addWidget(m_countLabel);
    tableLayout->addLayout(tableHeader);

    // Stacked container: 0 = Empty State, 1 = Table
    m_tableStack = new QStackedWidget(tableCard);

    auto* emptyBox = new QFrame(m_tableStack);
    emptyBox->setObjectName(QStringLiteral("emptyStateBox"));
    emptyBox->setMinimumHeight(260);
    auto* emptyLayout = new QVBoxLayout(emptyBox);
    emptyLayout->setAlignment(Qt::AlignCenter);
    emptyLayout->setSpacing(8);

    m_emptyTitleLabel = new QLabel(QStringLiteral("No Registered Users Yet"), emptyBox);
    m_emptyTitleLabel->setObjectName(QStringLiteral("sectionTitle"));
    m_emptyTitleLabel->setAlignment(Qt::AlignCenter);
    emptyLayout->addWidget(m_emptyTitleLabel);

    m_emptyDescLabel = new QLabel(
        QStringLiteral("No user accounts exist in data/users.txt.\n"
                       "Click \"+ Add New User\" to register an account."),
        emptyBox);
    m_emptyDescLabel->setObjectName(QStringLiteral("mutedText"));
    m_emptyDescLabel->setAlignment(Qt::AlignCenter);
    m_emptyDescLabel->setWordWrap(true);
    emptyLayout->addWidget(m_emptyDescLabel);

    m_tableStack->addWidget(emptyBox);

    m_table = new QTableWidget(m_tableStack);
    m_table->setObjectName(QStringLiteral("usersTable"));
    UiHelpers::configureStandardTable(
        m_table,
        {QStringLiteral("User ID"), QStringLiteral("Username"),
         QStringLiteral("Full Name"), QStringLiteral("Email"),
         QStringLiteral("Account Status"), QStringLiteral("Total Login Attempts"),
         QStringLiteral("Last Login"), QStringLiteral("Actions")});
    m_table->horizontalHeader()->setSectionResizeMode(7, QHeaderView::Fixed);
    m_table->setColumnWidth(7, 290);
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

void UserManagementPage::reloadData() {
    if (m_userManager) {
        m_userManager->loadUsers();
    }
    if (m_logManager) {
        m_logManager->loadRecords();
    }
    updateSummaryCards();
    applyFiltersAndSort();
}

void UserManagementPage::updateSummaryCards() {
    if (!m_userManager) {
        return;
    }

    const auto& users = m_userManager->allUsers();
    const auto& logins = m_logManager ? m_logManager->allRecords()
                                      : std::vector<LoginRecord>{};

    const int total = static_cast<int>(users.size());
    int activeCount = 0;
    int inactiveCount = 0;
    int usersWithFailures = 0;

    for (const auto& u : users) {
        if (u.active) {
            ++activeCount;
        } else {
            ++inactiveCount;
        }
        const UserLoginStats stats = UserManager::calculateLoginStats(u.username, logins);
        if (stats.failedAttempts > 0) {
            ++usersWithFailures;
        }
    }

    const QLocale locale;
    const int activePct = (total > 0) ? qRound((activeCount * 100.0) / total) : 0;
    const int inactivePct = (total > 0) ? qRound((inactiveCount * 100.0) / total) : 0;

    m_totalUsersCard->setValue(locale.toString(total));
    m_activeUsersCard->setValue(locale.toString(activeCount));
    m_activeUsersCard->setCaption(QStringLiteral("%1% of total users").arg(activePct));
    m_inactiveUsersCard->setValue(locale.toString(inactiveCount));
    m_inactiveUsersCard->setCaption(QStringLiteral("%1% of total users").arg(inactivePct));
    m_failedUsersCard->setValue(locale.toString(usersWithFailures));
}

void UserManagementPage::applyFiltersAndSort() {
    if (!m_userManager) {
        return;
    }

    UserFilterCriteria criteria;
    criteria.searchQuery = m_searchInput->text();
    if (m_statusFilter->currentIndex() == 1) {
        criteria.status = UserFilterCriteria::StatusFilter::ActiveOnly;
    } else if (m_statusFilter->currentIndex() == 2) {
        criteria.status = UserFilterCriteria::StatusFilter::InactiveOnly;
    }

    m_displayedUsers = m_userManager->filterUsers(criteria);

    const auto& logins = m_logManager ? m_logManager->allRecords()
                                      : std::vector<LoginRecord>{};
    const int sortMode = m_sortCombo->currentIndex();
    std::stable_sort(m_displayedUsers.begin(), m_displayedUsers.end(),
                     [&](const User& a, const User& b) {
                         switch (sortMode) {
                             case 1: // Username A-Z
                                 return a.username.compare(b.username, Qt::CaseInsensitive) < 0;
                             case 2: { // Total Login Attempts descending
                                 const int countA =
                                     UserManager::calculateLoginStats(a.username, logins).totalAttempts;
                                 const int countB =
                                     UserManager::calculateLoginStats(b.username, logins).totalAttempts;
                                 if (countA != countB) {
                                     return countA > countB;
                                 }
                                 return a.userId < b.userId;
                             }
                             case 3: // Active first
                                 if (a.active != b.active) {
                                     return a.active && !b.active;
                                 }
                                 return a.userId < b.userId;
                             case 0:
                             default:
                                 return a.userId < b.userId;
                         }
                     });

    renderTable();
}

void UserManagementPage::resetFilters() {
    m_searchInput->clear();
    m_statusFilter->setCurrentIndex(0);
    m_sortCombo->setCurrentIndex(0);
    applyFiltersAndSort();
}

void UserManagementPage::renderTable() {
    const int totalDisplayed = static_cast<int>(m_displayedUsers.size());
    const int totalAll = m_userManager ? static_cast<int>(m_userManager->allUsers().size()) : 0;

    m_countLabel->setText(
        QStringLiteral("Showing %1 of %2 user(s)").arg(totalDisplayed).arg(totalAll));

    if (totalDisplayed == 0) {
        if (totalAll == 0) {
            m_emptyTitleLabel->setText(QStringLiteral("No Registered Users Yet"));
            m_emptyDescLabel->setText(QStringLiteral(
                "No user accounts exist in data/users.txt.\n"
                "Click \"+ Add New User\" to register an account."));
        } else {
            m_emptyTitleLabel->setText(QStringLiteral("No Matching Users"));
            m_emptyDescLabel->setText(QStringLiteral(
                "No user accounts match your current search or filter criteria.\n"
                "Try adjusting the filters or click \"Reset Filters\"."));
        }
        m_table->setRowCount(0);
        m_tableStack->setCurrentIndex(0);
        return;
    }

    const auto& logins = m_logManager ? m_logManager->allRecords()
                                      : std::vector<LoginRecord>{};

    m_table->setRowCount(totalDisplayed);
    for (int r = 0; r < totalDisplayed; ++r) {
        const auto& u = m_displayedUsers[static_cast<size_t>(r)];
        const UserLoginStats stats = UserManager::calculateLoginStats(u.username, logins);

        m_table->setItem(r, 0, new QTableWidgetItem(u.userId));
        m_table->setItem(r, 1, new QTableWidgetItem(u.username));

        auto* nameItem = new QTableWidgetItem(
            u.fullName.isEmpty() ? QStringLiteral("\u2014") : u.fullName);
        if (u.fullName.isEmpty()) {
            nameItem->setForeground(QColor(QStringLiteral("#94A3B8")));
        }
        m_table->setItem(r, 2, nameItem);

        auto* emailItem = new QTableWidgetItem(
            u.email.isEmpty() ? QStringLiteral("\u2014") : u.email);
        if (u.email.isEmpty()) {
            emailItem->setForeground(QColor(QStringLiteral("#94A3B8")));
        }
        m_table->setItem(r, 3, emailItem);

        m_table->setCellWidget(
            r, 4,
            UiHelpers::createStatusBadgeCell(
                u.statusText(),
                u.active ? QStringLiteral("success") : QStringLiteral("warning"),
                m_table));

        m_table->setItem(r, 5, new QTableWidgetItem(QString::number(stats.totalAttempts)));

        auto* lastLoginItem = new QTableWidgetItem(
            stats.lastLogin.isEmpty() ? QStringLiteral("Not available") : stats.lastLogin);
        if (stats.lastLogin.isEmpty()) {
            lastLoginItem->setForeground(QColor(QStringLiteral("#94A3B8")));
        }
        m_table->setItem(r, 6, lastLoginItem);

        // Actions cell: Details, Edit, Activate/Deactivate, Delete
        auto* actionBox = new QWidget(m_table);
        auto* actionRow = new QHBoxLayout(actionBox);
        actionRow->setContentsMargins(4, 4, 4, 4);
        actionRow->setSpacing(5);

        const QString idCopy = u.userId;

        auto* detailsBtn = new QPushButton(QStringLiteral("Details"), actionBox);
        detailsBtn->setObjectName(QStringLiteral("tableActionBtn"));
        detailsBtn->setProperty("variant", QStringLiteral("secondary"));
        detailsBtn->setCursor(Qt::PointingHandCursor);
        connect(detailsBtn, &QPushButton::clicked, this, [this, idCopy]() {
            handleViewDetails(idCopy);
        });
        actionRow->addWidget(detailsBtn);

        auto* editBtn = new QPushButton(QStringLiteral("Edit"), actionBox);
        editBtn->setObjectName(QStringLiteral("tableActionBtn"));
        editBtn->setProperty("variant", QStringLiteral("secondary"));
        editBtn->setCursor(Qt::PointingHandCursor);
        connect(editBtn, &QPushButton::clicked, this, [this, idCopy]() {
            handleEditUser(idCopy);
        });
        actionRow->addWidget(editBtn);

        auto* toggleBtn = new QPushButton(
            u.active ? QStringLiteral("Deactivate") : QStringLiteral("Activate"), actionBox);
        toggleBtn->setObjectName(QStringLiteral("tableActionBtn"));
        toggleBtn->setProperty("variant", QStringLiteral("secondary"));
        toggleBtn->setCursor(Qt::PointingHandCursor);
        connect(toggleBtn, &QPushButton::clicked, this, [this, idCopy]() {
            handleToggleStatus(idCopy);
        });
        actionRow->addWidget(toggleBtn);

        auto* deleteBtn = new QPushButton(QStringLiteral("Delete"), actionBox);
        deleteBtn->setObjectName(QStringLiteral("tableDeleteBtn"));
        deleteBtn->setProperty("variant", QStringLiteral("danger"));
        deleteBtn->setCursor(Qt::PointingHandCursor);
        connect(deleteBtn, &QPushButton::clicked, this, [this, idCopy]() {
            handleDeleteUser(idCopy);
        });
        actionRow->addWidget(deleteBtn);

        m_table->setCellWidget(r, 7, actionBox);
    }

    m_tableStack->setCurrentIndex(1);
}

void UserManagementPage::handleAddUser() {
    AddUserDialog dialog(m_userManager, this);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    QString errorMessage;
    if (!m_userManager->addUser(dialog.user(), &errorMessage)) {
        QMessageBox::warning(this, QStringLiteral("Add User Failed"), errorMessage);
        return;
    }

    updateSummaryCards();
    applyFiltersAndSort();
    emit usersChanged();
}

void UserManagementPage::handleViewDetails(const QString& userId) {
    if (!m_userManager) {
        return;
    }
    const auto userOpt = m_userManager->findById(userId);
    if (!userOpt.has_value()) {
        return;
    }

    const auto& logins = m_logManager ? m_logManager->allRecords()
                                      : std::vector<LoginRecord>{};
    const UserLoginStats stats = UserManager::calculateLoginStats(userOpt->username, logins);

    UserDetailsDialog dialog(*userOpt, stats, this);
    dialog.exec();
}

void UserManagementPage::handleEditUser(const QString& userId) {
    if (!m_userManager) {
        return;
    }
    const auto userOpt = m_userManager->findById(userId);
    if (!userOpt.has_value()) {
        return;
    }

    EditUserDialog dialog(*userOpt, this);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    QString errorMessage;
    if (!m_userManager->updateUser(dialog.updatedUser(), &errorMessage)) {
        QMessageBox::warning(this, QStringLiteral("Update Failed"), errorMessage);
        return;
    }

    updateSummaryCards();
    applyFiltersAndSort();
    emit usersChanged();
}

void UserManagementPage::handleToggleStatus(const QString& userId) {
    if (!m_userManager) {
        return;
    }
    const auto userOpt = m_userManager->findById(userId);
    if (!userOpt.has_value()) {
        return;
    }

    QString errorMessage;
    if (!m_userManager->setUserActive(userId, !userOpt->active, &errorMessage)) {
        QMessageBox::warning(this, QStringLiteral("Status Update Failed"), errorMessage);
        return;
    }

    updateSummaryCards();
    applyFiltersAndSort();
    emit usersChanged();
}

void UserManagementPage::handleDeleteUser(const QString& userId) {
    if (!m_userManager) {
        return;
    }
    const auto userOpt = m_userManager->findById(userId);
    if (!userOpt.has_value()) {
        return;
    }

    const auto reply = QMessageBox::question(
        this,
        QStringLiteral("Confirm User Deletion"),
        QStringLiteral("Delete user account %1 (\"%2\")?\n\n"
                       "Historical login records in data/logins.txt will be preserved.")
            .arg(userOpt->userId, userOpt->username),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);

    if (reply != QMessageBox::Yes) {
        return;
    }

    QString errorMessage;
    if (!m_userManager->deleteUser(userId, &errorMessage)) {
        QMessageBox::warning(this, QStringLiteral("Delete Failed"), errorMessage);
        return;
    }

    updateSummaryCards();
    applyFiltersAndSort();
    emit usersChanged();
}

} // namespace CyberShield

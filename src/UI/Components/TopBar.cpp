#include "UI/Components/TopBar.h"

#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSize>
#include <QVBoxLayout>

namespace CyberShield {

namespace {
constexpr int kTopBarHeight = 74;
} // namespace

TopBar::TopBar(QWidget* parent)
    : QWidget(parent) {
    setObjectName(QStringLiteral("topBar"));
    setFixedHeight(kTopBarHeight);
    setAttribute(Qt::WA_StyledBackground, true);
    setupUi();
}

void TopBar::setupUi() {
    auto* layout = new QHBoxLayout(this);
    layout->setContentsMargins(28, 12, 28, 12);
    layout->setSpacing(16);

    // Left: Page title & short description
    auto* titleGroup = new QVBoxLayout();
    titleGroup->setSpacing(2);
    titleGroup->setContentsMargins(0, 0, 0, 0);

    m_titleLabel = new QLabel(QStringLiteral("Dashboard"), this);
    m_titleLabel->setObjectName(QStringLiteral("pageTitle"));
    titleGroup->addWidget(m_titleLabel);

    m_descriptionLabel = new QLabel(
        QStringLiteral("Monitor login activity and account security."), this);
    m_descriptionLabel->setObjectName(QStringLiteral("mutedText"));
    titleGroup->addWidget(m_descriptionLabel);

    layout->addLayout(titleGroup, 1);

    // Right: Search field
    m_searchEdit = new QLineEdit(this);
    m_searchEdit->setObjectName(QStringLiteral("globalSearch"));
    m_searchEdit->setPlaceholderText(QStringLiteral("Search records..."));
    m_searchEdit->setMinimumWidth(220);
    m_searchEdit->setMaximumWidth(280);
    m_searchEdit->setClearButtonEnabled(true);
    connect(m_searchEdit, &QLineEdit::textChanged, this, &TopBar::searchTextChanged);
    layout->addWidget(m_searchEdit);

    // Notification button
    auto* notifyButton = new QPushButton(this);
    notifyButton->setObjectName(QStringLiteral("iconButton"));
    notifyButton->setIcon(QIcon(QStringLiteral(":/icons/bell.svg")));
    notifyButton->setIconSize(QSize(18, 18));
    notifyButton->setFixedSize(38, 38);
    notifyButton->setToolTip(QStringLiteral("Security Notifications"));
    notifyButton->setCursor(Qt::PointingHandCursor);
    connect(notifyButton, &QPushButton::clicked, this, &TopBar::notificationsClicked);
    layout->addWidget(notifyButton);

    // Administrator profile badge
    auto* profilePill = new QFrame(this);
    profilePill->setObjectName(QStringLiteral("topBarProfile"));
    auto* pillLayout = new QHBoxLayout(profilePill);
    pillLayout->setContentsMargins(8, 4, 12, 4);
    pillLayout->setSpacing(8);

    auto* avatar = new QLabel(QStringLiteral("AD"), profilePill);
    avatar->setObjectName(QStringLiteral("avatarBadgeSmall"));
    avatar->setFixedSize(28, 28);
    avatar->setAlignment(Qt::AlignCenter);
    pillLayout->addWidget(avatar);

    auto* nameLabel = new QLabel(QStringLiteral("Admin"), profilePill);
    nameLabel->setObjectName(QStringLiteral("profileName"));
    pillLayout->addWidget(nameLabel);

    layout->addWidget(profilePill);
}

void TopBar::setPageInfo(const QString& title, const QString& description) {
    if (m_titleLabel) {
        m_titleLabel->setText(title);
    }
    if (m_descriptionLabel) {
        m_descriptionLabel->setText(description);
    }
}

} // namespace CyberShield

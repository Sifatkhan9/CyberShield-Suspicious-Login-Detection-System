<div align="center">

# CyberShield
### Suspicious Login Detection & Security Monitoring System

[![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Qt 6](https://img.shields.io/badge/Qt-6%20Widgets-41CD52?style=for-the-badge&logo=qt&logoColor=white)](https://www.qt.io/)
[![CMake](https://img.shields.io/badge/CMake-3.16%2B-064F8C?style=for-the-badge&logo=cmake&logoColor=white)](https://cmake.org/)
[![Tests](https://img.shields.io/badge/Detection%20Tests-15%2F15%20Passing-22C55E?style=for-the-badge)](#testing--verification)
[![Platform](https://img.shields.io/badge/Platform-Windows%20Desktop-0078D6?style=for-the-badge&logo=windows&logoColor=white)](#quick-start-windows)

**CyberShield** is a native **C++17 & Qt 6 Widgets** desktop cybersecurity monitoring platform designed to analyze authentication logs, detect suspicious login patterns through a configurable 5-rule chronological engine, and empower administrators with live alerts, custom vector analytics, and one-click CSV/PDF reporting.

<br/>

<img src="docs/screenshots/02_dashboard.png" alt="CyberShield Security Dashboard" width="92%" />

</div>

---

## Why CyberShield?

Manual inspection of raw authentication logs is slow, error-prone, and makes multi-step attack patterns easy to miss. **CyberShield** transforms plain-text authentication records into a commercial-grade dark-theme desktop security console with:

- **Zero Web Frameworks or External Databases:** Built 100% in native C++17, STL, and Qt 6 Widgets with resilient local text & JSON persistence.
- **Strict Separation of Concerns:** Clean 4-layer architecture isolating UI widgets (`src/UI/`), workflow managers (`src/Managers/`), core algorithms (`src/Core/`), and data models (`src/Models/`).
- **Transparent Rule-Based Detection:** Chronological, per-user analysis with deterministic deduplication and runtime-configurable thresholds (`data/settings.json`).

---

## Visual Showcase

| Administrator Login | Security Alerts & Investigation |
| :---: | :---: |
| <img src="docs/screenshots/01_login.png" alt="Login Screen" width="100%" /> | <img src="docs/screenshots/05_alerts.png" alt="Security Alerts" width="100%" /> |
| *Two-panel dark login UI with eye toggle & session lifecycle* | *New → Acknowledged → Resolved workflow with timestamped notes* |

| Reports & Custom Qt Analytics | Configurable Detection Rules & Backup |
| :---: | :---: |
| <img src="docs/screenshots/06_reports.png" alt="Reports & Analytics" width="100%" /> | <img src="docs/screenshots/07_settings.png" alt="Settings & Rules" width="100%" /> |
| *Custom `QPainter` bar/donut charts + UTF-8 CSV & A4 PDF export* | *Live rule thresholds (`settings.json`), password updates & Backup/Restore* |

---

## Key Features

### 1. Administrator Authentication & Session Lifecycle
- Two-panel `LoginWindow` with required-field validation, masked password input, and Show/Hide eye toggle.
- Lazy single-instance `MainWindow` creation guarantees the dashboard is never accessible before authentication and cleanly terminates sessions on **Logout**.

### 2. Data-Driven Security Dashboard
- Live KPI cards (**Total Login Attempts**, **Successful Logins**, **Failed Logins**, **Suspicious Activities** with High/Medium breakdown).
- One-click **Run Security Scan**, newest-first **Recent Login Activity** table, deterministic **Overall Security Posture** (`High Risk` > `Attention Required` > `Secure`), live clock respecting user date/time format settings, and **Quick Actions**.

### 3. Login Records & User Management (Full CRUD)
- **Login Records:** Add simulated authentication events, view detailed records with linked detection explanations, delete with confirmation, paginate (20 rows/page), and combine case-insensitive search + status + suspicious + date-range filters.
- **User Management:** Register, edit, activate/deactivate, search, sort, and delete monitored accounts (preserving historical login logs) with real per-user login statistics calculated from `LogManager`.

### 4. 5-Rule Chronological Detection Engine
Every scan groups records per user, sorts each user's history chronologically (oldest → newest), evaluates all active rules from `data/settings.json`, and deduplicates findings cleanly in `data/findings.txt`:

| # | Detection Rule | Default Condition | Risk Level | Key Behavior |
|---|---|---|---|---|
| **1** | **Three Consecutive Failed Logins** | `>= 3` consecutive failures | `MEDIUM` | Fires once per streak; resets on any successful login |
| **2** | **Five Failed Login Attempts** | `>= 5` failures in `24h` window | `HIGH` | Sliding time-window burst detection |
| **3** | **Unusual Login Hours** | Success in `12:00 AM – 5:00 AM` | `MEDIUM` | Supports both same-day and overnight ranges |
| **4** | **Success After Multiple Failures** | Success after `>= 3` failures | `HIGH` | Flags potential post-brute-force compromise |
| **5** | **Unknown Username** | User not in `UserManager` | `HIGH` | Skipped if `users.txt` fails to load (zero false positives) |

### 5. Security Alerts Investigation Workflow
- Full lifecycle tracking: **`New` → `Acknowledged` → `Resolved`** (plus explicit confirmation to reopen).
- Append-only timestamped **Investigation Notes** (never overwrites previous notes) and direct **View Related Login Record** lookup.
- Resolving alerts immediately updates Dashboard unresolved metrics while keeping full audit history intact.

### 6. Reports, Custom Qt Charts & Exports
- **Custom `QPainter` Vector Charts** (no external chart dependencies): Daily Successful vs. Failed grouped bar chart, Status Donut ring, and Findings-by-Rule horizontal bar chart.
- **Date Range Presets & Custom Validation:** Today, Last 7 / 30 / 90 Days, or validated Custom Range, plus **Top 10 Active Usernames** ranking.
- **Export:** RFC 4180 UTF-8 **CSV** export and native A4 **`QPdfWriter`** executive **PDF** reports respecting active filters.

### 7. Settings, Persistence & Backup/Restore
- Atomic JSON persistence (`data/settings.json` via `QJsonDocument` + `QSaveFile`) with corruption fallback and input validation.
- Live **Font Size** (`9–12 pt`), **Date/Time Format**, **Dashboard Auto-Refresh**, **Administrator Password Change**, **Timestamped Data Backup**, and **Validated Restore Backup**.

---

## System Architecture

```mermaid
flowchart LR
    UI["Presentation Layer\nsrc/UI/\nLoginWindow • MainWindow\n6 Pages • StatCard • ChartWidgets"]
    MGR["Manager Layer\nsrc/Managers/\nLogManager • UserManager\nDetectionManager • AlertManager\nAnalyticsManager • SettingsManager"]
    CORE["Core & Models\nsrc/Core/ & src/Models/\nAuthManager • DetectionEngine\nLoginRecord • User\nSecurityFinding • AppSettings"]
    DATA["Local Storage\ndata/\nusers.txt • logins.txt\nfindings.txt • settings.json\nadmin_config.txt"]

    UI --> MGR
    MGR --> CORE
    MGR --> DATA
    CORE --> DATA
```

---

## Project Structure

```text
CyberShield/
├── CMakeLists.txt                       # C++17 + Qt 6 Widgets + Unit Test target
├── README.md                            # Project documentation
├── .gitignore                           # Excludes build/, dist/, and local credentials
│
├── src/
│   ├── main.cpp                         # Entry point, font/theme loader & session lifecycle
│   ├── Core/
│   │   ├── AuthManager.h/.cpp           # Admin credential validation, session & password update
│   │   └── DetectionEngine.h/.cpp       # Configurable 5-rule chronological detection engine
│   ├── Models/
│   │   ├── LoginRecord.h                # Authentication event struct
│   │   ├── User.h                       # Monitored user account struct
│   │   ├── SecurityFinding.h            # Alert/finding struct & InvestigationNote
│   │   └── AppSettings.h                # General, detection-rule & appearance settings
│   ├── Managers/
│   │   ├── LogManager.h/.cpp            # Login CRUD, backward-compatible parsing & filtering
│   │   ├── UserManager.h/.cpp           # User CRUD, email validation & login statistics
│   │   ├── DetectionManager.h/.cpp      # Scan coordination, deduplication & findings.txt I/O
│   │   ├── AlertManager.h/.cpp          # Alert filtering, status transitions & notes
│   │   ├── AnalyticsManager.h/.cpp      # Date grouping, user rankings, CSV & PDF export
│   │   ├── SettingsManager.h/.cpp       # Atomic JSON settings & Backup/Restore
│   │   └── DashboardManager.h/.cpp      # Aggregates live dashboard KPIs & posture
│   └── UI/
│       ├── LoginWindow.h/.cpp           # Two-panel administrator login window
│       ├── MainWindow.h/.cpp            # Sidebar + TopBar + QStackedWidget shell
│       ├── Components/                  # Sidebar, TopBar, StatCard, ChartWidgets, UiHelpers
│       ├── Dialogs/                     # Add/Edit/Details dialogs for Logs, Users & Alerts
│       └── Pages/                       # Dashboard, LoginRecords, Users, Alerts, Reports, Settings
│
├── resources/
│   ├── resources.qrc                    # Embedded Qt resources
│   ├── icons/                           # 15+ custom SVG icons
│   └── styles/dark_theme.qss            # Unified dark cybersecurity QSS design system
│
├── tests/
│   └── DetectionEngineTests.cpp         # Standalone 15-test unit test executable
│
├── data/
│   ├── admin_config.example.txt         # Safe template for local demo credentials
│   ├── users.txt / logins.txt           # Local authentication & user storage
│   ├── findings.txt                     # Stored detection findings & investigation notes
│   └── demo_logins.txt / demo_alerts.txt# Optional clearly labeled demo datasets
│
└── docs/
    ├── CyberShield_Presentation.pptx    # 6-slide light-theme PowerPoint presentation
    ├── CyberShield_Presentation.html    # Interactive browser slide deck
    └── screenshots/                     # Real application screenshots
```

---

## Quick Start (Windows)

### Prerequisites
- **64-bit C++17 Compiler** (MinGW-w64 GCC 11+ via [MSYS2](https://www.msys2.org/) or Official Qt Online Installer, or MSVC 2022)
- **CMake 3.16+** and **Ninja**
- **Qt 6** (`Qt6::Widgets`, optional `Qt6::Svg`)

*(MSYS2 one-liner)*:
```bash
pacman -S mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja mingw-w64-ucrt-x86_64-qt6-base mingw-w64-ucrt-x86_64-qt6-svg
```

### Setup Demo Credentials
Copy the example configuration file before your first launch:
```powershell
Copy-Item .\data\admin_config.example.txt .\data\admin_config.txt
```
Default demonstration login: **`admin`** / **`admin123`**

### Build & Run
```powershell
# 1. Configure
cmake -S . -B build -G Ninja

# 2. Build both the desktop app and the unit test executable
cmake --build build

# 3. Run unit tests
.\build\CyberShieldDetectionTests.exe

# 4. Launch CyberShield
.\build\CyberShield.exe
```

---

## Testing & Verification

CyberShield includes an isolated console test target (`CyberShieldDetectionTests`) verifying all 5 detection rules, chronological out-of-order sorting, multi-user isolation, invalid timestamp handling, missing-user-file safety, scan deduplication, persistence, and `DashboardManager` posture precedence:

```text
Passed: 15, Failed: 0
```

All 10 development phases have also been verified end-to-end across authentication, CRUD persistence, alert lifecycle transitions, CSV/PDF exports, settings persistence, and backup/restore.

---

## Presentation Deck

A ready-to-present **6-slide light-theme deck** with real application screenshots is included in `docs/`:
- **PowerPoint:** [`docs/CyberShield_Presentation.pptx`](docs/CyberShield_Presentation.pptx)
- **Interactive HTML:** [`docs/CyberShield_Presentation.html`](docs/CyberShield_Presentation.html)

---

## Academic Scope & Security Note

CyberShield is an **offline, rule-based university software engineering project** simulating enterprise security monitoring workflows. Local plain-text credentials (`data/admin_config.txt`, gitignored by default) are strictly for offline demonstration — production authentication systems should use salted cryptographic password hashing (e.g., Argon2id or bcrypt) and immutable append-only audit logs.

---

<div align="center">
  Built with <strong>C++17</strong> &amp; <strong>Qt 6 Widgets</strong> • Developed by <strong>Sifat Khan</strong>
</div>

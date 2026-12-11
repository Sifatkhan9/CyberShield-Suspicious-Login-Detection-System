cmake_minimum_required(VERSION 3.16)

project(CyberShield
    VERSION 1.0.0
    DESCRIPTION "CyberShield - Suspicious Login Detection System"
    LANGUAGES CXX
)

# Require C++17 standard
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Enable Qt automatic code generators:
# - AUTOMOC: Meta-Object Compiler (handles Q_OBJECT, signals, slots)
# - AUTORCC: Resource Compiler (bundles .qrc files into the executable)
# - AUTOUIC: User Interface Compiler (handles .ui files if added later)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

# Locate Qt 6 and the Widgets module (required)
find_package(Qt6 REQUIRED COMPONENTS Widgets)

# Optionally locate Qt 6 SVG support for rendering SVG icons
find_package(Qt6 QUIET COMPONENTS Svg)

# Source and header files
set(PROJECT_SOURCES
    src/main.cpp
    src/Core/AuthManager.h
    src/Core/AuthManager.cpp
    src/Core/DetectionEngine.h
    src/Core/DetectionEngine.cpp
    src/Models/LoginRecord.h
    src/Models/User.h
    src/Models/SecurityFinding.h
    src/Models/AppSettings.h
    src/Managers/LogManager.h
    src/Managers/LogManager.cpp
    src/Managers/UserManager.h
    src/Managers/UserManager.cpp
    src/Managers/DetectionManager.h
    src/Managers/DetectionManager.cpp
    src/Managers/SettingsManager.h
    src/Managers/SettingsManager.cpp
    src/Managers/AlertManager.h
    src/Managers/AlertManager.cpp
    src/Managers/AnalyticsManager.h
    src/Managers/AnalyticsManager.cpp
    src/Managers/DashboardManager.h
    src/Managers/DashboardManager.cpp
    src/UI/LoginWindow.h
    src/UI/LoginWindow.cpp
    src/UI/MainWindow.h
    src/UI/MainWindow.cpp
    src/UI/Dialogs/AddLoginRecordDialog.h
    src/UI/Dialogs/AddLoginRecordDialog.cpp
    src/UI/Dialogs/LoginRecordDetailsDialog.h
    src/UI/Dialogs/LoginRecordDetailsDialog.cpp
    src/UI/Dialogs/AddUserDialog.h
    src/UI/Dialogs/AddUserDialog.cpp
    src/UI/Dialogs/EditUserDialog.h
    src/UI/Dialogs/EditUserDialog.cpp
    src/UI/Dialogs/UserDetailsDialog.h
    src/UI/Dialogs/UserDetailsDialog.cpp
    src/UI/Dialogs/AlertDetailsDialog.h
    src/UI/Dialogs/AlertDetailsDialog.cpp
    src/UI/Components/UiHelpers.h
    src/UI/Components/UiHelpers.cpp
    src/UI/Components/StatCard.h
    src/UI/Components/StatCard.cpp
    src/UI/Components/ChartWidgets.h
    src/UI/Components/ChartWidgets.cpp
    src/UI/Components/Sidebar.h
    src/UI/Components/Sidebar.cpp
    src/UI/Components/TopBar.h
    src/UI/Components/TopBar.cpp
    src/UI/Pages/DashboardPage.h
    src/UI/Pages/DashboardPage.cpp
    src/UI/Pages/LoginRecordsPage.h
    src/UI/Pages/LoginRecordsPage.cpp
    src/UI/Pages/UserManagementPage.h
    src/UI/Pages/UserManagementPage.cpp
    src/UI/Pages/SecurityAlertsPage.h
    src/UI/Pages/SecurityAlertsPage.cpp
    src/UI/Pages/ReportsPage.h
    src/UI/Pages/ReportsPage.cpp
    src/UI/Pages/SettingsPage.h
    src/UI/Pages/SettingsPage.cpp
    resources/resources.qrc
)

# Define the desktop executable
add_executable(CyberShield ${PROJECT_SOURCES})

# Include the src/ directory so headers can be included via relative paths (e.g., "UI/MainWindow.h")
target_include_directories(CyberShield PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

# Link Qt 6 Widgets
target_link_libraries(CyberShield PRIVATE
    Qt6::Widgets
)

if(Qt6Svg_FOUND)
    target_link_libraries(CyberShield PRIVATE Qt6::Svg)
endif()

# Ensure UTF-8 source handling on MSVC
if(MSVC)
    target_compile_options(CyberShield PRIVATE /utf-8)
endif()

# Hide the console window on Windows and configure macOS bundle if built there
set_target_properties(CyberShield PROPERTIES
    WIN32_EXECUTABLE TRUE
    MACOSX_BUNDLE TRUE
)

# Copy the data/ directory next to the executable after building
add_custom_command(TARGET CyberShield POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        ${CMAKE_CURRENT_SOURCE_DIR}/data
        $<TARGET_FILE_DIR:CyberShield>/data
    COMMENT "Copying data files to build output directory..."
)

# Isolated Detection Engine unit test executable (console app, no UI dependencies)
add_executable(CyberShieldDetectionTests
    tests/DetectionEngineTests.cpp
    src/Core/DetectionEngine.h
    src/Core/DetectionEngine.cpp
    src/Managers/LogManager.h
    src/Managers/LogManager.cpp
    src/Managers/UserManager.h
    src/Managers/UserManager.cpp
    src/Managers/DetectionManager.h
    src/Managers/DetectionManager.cpp
    src/Managers/SettingsManager.h
    src/Managers/SettingsManager.cpp
    src/Managers/AlertManager.h
    src/Managers/AlertManager.cpp
    src/Managers/DashboardManager.h
    src/Managers/DashboardManager.cpp
)

target_include_directories(CyberShieldDetectionTests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(CyberShieldDetectionTests PRIVATE
    Qt6::Core
)

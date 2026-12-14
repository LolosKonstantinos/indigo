find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)

set(CMAKE_AUTOMOC ON)


add_library(user_verifier STATIC User_verifier.cpp
        User_verifier.h
        VerifyWindow.cpp
        VerifyWindow.h
        SettingsWindow.cpp
        SettingsWindow.h
        CreateUserWindow.cpp
        CreateUserWindow.h  )

target_link_libraries(user_verifier PRIVATE
        Qt${QT_VERSION_MAJOR}::Widgets
        crypto_utils
        PkgConfig::SODIUM
        indigo_types
        indigo_errors
        logger
        config
)

target_link_libraries(user_verifier PUBLIC buttons labels)
target_include_directories(user_verifier PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
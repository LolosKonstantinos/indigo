find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)

set(CMAKE_AUTOMOC ON)

add_library(buttons STATIC RoundedButton.cpp RoundedButton.h)

target_link_libraries(buttons PRIVATE Qt${QT_VERSION_MAJOR}::Widgets)

target_include_directories(buttons PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
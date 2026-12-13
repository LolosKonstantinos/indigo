find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)

set(CMAKE_AUTOMOC ON)

add_library(labels STATIC GenericLabel.cpp GenericLabel.h)

target_link_libraries(labels PRIVATE Qt${QT_VERSION_MAJOR}::Widgets)

target_include_directories(labels PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
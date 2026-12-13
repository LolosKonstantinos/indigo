find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)

set(CMAKE_AUTOMOC ON)


add_library(mainInterface SHARED MainInterface.cpp MainInterface.h)

target_link_libraries(mainInterface PRIVATE Qt${QT_VERSION_MAJOR}::Widgets)

target_include_directories(mainInterface PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
add_subdirectory(User_verifier)
add_subdirectory(buttons)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)

set(CMAKE_AUTOMOC ON)

add_library(qt_gui SHARED
        qt_gui_global.h
        qt_gui.cpp
        qt_gui.h
)


target_link_libraries(qt_gui PRIVATE
        Qt${QT_VERSION_MAJOR}::Widgets
        buttons
        user_verifier)


target_compile_definitions(qt_gui PRIVATE QT_GUI_LIBRARY)

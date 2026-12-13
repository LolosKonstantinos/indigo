add_subdirectory(User_verifier)
add_subdirectory(MainInterface)
add_subdirectory(buttons)
add_subdirectory(labels)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)

set(CMAKE_AUTOMOC ON)

add_library(qt_gui SHARED
        qt_gui_global.h
        qt_gui.cpp
        qt_gui.h
        MainView.cpp
        MainView.h
)


target_link_libraries(qt_gui PRIVATE
        Qt${QT_VERSION_MAJOR}::Widgets
        buttons
        labels
        user_verifier
        mainInterface
        logger
        tp_logger
        binary_tree
        hash_table
)


target_compile_definitions(qt_gui PRIVATE QT_GUI_LIBRARY)

#the interface that c code can call
add_library(gui_api STATIC gui_api.cpp gui_api.h)
target_link_libraries(gui_api PRIVATE qt_gui user_verifier)
target_include_directories(gui_api PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(gui_test gui_test_main.cpp)

target_link_libraries(gui_test PRIVATE Qt${QT_VERSION_MAJOR}::Widgets gui_api qt_gui buttons labels user_verifier logger
        tp_logger binary_tree
        hash_table
        PkgConfig::SODIUM
        config)
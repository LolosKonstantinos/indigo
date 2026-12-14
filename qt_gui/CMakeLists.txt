add_subdirectory(User_verifier)
add_subdirectory(MainInterface)
add_subdirectory(buttons)
add_subdirectory(labels)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)

set(CMAKE_AUTOMOC ON)

#the interface that c code can call
add_library(gui_api STATIC gui_api.cpp gui_api.h)
target_link_libraries(gui_api PRIVATE user_verifier Qt${QT_VERSION_MAJOR}::Widgets indigo_errors buttons labels)
target_include_directories(gui_api PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(gui_test gui_test_main.cpp)

target_link_libraries(gui_test PRIVATE Qt${QT_VERSION_MAJOR}::Widgets gui_api buttons labels user_verifier logger
        PkgConfig::SODIUM
        config)
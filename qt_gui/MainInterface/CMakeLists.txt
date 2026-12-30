find_package(QT NAMES Qt6 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)

set(CMAKE_AUTOMOC ON)


add_library(mainInterface STATIC MainInterface.cpp MainInterface.h
                                 TopBar.cpp TopBar.h
                                 UserIsland.cpp UserIsland.h
                                 OnlineView.cpp OnlineView.h
                                 FriendsView.cpp FriendsView.h
                                 TransfersView.cpp TransfersView.h
)

target_link_libraries(mainInterface PRIVATE Qt${QT_VERSION_MAJOR}::Widgets indigo_api indigo_types)

target_link_libraries(mainInterface PUBLIC buttons)

target_include_directories(mainInterface PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
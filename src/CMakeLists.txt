add_subdirectory(libs)
#add_subdirectory(qt_ui)

# Create the executable from main.c.
add_executable(${PROJECT_NAME}_tui main_tui.c)

add_executable(${PROJECT_NAME}_gui main_gui.c)

# Link the executable with the library.
target_link_libraries(${PROJECT_NAME}_tui PRIVATE indigo_core
                                                  crypto_utils
                                                  queue
                                                  binary_tree
                                                  ncursesw
                                                  PkgConfig::SODIUM
                                                  logger
                                                  tp_logger
                                                  config
                                                  event_flags
                                                  hash_table
                                                  ui
                                                  verify_user_tui
)
if(WIN32)
    target_link_libraries(${PROJECT_NAME}_tui PRIVATE ws2_32 IPHLPAPI)
endif ()

add_library(config SHARED config.c)

target_link_libraries(config PRIVATE PkgConfig::GLIB PkgConfig::SQLITE3 tp_logger)
target_link_libraries(config PUBLIC config_includes binary_tree)

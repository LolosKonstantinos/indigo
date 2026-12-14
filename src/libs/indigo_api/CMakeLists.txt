add_library(indigo_api STATIC indigo_api.c)

target_link_libraries(indigo_api PRIVATE queue
                                         event_flags
                                         PkgConfig::GLIB
)

target_link_libraries(indigo_api PUBLIC indigo_api_includes)


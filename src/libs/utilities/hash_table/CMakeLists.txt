add_library(hash_table SHARED hash_functions.c hash_table.c)
add_library(lht SHARED lht.c hash_functions.c)
add_library(dpht SHARED dpht.c hash_functions.c)
add_library(ducktable SHARED ducktable.c hash_functions.c)
add_library(goosetable SHARED goosetable.c hash_functions.c)

target_link_libraries(ducktable PRIVATE PkgConfig::SODIUM)

target_link_libraries(hash_table PUBLIC hash_table_includes)
target_link_libraries(lht PUBLIC hash_table_includes)
target_link_libraries(dpht PUBLIC hash_table_includes)
target_link_libraries(ducktable PUBLIC hash_table_includes)
target_link_libraries(goosetable PUBLIC hash_table_includes)
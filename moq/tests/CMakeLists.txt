set(
    CATALOG_TEST_SOURCE
    "catalog_test.c"
    "../moq_media/xqc_moq_catalog.c"
    "../cjson/cJSON.c"
    "../moq_transport/xqc_moq_track.c"
)

set(
    JITTERBUFFER_TEST_SOURCE
    "video_jitter_buffer_test.c"
)

include_directories(
    "${CMAKE_SOURCE_DIR}/"
    "${CMAKE_SOURCE_DIR}/include"
    ${CMAKE_SOURCE_DIR}
    ${CUNIT_INCLUDE_DIRS}
    ${LIBEVENT_INCLUDE_DIR}
)


add_executable(catalog_test ${CATALOG_TEST_SOURCE})
target_link_libraries(catalog_test ${APP_DEPEND_LIBS})


add_executable(jitter_buffer_test ${JITTERBUFFER_TEST_SOURCE})
target_link_libraries(jitter_buffer_test ${APP_DEPEND_LIBS})

add_executable(moq_message_vul_test "moq_message_vul_test.c")
target_link_libraries(moq_message_vul_test ${APP_DEPEND_LIBS})
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(moq_message_vul_test PRIVATE
        XQC_TEST_ALLOC_FAILURE)
    set_property(TARGET moq_message_vul_test APPEND_STRING PROPERTY
        LINK_FLAGS " -Wl,--wrap=realloc")
endif()

# Register the standalone MoQ test binaries with CTest so MoQ-on builds run
# them through ctest and scripts/validate.sh instead of leaving them as
# executables that no automated path ever executes.
add_test(NAME catalog_test COMMAND catalog_test)
add_test(NAME jitter_buffer_test COMMAND jitter_buffer_test)
add_test(NAME moq_message_vul_test COMMAND moq_message_vul_test)
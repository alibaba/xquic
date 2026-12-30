##### build test_client/test_server, demo_client/demo_server #####
# CUnit TODO: fix test unit on windows
find_package(CUnit 2.1)
enable_testing()
set(HAVE_CUNIT ${CUNIT_FOUND})
if(HAVE_CUNIT)
    add_custom_target(check COMMAND ${CMAKE_CTEST_COMMAND})
endif()

# find LibEvent include and library path
find_package(LibEvent 2.0.21)
if(NOT LIBEVENT_FOUND)
    message(FATAL_ERROR "libevent with required version not found")
endif()

include_directories(
    "${CMAKE_SOURCE_DIR}/"
    "${CMAKE_SOURCE_DIR}/include"
    ${CMAKE_SOURCE_DIR}
    ${CUNIT_INCLUDE_DIRS}
    ${LIBEVENT_INCLUDE_DIR}
)

set(TEST_SERVER_SOURCES
    test_server.c
    xqc_test_log.c
)

set(TEST_CLIENT_SOURCES
    test_client.c
    xqc_test_log.c
)

if(${CMAKE_SYSTEM_NAME} MATCHES "Windows")
    set(GETOPT_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/getopt.c
        CACHE STRING "xquic windows getopt source")

    set(TEST_SERVER_SOURCES
        ${TEST_SERVER_SOURCES}
        ${GETOPT_SOURCES}
    )

    set(TEST_CLIENT_SOURCES
        ${TEST_CLIENT_SOURCES}
        ${GETOPT_SOURCES}
    )
endif()


### test client/server ###
add_executable(test_server ${TEST_SERVER_SOURCES})
add_executable(test_client ${TEST_CLIENT_SOURCES})

# link libraries
if(CMAKE_SYSTEM_NAME MATCHES "Windows")
    set(APP_DEPEND_LIBS
        xquic-static
        ${SSL_LIB_PATH}
        ${LIBEVENT_LIBRARY}
        -lm
        CACHE STRING "xquic app depend libs")
else()
    set(APP_DEPEND_LIBS
        xquic-static
        ${SSL_LIB_PATH}
        ${LIBEVENT_LIBRARY}
        m
        dl
        stdc++
        pthread
        CACHE STRING "xquic app depend libs")
endif()

target_link_libraries(test_server ${APP_DEPEND_LIBS})
if(XQC_ENABLE_MOQ)
    add_executable(test_moqt_relay
        complex_case/test_moqt_relay.c
        complex_case/complex_case_common.c)
    target_link_libraries(test_moqt_relay ${APP_DEPEND_LIBS})
    add_executable(test_moqt_negotiation
        complex_case/test_moqt_negotiation.c
        complex_case/complex_case_common.c)
    target_link_libraries(test_moqt_negotiation ${APP_DEPEND_LIBS})
    if(XQC_ENABLE_WEBTRANSPORT)
        add_executable(test_moqt_webtransport
            complex_case/test_moqt_webtransport.c
            complex_case/complex_case_common.c)
        target_link_libraries(test_moqt_webtransport ${APP_DEPEND_LIBS})
        add_executable(test_moqt_demo_relay
            complex_case/test_moqt_demo_relay.c
            complex_case/complex_case_common.c)
        target_link_libraries(test_moqt_demo_relay ${APP_DEPEND_LIBS})
    endif()
    add_executable(moqt_interop
        ../interop/moqt/endpoint.c
        ../interop/moqt/fixture.c
        ../interop/moqt/media.c
        complex_case/complex_case_common.c)
    target_link_libraries(moqt_interop ${APP_DEPEND_LIBS})
endif()
if(XQC_ENABLE_WEBTRANSPORT)
    add_executable(test_webtransport
        complex_case/test_webtransport.c
        complex_case/complex_case_common.c)
    target_link_libraries(test_webtransport ${APP_DEPEND_LIBS})
endif()

add_executable(test_h3_qpack
    complex_case/test_h3_qpack.c
    complex_case/complex_case_common.c)
target_link_libraries(test_h3_qpack ${APP_DEPEND_LIBS})

add_executable(test_transport_recv
    complex_case/test_transport_recv.c
    complex_case/complex_case_common.c)
target_link_libraries(test_transport_recv ${APP_DEPEND_LIBS})
target_link_libraries(test_client ${APP_DEPEND_LIBS})

### deterministic in-process transfer benchmark, see scripts/perf_bench.sh ###
if(NOT CMAKE_SYSTEM_NAME MATCHES "Windows")
    add_executable(xqc_bench bench/xqc_bench.c)
    target_link_libraries(xqc_bench xquic-static ${SSL_LIB_PATH}
        m dl stdc++ pthread)
endif()


# A program that uses libxquic links it alone, without the static TLS libraries
# that the xquic target passes on to the targets linked with it.
add_executable(test_shared_client test_shared_client.c)
target_link_libraries(test_shared_client $<TARGET_LINKER_FILE:xquic>
    ${CMAKE_DL_LIBS})
add_dependencies(test_shared_client xquic)
if(APPLE)
    # libxquic.dylib has an @rpath install name, and CMake adds no rpath for a
    # library linked by its path: point the build tree's rpath at libxquic.
    set_property(TARGET test_shared_client APPEND PROPERTY
        BUILD_RPATH "$<TARGET_FILE_DIR:xquic>")
endif()
add_test(NAME test_shared_client COMMAND test_shared_client)


# build run_tests
if(HAVE_CUNIT)

    set (UNIT_TEST_DIR unittest)

    set(test_SOURCES
        xqc_test_log.c
        ${UNIT_TEST_DIR}/xqc_test_log_test.c
        ${UNIT_TEST_DIR}/main.c
        ${UNIT_TEST_DIR}/xqc_reliable_reset_test.c
        ${UNIT_TEST_DIR}/xqc_reset_stream_frame_test.c
        ${UNIT_TEST_DIR}/xqc_random_test.c
        ${UNIT_TEST_DIR}/xqc_pq_test.c
        ${UNIT_TEST_DIR}/xqc_common_test.c
        ${UNIT_TEST_DIR}/xqc_conn_test.c
        ${UNIT_TEST_DIR}/xqc_alloc_fail_test.c
        ${UNIT_TEST_DIR}/xqc_engine_test.c
        ${UNIT_TEST_DIR}/xqc_common_test.c
        ${UNIT_TEST_DIR}/xqc_vint_test.c
        ${UNIT_TEST_DIR}/xqc_packet_test.c
        ${UNIT_TEST_DIR}/xqc_recv_record_test.c
        ${UNIT_TEST_DIR}/xqc_reno_test.c
        ${UNIT_TEST_DIR}/xqc_cubic_test.c
        ${UNIT_TEST_DIR}/xqc_bbr_test.c
        ${UNIT_TEST_DIR}/xqc_bbr2_test.c
        ${UNIT_TEST_DIR}/xqc_stream_frame_test.c
        ${UNIT_TEST_DIR}/xqc_process_frame_test.c
        ${UNIT_TEST_DIR}/xqc_tp_test.c
        ${UNIT_TEST_DIR}/xqc_tls_test.c
        ${UNIT_TEST_DIR}/xqc_crypto_test.c
        ${UNIT_TEST_DIR}/xqc_h3_test.c
        ${UNIT_TEST_DIR}/xqc_hq_test.c
        ${CMAKE_SOURCE_DIR}/demo/xqc_hq_request.c
        ${UNIT_TEST_DIR}/xqc_stable_test.c
        ${UNIT_TEST_DIR}/xqc_dtable_test.c
        ${UNIT_TEST_DIR}/utils/xqc_2d_hash_table_test.c
        ${UNIT_TEST_DIR}/utils/xqc_ring_array_test.c
        ${UNIT_TEST_DIR}/utils/xqc_ring_mem_test.c
        ${UNIT_TEST_DIR}/utils/xqc_huffman_test.c
        ${UNIT_TEST_DIR}/xqc_encoder_test.c
        ${UNIT_TEST_DIR}/xqc_qpack_test.c
        ${UNIT_TEST_DIR}/xqc_prefixed_str_test.c
        ${UNIT_TEST_DIR}/xqc_cid_test.c
        ${UNIT_TEST_DIR}/xqc_id_hash_test.c
        ${UNIT_TEST_DIR}/xqc_retry_test.c
        ${UNIT_TEST_DIR}/xqc_datagram_test.c
        ${UNIT_TEST_DIR}/xqc_h3_ext_test.c
        ${UNIT_TEST_DIR}/xqc_ack_with_timestamp_test.c
        ${UNIT_TEST_DIR}/xqc_crypto_frame_test.c
        ${UNIT_TEST_DIR}/xqc_send_ctl_test.c
        ${UNIT_TEST_DIR}/xqc_multipath_test.c
        ${UNIT_TEST_DIR}/xqc_vn_test.c
        ${UNIT_TEST_DIR}/xqc_frame_type_bit_test.c
        ${UNIT_TEST_DIR}/xqc_flow_ctl_test.c
        ${UNIT_TEST_DIR}/xqc_alloc_wrap.c
    )

    if(XQC_ENABLE_MOQ)
        list(APPEND test_SOURCES
            ${UNIT_TEST_DIR}/xqc_loc_msf_test.c
            ${UNIT_TEST_DIR}/xqc_moqt_relay_test.c
            ${UNIT_TEST_DIR}/xqc_moqt_codec_test.c
            ${UNIT_TEST_DIR}/xqc_moqt_interop_test.c
            ${CMAKE_SOURCE_DIR}/interop/moqt/fixture.c
            ${CMAKE_SOURCE_DIR}/interop/moqt/media.c
            ${UNIT_TEST_DIR}/xqc_moqt_quic_test.c
            ${UNIT_TEST_DIR}/xqc_moqt_session_test.c)
        if(XQC_ENABLE_WEBTRANSPORT)
            list(APPEND test_SOURCES
                ${UNIT_TEST_DIR}/xqc_moqt_webtransport_test.c)
        endif()
    endif()

    if(XQC_ENABLE_WEBTRANSPORT)
        list(APPEND test_SOURCES
            ${CMAKE_SOURCE_DIR}/demo/xqc_wt_echo_server.c
            ${UNIT_TEST_DIR}/xqc_webtransport_h3_stream_test.c
            ${UNIT_TEST_DIR}/xqc_webtransport_test.c
            ${UNIT_TEST_DIR}/xqc_webtransport_msg_test.c
            ${UNIT_TEST_DIR}/xqc_webtransport_version_test.c
        )
    endif()

    if(XQC_ENABLE_MOQ)
        list(APPEND test_SOURCES ${UNIT_TEST_DIR}/xqc_moq_test.c)
    endif()

    if(XQC_ENABLE_FEC)
        set(
            test_SOURCES
            ${test_SOURCES}
            ${UNIT_TEST_DIR}/xqc_galois_test.c
            ${UNIT_TEST_DIR}/xqc_fec_scheme_test.c
            ${UNIT_TEST_DIR}/xqc_fec_test.c
        )
    endif()

    add_executable(run_tests
        ${test_SOURCES}
    )

    if(XQC_ENABLE_MOQ)
        target_compile_definitions(run_tests PRIVATE XQC_ENABLE_MOQ)
    endif()

    # xqc_alloc_wrap.c makes chosen allocations fail, and counts the
    # allocations not freed yet, through the linker's --wrap (GNU ld and
    # lld); elsewhere the tests that use it do nothing.
    if(CMAKE_SYSTEM_NAME MATCHES "Linux")
        target_compile_definitions(run_tests PRIVATE XQC_TEST_ALLOC_WRAP)
        target_link_libraries(run_tests
            "-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free")
    endif()

    if(XQC_ENABLE_MOQ)
        target_compile_definitions(run_tests PRIVATE XQC_TEST_MOQ)
    endif()

    target_include_directories(run_tests
        PRIVATE
        ${INCLUDE_DIRECTORIES}
        ${CUNIT_INCLUDE_DIRS})

    if(CMAKE_SYSTEM_NAME MATCHES "Windows")
        set(CUTEST_DEPEND_LIBS
            xquic-static
            ${CUNIT_LIBRARIES}
            ${SSL_LIB_PATH}
            m
            CACHE STRING "xquic unit test depend libs")
    else()
        set(CUTEST_DEPEND_LIBS
            xquic-static
            ${CUNIT_LIBRARIES}
            ${SSL_LIB_PATH}
            m
            stdc++
            dl
            pthread
            CACHE STRING "xquic unit test depend libs")
    endif()
    
    target_link_libraries(run_tests
        ${CUTEST_DEPEND_LIBS}
    )

    # The allocation sweep of xqc_alloc_fail_test.c runs with BoringSSL only:
    # BabaSSL itself crashes when some of its own allocations fail
    # (EVP_KDF_CTX_new_id(), which every connection's key derivation
    # reaches). The sweep wraps xqc_gen_reset_token() to leave out the
    # allocations made inside it.
    if(CMAKE_SYSTEM_NAME MATCHES "Linux" AND ${SSL_TYPE} MATCHES "boringssl")
        target_compile_definitions(run_tests PRIVATE XQC_TEST_ALLOC_SWEEP)
        target_link_libraries(run_tests "-Wl,--wrap=xqc_gen_reset_token")
    endif()

    if(CMAKE_SYSTEM_NAME MATCHES "Linux" AND SSL_TYPE MATCHES "boringssl")
        target_compile_definitions(run_tests PRIVATE XQC_TEST_WRAP_TRUST_PATHS)
        target_link_libraries(run_tests "-Wl,--wrap=SSL_CTX_set_default_verify_paths")
    endif()

    add_test(NAME run_tests COMMAND run_tests)
    set_tests_properties(run_tests PROPERTIES
        WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    add_dependencies(check run_tests)
endif()

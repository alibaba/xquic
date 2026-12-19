# Copyright (c) 2022, Alibaba Group Holding Limited

cmake_minimum_required (VERSION 3.5)
project (xquic)

set (xquic_VERSION_MAJOR 0)
set (xquic_VERSION_MINOR 1)
set (CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option (XQC_ENABLE_BBR2 "enable bbr2" OFF)
option (XQC_ENABLE_COPA "enable copa" OFF)
option (XQC_ENABLE_RENO "enable reno" OFF)
option (XQC_ENABLE_UNLIMITED "enable unlimited cc" OFF)
option (XQC_ENABLE_MP_INTEROP "enable MPQUIC interop" OFF)
option (XQC_NO_PID_PACKET_PROCESS "do not expose path_id in xqc_engine_packet_process" OFF)
option (XQC_PROTECT_POOL_MEM "enable write protection for pool memory (for debug)" OFF)
option (XQC_COMPAT_DUPLICATE "qpack compat dup" OFF)
option (XQC_ENABLE_WEBTRANSPORT "enable native WebTransport" OFF)
option (XQC_ENABLE_MOQ "enable MoQ" OFF)
option (XQC_ENABLE_WEBTRANSPORT_INTEROP
    "build WebTransport interop applications" OFF)
if(XQC_ENABLE_WEBTRANSPORT_INTEROP AND NOT XQC_ENABLE_WEBTRANSPORT)
    message(FATAL_ERROR "WebTransport interop requires XQC_ENABLE_WEBTRANSPORT")
endif()
option (XQC_ENABLE_FEC "enable fec" OFF)
option (XQC_ENABLE_XOR "enable fec scheme xor" OFF)
option (XQC_ENABLE_RSC "enable fec scheme reed-solomon code" OFF)
option (XQC_ENABLE_PKM "enable fec scheme packet mask" OFF)
option (XQC_PING_ATTACK_PROTECT "enable ping attack protection" OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()


# SSL lib type, xquic support babassl and boringssl interfaces
if(NOT SSL_TYPE)
    set(SSL_TYPE "babassl")
    message(NOTICE "-- SSL_TYPE not set, use default babassl")
endif()

if(${SSL_TYPE} MATCHES "babassl")
    # PATH of ssl, by default XQUIC will use babassl installed in
    # /usr/local/babassl if SSL_PATH is not set
    if(NOT SSL_PATH)
        set(SSL_PATH "/usr/local/babassl")
        message(NOTICE "-- SSL_PATH not set, use default ${SSL_PATH}")
    endif()

elseif(${SSL_TYPE} MATCHES "boringssl")
    add_definitions(-DNOCRYPT=1)
    # PATH of ssl, by default XQUIC will use boringssl in third_party
    if(NOT SSL_PATH)
        set(SSL_PATH ${CMAKE_CURRENT_SOURCE_DIR}/third_party/boringssl)
        message(NOTICE "-- SSL_PATH not set, use default ${SSL_PATH}")
    endif()
endif()

# Users can use both SSL_DIR or SSL_PATH to specify the ssl path to find the ssl
# module, if both are defined, SSL_DIR will be used.
if(NOT SSL_DIR)
    if(NOT SSL_PATH)
        # at least SSL_DIR or SSL_PATH shall be set
        message(FATAL_ERROR "SSL_PATH not set")
    else()
        set(SSL_DIR ${SSL_PATH})
    endif()
endif()


# find ssl module from SSL_DIR if SSL_INC_PATH AND SSL_LIB_PATH not set.
if(NOT SSL_INC_PATH AND NOT SSL_LIB_PATH)
    find_package(SSL)

    if(NOT SSL_FOUND)
        message(FATAL_ERROR "ssl module not found")
    endif(NOT SSL_FOUND)

    # compat with elder macros
    if(SSL_DYNAMIC)
        message(NOTICE "-- Building with dynamic libssl")
        set(SSL_LIB_PATH ${SSL_LIBRARIES})
    else()
        message(NOTICE "-- Building with static libssl")
        set(SSL_LIB_PATH ${SSL_LIBRARIES_STATIC})
    endif()
    set(SSL_INC_PATH ${SSL_INCLUDE_DIR})

else()
    if(NOT EXISTS ${SSL_INC_PATH})
        message(FATAL_ERROR "ssl include path not found")
    endif()

    foreach(LIB IN LISTS SSL_LIB_PATH)
        if(NOT EXISTS ${LIB})
            message(FATAL_ERROR "ssl lib not found ${LIB}")
        endif()
    endforeach()

endif()

MESSAGE("-- SSL_TYPE: ${SSL_TYPE}")
MESSAGE("-- SSL_PATH: ${SSL_PATH}")
MESSAGE("-- SSL_LIB_PATH: ${SSL_LIB_PATH}")
MESSAGE("-- SSL_INC_PATH: ${SSL_INC_PATH}")


# C_FLAGS
if(ANDROID_ABI OR PLATFORM MATCHES "mac")
    if(PLATFORM STREQUAL "mac32")
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -m32")
    endif()
endif()

# GCC and Clang options, MinGW-w64 GCC included; cl.exe takes none of them
if(NOT (CMAKE_C_COMPILER_ID MATCHES "MSVC" OR CMAKE_CXX_COMPILER_ID MATCHES "MSVC"))
    set(CMAKE_C_FLAGS_OPTION "-Werror -Wno-unused -Wno-pointer-sign -Wno-format-security ")
endif()

# The sources are C11, with _Static_assert declarations. cl.exe ignores
# -std=gnu11 and, without /std:c11 (Visual Studio 2019 16.8 and later),
# compiles its legacy C dialect, which has no _Static_assert.
if(MSVC)
    set(XQC_C_STD_FLAG "/std:c11")
else()
    set(XQC_C_STD_FLAG "-std=gnu11")
endif()

# C_FLAGS
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g -O2 ${XQC_C_STD_FLAG} -Wall ${CMAKE_C_FLAGS_OPTION} -DNDEBUG_PRINT -DNPRINT_MALLOC ")
set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS} -g -O0 ${XQC_C_STD_FLAG} -Wall ${CMAKE_C_FLAGS_OPTION} -DNDEBUG_PRINT -DNPRINT_MALLOC -DXQC_DEBUG ")

if(XQC_PING_ATTACK_PROTECT)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DXQC_PING_ATTACK_PROTECT")
endif()

if(ASAN)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -w -fsanitize=address -fsanitize-address-use-after-scope -fno-omit-frame-pointer")
endif()


if(CMAKE_SYSTEM_NAME MATCHES "Windows")
    add_definitions(-DXQC_SYS_WINDOWS=1)
endif()


# configure file
configure_file (
    "${CMAKE_CURRENT_SOURCE_DIR}/xqc_configure.h.in"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/xquic/xqc_configure.h"
)

include_directories(include
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${SSL_INC_PATH}
    ${CMAKE_SOURCE_DIR}
)



# print tls traffic secret in keylog
if(XQC_PRINT_SECRET)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DXQC_PRINT_SECRET")
endif()

# compat with the stateless reset before version v1.6.0
if(XQC_COMPAT_GENERATE_SR_PKT)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DXQC_COMPAT_GENERATE_SR_PKT")
endif()

# print only error log
if(XQC_ONLY_ERROR_LOG)
    set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS} -DXQC_ONLY_ERROR_LOG ")
endif()

# compile out all logging
if(XQC_DISABLE_LOG)
    set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS} -DXQC_DISABLE_LOG ")
endif()

# enable event log
if(XQC_ENABLE_EVENT_LOG)
    set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS} -DXQC_ENABLE_EVENT_LOG ")
endif()

# let warnings stay warnings, for toolchains whose headers do not survive the
# -Werror set in CMAKE_C_FLAGS_OPTION above
if(DISABLE_WARNINGS)
    add_compile_options("-Wno-error")
endif()

# sendmmsg
if(XQC_SUPPORT_SENDMMSG_BUILD)
    add_definitions(-DXQC_SUPPORT_SENDMMSG)
endif()

# coverity
if(GCOV STREQUAL "on")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fprofile-arcs -ftest-coverage")
endif()



# testing
if(XQC_ENABLE_TESTING)
    # Root-level enable_testing() so ctest discovers add_test registrations in
    # every tested subdirectory (tests/, moq/tests/), not just tests/.
    enable_testing()
    add_subdirectory(tests)
    add_subdirectory(demo)
    add_subdirectory(mini)
endif(XQC_ENABLE_TESTING)

if(XQC_ENABLE_MOQ)
    add_subdirectory(moq)
endif()

# http3/qpack source
set(
    HTTP3_SOURCES
    "src/http3/xqc_h3_conn.c"
    "src/http3/xqc_h3_stream.c"
    "src/http3/xqc_h3_request.c"
    "src/http3/frame/xqc_h3_frame.c"
    "src/http3/xqc_h3_header.c"
    "src/http3/xqc_h3_ctx.c"
    "src/http3/xqc_h3_defs.c"
    "src/http3/qpack/xqc_qpack.c"
    "src/http3/qpack/xqc_prefixed_int.c"
    "src/http3/qpack/xqc_prefixed_str.c"
    "src/http3/qpack/xqc_decoder.c"
    "src/http3/qpack/xqc_encoder.c"
    "src/http3/qpack/xqc_rep.c"
    "src/http3/qpack/xqc_ins.c"
    "src/http3/qpack/stable/xqc_stable.c"
    "src/http3/qpack/dtable/xqc_dtable.c"
    "src/http3/xqc_h3_ext_dgram.c"
    "src/http3/xqc_h3_ext_bytestream.c"
)

# The symbols of scripts/xquic.lds, or patterns of them, that the switches
# below leave out of the library. The shared library does not export them.
set(XQC_UNBUILT_SYMBOLS)

# Native WebTransport over HTTP/3
if(XQC_ENABLE_WEBTRANSPORT)
    set(WEBTRANSPORT_SOURCES
        "src/webtransport/xqc_webtransport_conn.c"
        "src/webtransport/xqc_webtransport_ctx.c"
        "src/webtransport/xqc_webtransport_msg.c"
        "src/webtransport/xqc_webtransport_dgram.c"
        "src/webtransport/xqc_webtransport_h3_stream.c"
        "src/webtransport/xqc_webtransport_request_adapter.c"
        "src/webtransport/xqc_webtransport_session.c"
        "src/webtransport/xqc_webtransport_stream.c"
    )
else()
    # xqc_webtransport_connect and every xqc_wt_* function
    list(APPEND XQC_UNBUILT_SYMBOLS "xqc_(wt|webtransport)_[a-z0-9_]+")
endif()

# Transport source
set(
    TRANSPORT_SOURCES
    "src/transport/xqc_engine.c"
    "src/transport/xqc_conn.c"
    "src/transport/xqc_client.c"
    "src/transport/xqc_cid.c"
    "src/transport/xqc_packet_parser.c"
    "src/transport/xqc_frame_parser.c"
    "src/transport/xqc_stream.c"
    "src/transport/xqc_datagram.c"
    "src/transport/xqc_packet_out.c"
    "src/transport/xqc_packet_in.c"
    "src/transport/xqc_send_ctl.c"
    "src/transport/xqc_send_queue.c"
    "src/transport/xqc_packet.c"
    "src/transport/xqc_frame.c"
    "src/transport/xqc_recv_record.c"
    "src/transport/xqc_pacing.c"
    "src/transport/xqc_utils.c"
    "src/transport/xqc_multipath.c"
    "src/transport/xqc_defs.c"
    "src/transport/xqc_transport_params.c"
    "src/transport/xqc_quic_lb.c"
    "src/transport/xqc_timer.c"
    "src/transport/xqc_reinjection.c"
    "src/transport/xqc_recv_timestamps_info.c"
    "src/transport/reinjection_control/xqc_reinj_default.c"
    "src/transport/reinjection_control/xqc_reinj_deadline.c"
    "src/transport/reinjection_control/xqc_reinj_dgram.c"
    "src/transport/scheduler/xqc_scheduler_minrtt.c"
    "src/transport/scheduler/xqc_scheduler_common.c"
    "src/transport/scheduler/xqc_scheduler_backup.c"
    "src/transport/scheduler/xqc_scheduler_backup_fec.c"
    "src/transport/scheduler/xqc_scheduler_rap.c"
)

if(XQC_ENABLE_MP_INTEROP)
    set(
        TRANSPORT_SOURCES
        ${TRANSPORT_SOURCES}
        "src/transport/scheduler/xqc_scheduler_interop.c"
    )
else()
    list(APPEND XQC_UNBUILT_SYMBOLS xqc_interop_scheduler_cb)
endif()


# fec framework
set(
    FEC_FRAMEWORK_SOURCE
    "src/transport/xqc_fec.c"
    "src/transport/xqc_fec_scheme.c"
    "src/transport/fec_schemes/xqc_galois_calculation.c"
)

# the packet mask scheme XORs its symbols with the XOR scheme's code
if(XQC_ENABLE_XOR OR XQC_ENABLE_PKM)
    set(
        FEC_FRAMEWORK_SOURCE
        ${FEC_FRAMEWORK_SOURCE}
        "src/transport/fec_schemes/xqc_xor.c"
    )
else()
    list(APPEND XQC_UNBUILT_SYMBOLS xqc_xor_code_cb)
endif()

if(XQC_ENABLE_RSC)
    set(
        FEC_FRAMEWORK_SOURCE
        ${FEC_FRAMEWORK_SOURCE}
        "src/transport/fec_schemes/xqc_reed_solomon.c"
    )
else()
    list(APPEND XQC_UNBUILT_SYMBOLS xqc_reed_solomon_code_cb)
endif()

if(XQC_ENABLE_PKM)
    set(
        FEC_FRAMEWORK_SOURCE
        ${FEC_FRAMEWORK_SOURCE}
        "src/transport/fec_schemes/xqc_packet_mask.c"
    )
else()
    list(APPEND XQC_UNBUILT_SYMBOLS xqc_packet_mask_code_cb)
endif()

if(XQC_ENABLE_FEC)
    set(
        TRANSPORT_SOURCES
        ${TRANSPORT_SOURCES}
        ${FEC_FRAMEWORK_SOURCE}
    )
else()
    list(APPEND XQC_UNBUILT_SYMBOLS xqc_xor_code_cb xqc_reed_solomon_code_cb
         xqc_packet_mask_code_cb)
endif()

# TLS source
set (
    TLS_SOURCE
    "src/tls/xqc_hkdf.c"
    "src/tls/xqc_null_crypto.c"
    "src/tls/xqc_crypto.c"
    "src/tls/xqc_tls_ctx.c"
    "src/tls/xqc_tls.c"
)

if(${SSL_TYPE} MATCHES "boringssl")
    set(
        TLS_SOURCE
        ${TLS_SOURCE}
        "src/tls/boringssl/xqc_hkdf_impl.c"
        "src/tls/boringssl/xqc_crypto_impl.c"
        "src/tls/boringssl/xqc_ssl_if_impl.c"
    )
elseif(${SSL_TYPE} MATCHES "babassl")
    set(
        TLS_SOURCE
        ${TLS_SOURCE}
        "src/tls/babassl/xqc_hkdf_impl.c"
        "src/tls/babassl/xqc_crypto_impl.c"
        "src/tls/babassl/xqc_ssl_if_impl.c"
    )
endif()

# common source
set(
    COMMON_SOURCES
    "src/common/xqc_random.c"
    "src/common/xqc_str.c"
    "src/common/xqc_log.c"
    "src/common/xqc_log_event_callback.c"
    "src/common/xqc_time.c"
    "src/common/utils/huffman/xqc_huffman_code.c"
    "src/common/utils/huffman/xqc_huffman.c"
    "src/common/utils/vint/xqc_discrete_int_parser.c"
    "src/common/utils/vint/xqc_variable_len_int.c"
    "src/common/utils/ringarray/xqc_ring_array.c"
    "src/common/utils/ringmem/xqc_ring_mem.c"
    "src/common/utils/2d_hash/xqc_2d_hash_table.c"
    "src/common/utils/var_buf/xqc_var_buf.c"

)

# congestion control
set(
    CONGESTION_CONTROL_SOURCES
    "src/congestion_control/xqc_cubic.c"
    "src/congestion_control/xqc_bbr.c"
    "src/congestion_control/xqc_window_filter.c"
    "src/congestion_control/xqc_sample.c"
)

if(XQC_ENABLE_RENO)
    set(
        CONGESTION_CONTROL_SOURCES
        ${CONGESTION_CONTROL_SOURCES}
        "src/congestion_control/xqc_new_reno.c"
    )
else()
    list(APPEND XQC_UNBUILT_SYMBOLS xqc_reno_cb)
endif()

if(XQC_ENABLE_BBR2)
    set(
        CONGESTION_CONTROL_SOURCES
        ${CONGESTION_CONTROL_SOURCES}
        "src/congestion_control/xqc_bbr2.c"
    )
else()
    list(APPEND XQC_UNBUILT_SYMBOLS xqc_bbr2_cb)
endif()

if(XQC_ENABLE_COPA)
    set(
        CONGESTION_CONTROL_SOURCES
        ${CONGESTION_CONTROL_SOURCES}
        "src/congestion_control/xqc_copa.c"
    )
else()
    list(APPEND XQC_UNBUILT_SYMBOLS xqc_copa_cb)
endif()

if(XQC_ENABLE_UNLIMITED)
    set(
        CONGESTION_CONTROL_SOURCES
        ${CONGESTION_CONTROL_SOURCES}
        "src/congestion_control/xqc_unlimited_cc.c"
    )
else()
    list(APPEND XQC_UNBUILT_SYMBOLS xqc_unlimited_cc_cb)
endif()


# xquic source
set (
    XQC_SOURCE
    ${XQC_SOURCE}
    ${HTTP3_SOURCES}
    ${WEBTRANSPORT_SOURCES}
    ${TRANSPORT_SOURCES}
    ${TLS_SOURCE}
    ${COMMON_SOURCES}
    ${CONGESTION_CONTROL_SOURCES}
)



# target
add_library(
    xquic-static
    STATIC
    ${XQC_SOURCE}
)

add_library(
    xquic
    SHARED
    ${XQC_SOURCE}
)

# BoringSSL is largely C++, and --whole-archive pulls all of it in, so the shared
# library has to resolve its C++ symbols even though XQUIC itself is pure C. The
# Android NDK ships no libstdc++ and names the runtime after ANDROID_STL instead.
if(ANDROID)
    set(XQC_CXX_RUNTIME c++_shared)
else()
    set(XQC_CXX_RUNTIME -lstdc++)
endif()

if(APPLE OR PLATFORM MATCHES "mac")
    target_link_libraries(
        xquic
        "-ldl -Wl,-all_load"
        ${SSL_LIB_PATH}
        "-Wl"
        -pthread
        ${XQC_CXX_RUNTIME}
    )
else()
    # scripts/xquic.lds lists the API of every feature. Link with a copy that
    # leaves out XQC_UNBUILT_SYMBOLS: GNU ld ignores a version script entry
    # that names no defined symbol, but lld rejects it.
    set(XQC_VERSION_SCRIPT_FILE "${CMAKE_CURRENT_BINARY_DIR}/xquic.lds")
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/scripts/xquic.lds"
         XQC_VERSION_SCRIPT)
    foreach(XQC_SYMBOL IN LISTS XQC_UNBUILT_SYMBOLS)
        string(REGEX REPLACE "\n[ \t]*${XQC_SYMBOL};" ""
               XQC_VERSION_SCRIPT "${XQC_VERSION_SCRIPT}")
    endforeach()
    file(WRITE "${XQC_VERSION_SCRIPT_FILE}" "${XQC_VERSION_SCRIPT}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
                 "${CMAKE_CURRENT_SOURCE_DIR}/scripts/xquic.lds")

    # Pass the script to the linker as one argument, which a space in the
    # build directory must not split, and for libxquic only, not for the
    # targets linked with it. target_link_options() needs CMake 3.13.
    if(CMAKE_VERSION VERSION_LESS 3.13)
        set_property(TARGET xquic APPEND_STRING PROPERTY LINK_FLAGS
                     " \"-Wl,--version-script=${XQC_VERSION_SCRIPT_FILE}\"")
    else()
        target_link_options(xquic PRIVATE
                            "-Wl,--version-script=${XQC_VERSION_SCRIPT_FILE}")
    endif()

    target_link_libraries(
        xquic
        -ldl
        -Wl,--whole-archive
        ${SSL_LIB_PATH}
        -Wl,--no-whole-archive
        -pthread
        -lm
        ${XQC_CXX_RUNTIME}
    )
endif()


# Strip binary for release builds. The file is resolved by generator expression
# because LIBRARY_OUTPUT_PATH may redirect where it lands, and a bare relative
# name would be looked up in the build directory root instead.
if(CMAKE_BUILD_TYPE STREQUAL Minsizerel AND CMAKE_STRIP)
    add_custom_command(TARGET xquic POST_BUILD
            COMMAND ${CMAKE_STRIP} $<TARGET_FILE:xquic>)
endif()

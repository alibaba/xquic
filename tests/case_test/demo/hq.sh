#!/bin/bash

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"

case_test_group "demo.hq"
case_test_case "h3_request_delayed_fin" --id native \
    --run h3_request_delayed_fin --timeout 12
case_test_case "demo_client_host_resolved" --id 1720 \
    --run demo_client_host_resolved --timeout 30
case_test_case "demo_client_host_unresolved" --id 1721 \
    --run demo_client_host_unresolved --timeout 30
case_test_case "demo_client_exit_after_close" --id 1722 \
    --run demo_client_exit_after_close --timeout 30
case_test_case "demo_client_close_after_eagain" --id 1723 \
    --run demo_client_close_after_eagain --timeout 30
case_test_case "demo_server_stop_idle" --id native \
    --run demo_server_stop_idle --timeout 20
case_test_case "demo_server_stop_busy" --id native \
    --run demo_server_stop_busy --timeout 20
case_test_case "demo_server_stop_selftest" --id native \
    --run demo_server_stop_selftest --timeout 60

h3_request_delayed_fin()
{
    local build_dir
    local status=0

    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    rm -f test_session tp_localhost xqc_token
    clear_log

    head -c 1000 /dev/zero | tr '\0' x > h3-resource
    case_test_start_server \
        "${CASE_TEST_SERVER_BIN:-${build_dir}/demo/demo_server}" \
        -p "${CASE_TEST_PORT:-8443}" -D "${CASE_TEST_WORK_DIR}" \
        -l d -L slog > /dev/null 2>&1

    # Case 37 sends the request HEADERS, then the FIN alone a second later.
    ${CLIENT_BIN} -G -n 1 -t 3 -l d -x 37 \
        -u https://test.xquic.com/h3-resource > stdlog 2>&1 || status=1

    kill -0 "${CASE_TEST_SERVER_PID}" 2> /dev/null || status=1
    case_test_stop_server
    case_test_snapshot_case_logs h3_request_delayed_fin

    [[ "${status}" -eq 0 ]] || return 1
    grep -q 'alpn:h3' stdlog || return 1
    grep -q 'conn_err:0,' stdlog || return 1
    grep -q 'recv_body_size:1000,.*recv_fin:1,' stdlog || return 1
    grep -q 'recv_fin|' slog || return 1
}

# Run demo_client, with the options given, on one file of demo_server, which
# serves demo-resolve-www, with a 10-second life time. The client saves its
# session ticket, transport parameters and token in the work directory: the
# run starts without them and removes them.
demo_client_resolve_run()
{
    local build_dir status=0

    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    rm -rf demo-resolve-www demo-resolve-dl
    mkdir -p demo-resolve-www demo-resolve-dl
    printf 'demo_client resolve test file\n' > demo-resolve-www/f1
    rm -f session_ticket transport_params token
    clear_log
    case_test_start_server \
        "${CASE_TEST_SERVER_BIN:-${build_dir}/demo/demo_server}" \
        -p "${CASE_TEST_PORT:-8443}" \
        -D "${CASE_TEST_WORK_DIR}/demo-resolve-www" \
        -l d -L slog > /dev/null 2>&1
    "${build_dir}/demo/demo_client" -l d -L clog -D demo-resolve-dl -K 10 \
        -A h3 "$@" > stdlog 2>&1 || status=$?
    case_test_stop_server
    rm -f session_ticket transport_params token
    return "${status}"
}

# 1720 happy path: the server name of the URL resolves, and the client
# downloads the file and exits with status 0.
demo_client_host_resolved()
{
    demo_client_resolve_run \
        -U "https://127.0.0.1:${CASE_TEST_PORT:-8443}/f1" || return 1
    cmp -s demo-resolve-www/f1 demo-resolve-dl/f1
}

# 1721 abnormal path: the server name does not resolve, here because the
# client asks for an IPv6 address (-6) of an IPv4 address. The client says
# so and exits with status 1, instead of reading the address that
# getaddrinfo() did not return.
demo_client_host_unresolved()
{
    local status=0

    demo_client_resolve_run -6 \
        -U "https://127.0.0.1:${CASE_TEST_PORT:-8443}/f1" || status=$?
    [[ "${status}" -eq 1 ]] || return 1
    grep -q 'get addr info from hostname' stdlog || return 1
    [[ ! -e demo-resolve-dl/f1 ]]
}

# Download one file with demo_client over the ALPN given (hq or h3), with
# the client options given, from demo_server, which sends a PING on the
# connection every <ping-ms> ms unless it is 0. Return 0 when the client
# exits with status 0, the file arrives whole and the server receives a
# CONNECTION_CLOSE.
# usage: demo_client_close_run <alpn> <ping-ms> [client options]
demo_client_close_run()
{
    local alpn="$1"
    local ping_ms="$2"
    local build_dir
    local status=0

    shift 2
    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    rm -rf demo-exit-www demo-exit-dl
    mkdir -p demo-exit-www demo-exit-dl
    # fixed content (50000 bytes): every run transfers the same data
    seq -w 0 9999 > demo-exit-www/resource
    rm -f session_ticket transport_params token
    clear_log
    case_test_start_server \
        "${CASE_TEST_SERVER_BIN:-${build_dir}/demo/demo_server}" \
        -p "${CASE_TEST_PORT:-8443}" -D "${CASE_TEST_WORK_DIR}/demo-exit-www" \
        -I "${ping_ms}" -l d -L slog > /dev/null 2>&1

    "${build_dir}/demo/demo_client" -l d -L clog -D demo-exit-dl -K 10 \
        -A "${alpn}" "$@" \
        -U "https://127.0.0.1:${CASE_TEST_PORT:-8443}/resource" \
        > stdlog 2>&1 || status=1

    # the server logs every packet it reads, with its frames
    case_test_wait_for_log slog \
        '|====>|.*|frame:[^|]*CONNECTION_CLOSE' || status=1
    case_test_stop_server
    rm -f session_ticket transport_params token

    [[ "${status}" -eq 0 ]] || return 1
    cmp -s demo-exit-www/resource demo-exit-dl/resource
}

# demo_client left its event loop while its connection was still in the
# closing state: xqc_engine_destroy() closed the connection after the loop.
demo_client_left_closing_state()
{
    local exit_line
    local close_line

    exit_line="$(grep -a -n -m1 'all tasks are finished' stdlog | cut -d: -f1)"
    close_line="$(grep -a -n -m1 'task finished, total' stdlog | cut -d: -f1)"
    [[ -n "${exit_line}" && -n "${close_line}" ]] || return 1
    [[ "${exit_line}" -lt "${close_line}" ]]
}

# 1722 happy path: once its socket has taken the CONNECTION_CLOSE,
# demo_client exits without waiting for the end of the closing state
# (RFC 9000 Section 10.2), over HQ and HTTP/3. The server receives the frame.
demo_client_exit_after_close()
{
    local alpn
    local status

    for alpn in hq h3; do
        status=0
        demo_client_close_run "${alpn}" 0 || status=1
        case_test_snapshot_case_logs "demo_client_exit_after_close-${alpn}"
        [[ "${status}" -eq 0 ]] || return 1
        demo_client_left_closing_state || return 1
    done
}

# 1723 abnormal path: the first write of the CONNECTION_CLOSE fails with
# EAGAIN (--close-eagain). demo_client stays in the closing state until it
# answers a PING from the server with the frame again (RFC 9000 Section
# 10.2.1), and then exits, over HQ and HTTP/3: the server receives the frame.
demo_client_close_after_eagain()
{
    local alpn
    local status

    for alpn in hq h3; do
        status=0
        demo_client_close_run "${alpn}" 10 --close-eagain || status=1
        case_test_snapshot_case_logs "demo_client_close_after_eagain-${alpn}"
        [[ "${status}" -eq 0 ]] || return 1
        grep -a -q -- '--close-eagain: EAGAIN' stdlog || return 1
        grep -a -q 'write_socket error|.*|frame:[^|]*CONNECTION_CLOSE' clog \
            || return 1
        grep -a -q '|<==|.*|frame:[^|]*CONNECTION_CLOSE' clog || return 1
        demo_client_left_closing_state || return 1
    done
}

# SIGTERM stops a demo_server that waits for datagrams: it exits with status
# 0 and destroys its engine once. The server is CASE_TEST_SERVER_BIN, as in
# the cases above, or the build's demo_server.
demo_server_stop_idle()
{
    python3 "${ROOT_DIR}/tests/case_test/demo/demo_server_stop.py" \
        "$(case_test_build_dir "${ROOT_DIR}")" idle
}

# SIGTERM also stops a demo_server whose read loop a datagram flood keeps
# busy, within 5 s and with the same exit.
demo_server_stop_busy()
{
    python3 "${ROOT_DIR}/tests/case_test/demo/demo_server_stop.py" \
        "$(case_test_build_dir "${ROOT_DIR}")" busy
}

# The stop cases fail where they prove no stop: the busy one, before the
# signal, with flood processes that send nothing or too little to keep the
# read loop busy, and the idle one with a CASE_TEST_SERVER_BIN that exits
# before serving.
demo_server_stop_selftest()
{
    # -B: no bytecode cache for the imported case in the source tree
    python3 -B "${ROOT_DIR}/tests/case_test/demo/demo_server_stop_test.py" \
        "$(case_test_build_dir "${ROOT_DIR}")"
}

# 1706: demo_client downloads over IPv6. Datagrams arrive in bursts, and
# each one must reach the engine as sent: none may be dropped as unparsable,
# and the file must arrive whole.
demo_client_ipv6_download()
{
    local build_dir
    local port="${CASE_TEST_PORT:-8443}"
    local status=0

    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    rm -f test_session tp_localhost xqc_token session_ticket
    rm -rf ipv6-downloads
    mkdir -p ipv6-downloads
    clear_log
    # 4 MiB of numbered lines: the same file in every run, every part of it
    # different from the others
    awk 'BEGIN { for (i = 0; i < 524288; i++) printf "%07d\n", i }' \
        > ipv6-resource

    case_test_start_server \
        "${CASE_TEST_SERVER_BIN:-${build_dir}/demo/demo_server}" \
        -p "${port}" -D "${CASE_TEST_WORK_DIR}" -l d -L slog \
        > /dev/null 2>&1

    "${build_dir}/demo/demo_client" \
        -a ::1 -p "${port}" -U "https://localhost:${port}/ipv6-resource" \
        -D ipv6-downloads -l d -L clog -K 10 -o > stdlog 2>&1 || status=1
    case_test_stop_server
    case_test_snapshot_case_logs demo_client_ipv6_download

    grep -q 'addr: ::1:' stdlog || status=1
    cmp -s ipv6-resource ipv6-downloads/ipv6-resource || status=1
    ! grep -a -q 'fail to parse cid' clog || status=1
    rm -rf ipv6-resource ipv6-downloads
    [[ "${status}" -eq 0 ]]
}

hq_request_transfer()
{
    local id="$1"
    local name="$2"
    local initial_fin="$3"
    local build_dir
    local status=0

    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    rm -f test_session tp_localhost xqc_token
    clear_log

    # Serve the request bytes to reuse test_client's complete echo comparison.
    printf 'GET /hq-resource\r\n' > hq-resource
    case_test_start_server \
        "${CASE_TEST_SERVER_BIN:-${build_dir}/demo/demo_server}" \
        -p "${CASE_TEST_PORT:-8443}" -D "${CASE_TEST_WORK_DIR}" \
        -l d -L slog > /dev/null 2>&1

    ${CLIENT_BIN} -T 1 -1 -r hq-resource -E -n 2 -t 1 -F 5 \
        -l d -x "${id}" > stdlog 2>&1 || status=1

    case_test_wait_for_log slog \
        'xqc_destroy_stream.*stream_id:4|' || status=1
    kill -0 "${CASE_TEST_SERVER_PID}" 2> /dev/null || status=1
    case_test_stop_server
    case_test_snapshot_case_logs "${name}"

    [[ "${status}" -eq 0 ]] || return 1
    [[ "$(grep -c '>>>>>>>> pass:1' stdlog)" -eq 2 ]] || return 1
    ! grep -q '>>>>>>>> pass:0\|forced conn_close' stdlog || return 1
    grep -q 'alpn:hq-interop' stdlog || return 1
    grep -q 'conn_err:0,' stdlog || return 1

    local stream_id
    for stream_id in 0 4; do
        grep -q "data_length:18|fin:${initial_fin}|stream_id:${stream_id}|" \
            slog || return 1
        if [[ "${initial_fin}" -eq 0 ]]; then
            grep -q "offset:18|data_length:0|fin:1|stream_id:${stream_id}|" \
                slog || return 1
            grep -q "stream_id:${stream_id}|fin_after_response:0|" \
                stdlog || return 1
        fi
    done
}

hq_request_fin()
{
    hq_request_transfer 1702 hq_request_fin 1
}

hq_request_delayed_fin()
{
    hq_request_transfer 1703 hq_request_delayed_fin 0
}

# demo_client fetches 3 files from demo_server over <alpn>, with the
# request options that follow, within a 10-second life time. It returns 0
# when the client exits with status 0 after finishing its task, and, with
# <check_files> set, when every file arrived whole.
demo_client_delayed_run()
{
    local alpn="$1"
    local check_files="$2"
    local build_dir
    local url="https://127.0.0.1:${CASE_TEST_PORT:-8443}"
    local file

    shift 2
    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    rm -rf demo-delayed-dl
    mkdir -p demo-delayed-dl
    rm -f session_ticket transport_params token
    clear_log

    "${build_dir}/demo/demo_client" -l d -L clog -D demo-delayed-dl -K 10 \
        -A "${alpn}" "$@" -U "${url}/f1 ${url}/f2 ${url}/f3" \
        > stdlog 2>&1 || return 1
    grep -q 'all tasks are finished' stdlog || return 1
    ! grep -q 'kill it anyway' stdlog || return 1
    if [[ -n "${check_files}" ]]; then
        for file in f1 f2 f3; do
            cmp -s "demo-delayed-www/${file}" "demo-delayed-dl/${file}" \
                || return 1
        done
    fi
}

demo_client_delayed_start()
{
    local build_dir
    local file

    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    rm -rf demo-delayed-www
    mkdir -p demo-delayed-www
    # 5000 bytes of numbered lines each: the same files in every run, each
    # different from the others
    for file in f1 f2 f3; do
        awk -v f="${file}" \
            'BEGIN { for (i = 0; i < 625; i++) printf "%s%05d\n", f, i }' \
            > "demo-delayed-www/${file}"
    done
    case_test_start_server \
        "${CASE_TEST_SERVER_BIN:-${build_dir}/demo/demo_server}" \
        -p "${CASE_TEST_PORT:-8443}" \
        -D "${CASE_TEST_WORK_DIR}/demo-delayed-www" \
        -l d -L slog > /dev/null 2>&1
}

# 1713 happy path: demo_client waits 100 ms (-w), then sends its 3
# requests at once, over h3 and over hq-interop.
demo_client_delayed_requests()
{
    local status=0

    demo_client_delayed_start
    demo_client_delayed_run h3 1 -w 100 || status=1
    demo_client_delayed_run hq-interop 1 -w 100 || status=1
    case_test_stop_server
    case_test_snapshot_case_logs demo_client_delayed_requests
    rm -f session_ticket transport_params token
    return "${status}"
}

# 1714 abnormal path: demo_client waits 100 ms, then sends one request per
# batch (-r 1) with 100 ms between batches (-I). Over h3, it sent only the
# first batch and waited for its life time to end; over hq-interop, it
# crashed when the first request closed. hq-interop checks the exit only:
# a request that a stream close and an idle gap both send goes twice.
demo_client_delayed_batches()
{
    local status=0

    demo_client_delayed_start
    demo_client_delayed_run h3 1 -w 100 -r 1 -I 100 || status=1
    demo_client_delayed_run hq-interop "" -w 100 -r 1 -I 100 || status=1
    case_test_stop_server
    case_test_snapshot_case_logs demo_client_delayed_batches
    rm -f session_ticket transport_params token
    return "${status}"
}

# demo_client fetches /<file> from demo_server over <alpn>, h3 or hq
# (hq-interop), within a 10-second life time. It returns 0 when the client
# exits with status 0 after the response of its request ended without a
# body: over h3 with the <status> given and content-length 0, over
# hq-interop, which has no status, with a FIN.
demo_server_no_content_run()
{
    local alpn="$1"
    local file="$2"
    local status="$3"
    local build_dir

    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    rm -rf demo-no-content-dl
    mkdir -p demo-no-content-dl
    rm -f session_ticket transport_params token
    clear_log

    "${build_dir}/demo/demo_client" -l d -L clog -D demo-no-content-dl \
        -K 10 -A "${alpn}" \
        -U "https://127.0.0.1:${CASE_TEST_PORT:-8443}/${file}" \
        > stdlog 2>&1 || return 1
    grep -q 'all tasks are finished' stdlog || return 1
    ! grep -q 'kill it anyway' stdlog || return 1
    [[ -f "demo-no-content-dl/${file}" ]] || return 1
    [[ ! -s "demo-no-content-dl/${file}" ]] || return 1
    if [[ "${alpn}" = h3 ]]; then
        grep -q "^:status = ${status}$" stdlog || return 1
        grep -q '^content-length = 0$' stdlog || return 1
        grep -q 'recv_fin:1, err:0,' stdlog || return 1
    else
        # the record of a request whose response delivered its FIN
        grep -aq '>>>>>>>> request time cost:' stdlog || return 1
        grep -aEq ', req: [^,]*, send_body_size:[0-9]+, recv_body_size:0 ' \
            stdlog || return 1
    fi
}

demo_server_no_content_start()
{
    local build_dir

    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    rm -rf demo-no-content-www
    mkdir -p demo-no-content-www
    : > demo-no-content-www/empty
    case_test_start_server \
        "${CASE_TEST_SERVER_BIN:-${build_dir}/demo/demo_server}" \
        -p "${CASE_TEST_PORT:-8443}" \
        -D "${CASE_TEST_WORK_DIR}/demo-no-content-www" \
        -l d -L slog > /dev/null 2>&1
}

# 1715 happy path: demo_server ends the response of an empty file, over h3
# with the headers, status 200, and over hq-interop with a FIN.
demo_server_empty_file()
{
    local status=0

    demo_server_no_content_start
    demo_server_no_content_run h3 empty 200 || status=1
    demo_server_no_content_run hq empty || status=1
    case_test_stop_server
    case_test_snapshot_case_logs demo_server_empty_file
    rm -f session_ticket transport_params token
    return "${status}"
}

# 1716 abnormal path: demo_server answers a request for a missing file over
# h3 with status 404, and over hq-interop, which has no status, with an
# empty response.
demo_server_missing_file()
{
    local status=0

    demo_server_no_content_start
    demo_server_no_content_run h3 missing 404 || status=1
    demo_server_no_content_run hq missing || status=1
    case_test_stop_server
    case_test_snapshot_case_logs demo_server_missing_file
    rm -f session_ticket transport_params token
    return "${status}"
}

case_test_case "hq_request_fin" --id 1702 --run hq_request_fin --timeout 12
case_test_case "demo_client_ipv6_download" --id 1706 \
    --run demo_client_ipv6_download --timeout 20
case_test_case "hq_request_delayed_fin" --id 1703 \
    --run hq_request_delayed_fin --timeout 12
case_test_case "demo_client_delayed_requests" --id 1713 \
    --run demo_client_delayed_requests --timeout 40
case_test_case "demo_client_delayed_batches" --id 1714 \
    --run demo_client_delayed_batches --timeout 40
case_test_case "demo_server_empty_file" --id 1715 \
    --run demo_server_empty_file --timeout 40
case_test_case "demo_server_missing_file" --id 1716 \
    --run demo_server_missing_file --timeout 40

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
case_test_run

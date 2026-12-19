#!/bin/bash
#
# demo.mini endpoint case-test group: mini_client and mini_server. Both take
# no options: they use 127.0.0.1:8443 and the files of their working
# directory, so this group does not use CASE_TEST_PORT.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"

case_test_group "demo.mini"

# Remove the files that mini_client and mini_server write in the work
# directory, and the directories that cases create in their place.
mini_remove_files()
{
    rm -rf clog.log ckeys.log session_ticket transport_params token \
        slog.log skeys.log
}

mini_client_run()
{
    local build_dir

    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    "${build_dir}/mini/mini_client" > stdlog 2>&1
}

# Run mini_client against mini_server, then check that the client read the
# whole response and exited with status 0.
mini_client_request_check()
{
    local name="$1"
    local build_dir
    local status=0

    build_dir="$(case_test_build_dir "${ROOT_DIR}")"
    # mini_server does not report that it is ready: wait the fixed
    # CASE_TEST_SERVER_WAIT for it instead
    CASE_TEST_SERVER_READY_TIMEOUT=0 case_test_start_server \
        "${build_dir}/mini/mini_server" > svr_stdlog 2>&1
    mini_client_run || status=$?
    case_test_stop_server
    case_test_snapshot_case_logs "${name}"
    mini_remove_files

    [[ "${status}" -eq 0 ]] || return 1
    grep -q 'read h3 request finish' stdlog || return 1
    ! grep -q '\[error\]' stdlog
}

# Run mini_client without a server, then check that it printed the given
# error and exited with status 1 before it sent a request.
mini_client_setup_error_check()
{
    local name="$1"
    local message="$2"
    local status=0

    mini_client_run || status=$?
    case_test_snapshot_case_logs "${name}"
    mini_remove_files

    [[ "${status}" -eq 1 ]] || return 1
    grep -q "\\[error\\] ${message}" stdlog || return 1
    ! grep -q 'xqc_mini_cli_h3_request_send success' stdlog
}

# Happy path: the client sends its request to mini_server, reads the whole
# response and exits with status 0.
mini_client_request()
{
    mini_remove_files
    mini_client_request_check mini_client_request
}

# The client cannot save the session ticket and transport parameters that
# it receives, because directories have their names: it reports both errors
# instead of passing a NULL FILE pointer to fwrite(), and completes its
# request.
mini_client_save_file_error()
{
    mini_remove_files
    mkdir session_ticket transport_params
    mini_client_request_check mini_client_save_file_error || return 1
    grep -q 'save session error' stdlog || return 1
    grep -q 'save transport callback error' stdlog
}

# The client cannot open its log file, clog.log.
mini_client_log_file_error()
{
    mini_remove_files
    mkdir clog.log
    mini_client_setup_error_check mini_client_log_file_error \
        'open log file failed'
}

# The client cannot open its key log file, ckeys.log.
mini_client_keylog_file_error()
{
    mini_remove_files
    mkdir ckeys.log
    mini_client_setup_error_check mini_client_keylog_file_error \
        'open keylog file failed'
}

# The client cannot create its connection: its token is longer than the 256
# bytes of XQC_MAX_TOKEN_LEN. It used to go on to its event loop, which
# nothing ended once the connection timeout found no connection to close.
mini_client_connect_error()
{
    mini_remove_files
    head -c 257 /dev/zero | tr '\0' t > token
    mini_client_setup_error_check mini_client_connect_error \
        'mini socket init xquic connection failed'
}

case_test_case "mini_client_request" --id native \
    --run mini_client_request --timeout 30
case_test_case "mini_client_save_file_error" --id native \
    --run mini_client_save_file_error --timeout 30
case_test_case "mini_client_log_file_error" --id native \
    --run mini_client_log_file_error --timeout 12
case_test_case "mini_client_keylog_file_error" --id native \
    --run mini_client_keylog_file_error --timeout 12
case_test_case "mini_client_connect_error" --id native \
    --run mini_client_connect_error --timeout 12

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
case_test_run

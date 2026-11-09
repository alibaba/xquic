#!/bin/bash
#
# http3.qpack endpoint case-test group.


ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"

case_test_group "http3.qpack"

case_qpack_error_codes()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/tests/test_h3_qpack"
    "${binary}" error-codes
}

case_test_case "qpack_error_codes" --id native \
    --run case_qpack_error_codes

case_qpack_blocked_limit()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/tests/test_h3_qpack"
    "${binary}" blocked-limit
}

case_test_case "qpack_blocked_limit" --id native \
    --run case_qpack_blocked_limit

case_qpack_blocked_reject_after_close()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/tests/test_h3_qpack"
    "${binary}" blocked-reject-after-close
}

case_test_case "qpack_blocked_reject_after_close" --id native \
    --run case_qpack_blocked_reject_after_close

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
trap 'case_test_stop_server; case_test_cleanup_udp_port' EXIT

case_test_run

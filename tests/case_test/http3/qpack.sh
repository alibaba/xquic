#!/bin/bash
#
# http3.qpack endpoint case-test group.


ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"

case_test_group "http3.qpack"

case_qpack_blocked_reject_after_close()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/tests/test_h3_qpack"
    "${binary}" blocked-reject-after-close
}

case_qpack_blocked_section_decoded()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/tests/test_h3_qpack"
    "${binary}" blocked-section-decoded
}

case_qpack_prefix_only_section()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/tests/test_h3_qpack"
    "${binary}" prefix-only-section
}

case_test_case "qpack_blocked_reject_after_close" --id native \
    --run case_qpack_blocked_reject_after_close
case_test_case "qpack_blocked_section_decoded" --id native \
    --run case_qpack_blocked_section_decoded
case_test_case "qpack_prefix_only_section" --id native \
    --run case_qpack_prefix_only_section

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
trap 'case_test_stop_server; case_test_cleanup_udp_port' EXIT

case_test_run

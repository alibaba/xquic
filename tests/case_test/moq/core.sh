#!/bin/bash
#
# moq.core endpoint case-test group: standalone MoQ unit binaries, judged by
# exit status. Requires a MoQ-on build directory.


ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"

case_test_group "moq.core"

case_moq_core_moq_message_vul_test()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/moq/tests/moq_message_vul_test"
    "${binary}"
}

case_moq_core_catalog_test()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/moq/tests/catalog_test"
    "${binary}"
}

case_moq_core_jitter_buffer_test()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/moq/tests/jitter_buffer_test"
    "${binary}"
}

case_test_case "moq_message_vul_test" --id native --run case_moq_core_moq_message_vul_test
case_test_case "catalog_test" --id native --run case_moq_core_catalog_test
case_test_case "jitter_buffer_test" --id native --run case_moq_core_jitter_buffer_test

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
trap 'case_test_stop_server; case_test_cleanup_udp_port' EXIT

case_test_run

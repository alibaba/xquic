#!/bin/bash
# Legacy MoQ demo servers stopped by SIGINT and SIGTERM, idle and while a
# flood keeps their read loop busy. CASE_TEST_SERVER_BIN, when set, is the
# one server that the cases stop instead of the build's two.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"
case_test_group "moq.demo"

case_moq_demo_stop()
{
    python3 "${ROOT_DIR}/scripts/moq_scripts/moq_stop_test.py" \
        "$(case_test_build_dir "${ROOT_DIR}")" idle
}

case_moq_demo_stop_busy()
{
    python3 "${ROOT_DIR}/scripts/moq_scripts/moq_stop_test.py" \
        "$(case_test_build_dir "${ROOT_DIR}")" busy
}

# The stop cases fail where they prove no stop: the busy one, before the
# signal, with flood processes that send nothing or too little to keep the
# read loop busy, and the idle one with a CASE_TEST_SERVER_BIN that exits
# before serving.
case_moq_demo_stop_selftest()
{
    # -B: no bytecode cache for the imported case in the source tree
    python3 -B "${ROOT_DIR}/scripts/moq_scripts/moq_stop_selftest.py" \
        "$(case_test_build_dir "${ROOT_DIR}")"
}

case_test_case "moq_demo_stop" --id native --run case_moq_demo_stop
case_test_case "moq_demo_stop_busy" --id native --run case_moq_demo_stop_busy
case_test_case "moq_demo_stop_selftest" --id native \
    --run case_moq_demo_stop_selftest --timeout 60

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
case_test_run

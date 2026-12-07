#!/bin/bash
# Legacy MoQ demo servers stopped by SIGINT and SIGTERM, idle and while a
# flood keeps their receive queue full.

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

case_test_case "moq_demo_stop" --id native --run case_moq_demo_stop
case_test_case "moq_demo_stop_busy" --id native --run case_moq_demo_stop_busy

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
case_test_run

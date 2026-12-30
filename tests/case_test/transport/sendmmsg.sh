#!/bin/bash
#
# transport.sendmmsg endpoint case-test group: transport cases that need the
# sendmmsg build (XQC_SUPPORT_SENDMMSG_BUILD), so the selector skips them
# without it.


ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"
source "${ROOT_DIR}/tests/case_test/lib/amplification.sh"

case_test_group "transport.sendmmsg"

# The amplification limit with a large certificate flight
# (case_test_large_flight_amplification_limit), sent with sendmmsg
case_transport_sendmmsg_server_large_flight_amplification_limit_batch()
{
case_test_large_flight_amplification_limit \
    "server_large_flight_amplification_limit_batch" "-b"
}

case_test_case "server_large_flight_amplification_limit_batch" --id native --mode self-reporting --run case_transport_sendmmsg_server_large_flight_amplification_limit_batch

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
trap 'case_test_stop_server; case_test_cleanup_udp_port' EXIT

case_test_run

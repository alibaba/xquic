#!/bin/bash
#
# observability.qlog endpoint case-test group.


ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"

case_test_group "observability.qlog"

case_observability_qlog_qlog_disable()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -Q 65535 -e -U 1 -s 1 --dgram_qos 3 -f > /dev/null
sleep 1

rm -rf tp_localhost test_session xqc_token



case_test_stop_server
clear_log
rm -rf tp_localhost test_session xqc_token
echo -e "qlog disable ...\c"
case_test_start_server ${SERVER_BIN} -l d -e -x 1 --qlog_disable > /dev/null
sleep 1
${CLIENT_BIN} -s 10240 -l d -t 1 -E --qlog_disable > stdlog
result=`grep ">>>>>>>> pass:1" stdlog`
svr_qlog_res1=`grep -a "\[packet_received\]" slog`
svr_qlog_res2=`grep -a "\[packet_sent\]" slog`
cli_qlog_res1=`grep -a "\[packet_received\]" clog`
cli_qlog_res2=`grep -a "\[packet_sent\]" clog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ] && [ -z "$svr_qlog_res1" ] && [ -z "$svr_qlog_res2" ] \
    && [ -z "$cli_qlog_res1" ] && [ -z "$cli_qlog_res2" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "qlog_disable" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "qlog_disable" "fail"
    echo "$errlog"
fi


}

case_observability_qlog_qlog_importance_selected_1()
{


case_test_stop_server
clear_log
echo -e "qlog importance selected 1  ...\c"
case_test_start_server ${SERVER_BIN} -l d -e -x 1 --qlog_importance s > /dev/null
sleep 1
${CLIENT_BIN} -s 10240 -l d -t 1 -E --qlog_importance s > stdlog
result=`grep ">>>>>>>> pass:1" stdlog`
svr_qlog_res1=`grep -a "\[packet_received\]" slog`
svr_qlog_res2=`grep -a "\[connection_started\]" slog`
cli_qlog_res1=`grep -a "\[packet_received\]" clog`
cli_qlog_res2=`grep -a "\[connection_started\]" clog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ] && [ -n "$svr_qlog_res1" ] && [ -n "$svr_qlog_res2" ] \
    && [ -n "$cli_qlog_res1" ] && [ -n "$cli_qlog_res2" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "qlog_importance_selected_1" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "qlog_importance_selected_1" "fail"
    echo "$errlog"
fi


}

case_observability_qlog_qlog_importance_selected_2()
{


case_test_stop_server
clear_log
echo -e "qlog importance selected 2  ...\c"
case_test_start_server ${SERVER_BIN} -l i -e -x 1 --qlog_importance s > /dev/null
sleep 1
${CLIENT_BIN} -s 10240 -l i -t 1 -E --qlog_importance s > stdlog
result=`grep ">>>>>>>> pass:1" stdlog`
svr_qlog_res1=`grep -a "\[packet_received\]" slog`
svr_qlog_res2=`grep -a "\[connection_started\]" slog`
cli_qlog_res1=`grep -a "\[packet_received\]" clog`
cli_qlog_res2=`grep -a "\[connection_started\]" clog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ] && [ -z "$svr_qlog_res1" ] && [ -n "$svr_qlog_res2" ] \
    && [ -z "$cli_qlog_res1" ] && [ -n "$cli_qlog_res2" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "qlog_importance_selected_2" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "qlog_importance_selected_2" "fail"
    echo "$errlog"
fi


}

case_observability_qlog_qlog_importance_removed()
{


case_test_stop_server
clear_log
echo -e "qlog importance removed  ...\c"
case_test_start_server ${SERVER_BIN} -l d -e -x 1 --qlog_importance r > /dev/null
sleep 1
${CLIENT_BIN} -s 10240 -l d -t 1 -E --qlog_importance r > stdlog
result=`grep ">>>>>>>> pass:1" stdlog`
svr_qlog_res1=`grep -a "\[packet_sent" slog`
svr_qlog_res2=`grep -a "\[connection_" slog`
svr_qlog_res3=`grep -a "\[datagram" slog`
svr_qlog_res4=`grep -a "\[qpack_" slog`
cli_qlog_res1=`grep -a "\[packet_sent" clog`
cli_qlog_res2=`grep -a "\[connection_" clog`
cli_qlog_res3=`grep -a "\[datagram" clog`
cli_qlog_res4=`grep -a "\[qpack_" clog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ] && [ -n "$svr_qlog_res1" ] && [ -n "$svr_qlog_res2" ] \
    && [ -n "$svr_qlog_res3" ] && [ -n "$svr_qlog_res4" ] && [ -n "$cli_qlog_res1" ] && [ -n "$cli_qlog_res2" ] \
    && [ -n "$cli_qlog_res3" ] && [ -n "$cli_qlog_res4" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "qlog_importance_removed" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "qlog_importance_removed" "fail"
    echo "$errlog"
fi


}

case_observability_qlog_qlog_importance_extra()
{


case_test_stop_server
clear_log
echo -e "qlog importance extra  ...\c"
case_test_start_server ${SERVER_BIN} -l d -e -x 1 --qlog_importance e > /dev/null
sleep 1
${CLIENT_BIN} -s 10240 -l d -t 1 -E --qlog_importance e > stdlog
result=`grep ">>>>>>>> pass:1" stdlog`
svr_qlog_res1=`grep -a "\[packet_sent" slog`
svr_qlog_res2=`grep -a "\[connection_" slog`
svr_qlog_res3=`grep -a "\[datagram" slog`
svr_qlog_res4=`grep -a "\[qpack_" slog`
cli_qlog_res1=`grep -a "\[packet_sent" clog`
cli_qlog_res2=`grep -a "\[connection_" clog`
cli_qlog_res3=`grep -a "\[datagram" clog`
cli_qlog_res4=`grep -a "\[qpack_" clog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ] && [ -n "$svr_qlog_res1" ] && [ -n "$svr_qlog_res2" ] \
    && [ -n "$svr_qlog_res3" ] && [ -z "$svr_qlog_res4" ] && [ -n "$cli_qlog_res1" ] && [ -n "$cli_qlog_res2" ] \
    && [ -n "$cli_qlog_res3" ] && [ -z "$cli_qlog_res4" ] \
    && ! grep -aEq '\[(parameters_advertised|path_created|path_abandoned|path_status_updated|mp_frame)\]|\[packets_acked\].*\|pkt_num:|\|(mp_ready|event_path_id):' clog slog; then
    echo ">>>>>>>> pass:1"
    case_print_result "qlog_importance_extra" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "qlog_importance_extra" "fail"
    echo "$errlog"
fi


}

case_observability_qlog_qlog_importance_base()
{


case_test_stop_server
clear_log
echo -e "qlog importance base  ...\c"
case_test_start_server ${SERVER_BIN} -l d -e -x 1 --qlog_importance b > /dev/null
sleep 1
${CLIENT_BIN} -s 10240 -l d -t 1 -E --qlog_importance b > stdlog
svr_qlog_res1=`grep -a "\[packet_sent" slog`
svr_qlog_res2=`grep -a "\[connection_" slog`
svr_qlog_res3=`grep -a "\[datagram" slog`
svr_qlog_res4=`grep -a "\[qpack_" slog`
cli_qlog_res1=`grep -a "\[packet_sent" clog`
cli_qlog_res2=`grep -a "\[connection_" clog`
cli_qlog_res3=`grep -a "\[datagram" clog`
cli_qlog_res4=`grep -a "\[qpack_" clog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ -n "$svr_qlog_res1" ] && [ -n "$svr_qlog_res2" ] \
    && [ -z "$svr_qlog_res3" ] && [ -z "$svr_qlog_res4" ] && [ -n "$cli_qlog_res1" ] && [ -n "$cli_qlog_res2" ] \
    && [ -z "$cli_qlog_res3" ] && [ -z "$cli_qlog_res4" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "qlog_importance_base" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "qlog_importance_base" "fail"
    echo "$errlog"
fi


}

case_observability_qlog_qlog_importance_core()
{


case_test_stop_server
clear_log
echo -e "qlog importance core  ...\c"
case_test_start_server ${SERVER_BIN} -l d -e -x 1 --qlog_importance c > /dev/null
sleep 1
${CLIENT_BIN} -s 10240 -l d -t 1 -E --qlog_importance c > stdlog
result=`grep ">>>>>>>> pass:1" stdlog`
svr_qlog_res1=`grep -a "\[packet_sent" slog`
svr_qlog_res2=`grep -a "\[connection_" slog`
svr_qlog_res3=`grep -a "\[datagram" slog`
svr_qlog_res4=`grep -a "\[qpack_" slog`
cli_qlog_res1=`grep -a "\[packet_sent" clog`
cli_qlog_res2=`grep -a "\[connection_" clog`
cli_qlog_res3=`grep -a "\[datagram" clog`
cli_qlog_res4=`grep -a "\[qpack_" clog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ] && [ -n "$svr_qlog_res1" ] && [ -z "$svr_qlog_res2" ] \
    && [ -z "$svr_qlog_res3" ] && [ -z "$svr_qlog_res4" ] && [ -n "$cli_qlog_res1" ] && [ -z "$cli_qlog_res2" ] \
    && [ -z "$cli_qlog_res3" ] && [ -z "$cli_qlog_res4" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "qlog_importance_core" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "qlog_importance_core" "fail"
    echo "$errlog"
fi

}

run_multipath_qlog()
{
    local id=$1
    local -a client_opts=()
    shift
    if [[ "$id" == 1386 ]]; then
        client_opts+=(-y)
    fi
    case_test_stop_server
    clear_log
    rm -f tp_localhost test_session xqc_token
    case_test_start_server ${SERVER_BIN} -l d -e -x "$id" "$@" --qlog_importance e > /dev/null
    sleep 1
    ${CLIENT_BIN} -s 32768 -l d -t 1 -E -M -i lo -i lo "${client_opts[@]}" -x "$id" --qlog_importance e > stdlog || return 1
    case_test_stop_server
    grep -q ">>>>>>>> pass:1" stdlog || return 1
    python3 -B "$ROOT_DIR/scripts/qlog_parser.py" --clog clog --slog slog \
        --schema multipath-00 --qlog_path multipath.json || return 1
    python3 - "$id" <<'PY'
import json
import sys

negotiated = sys.argv[1] == "1386"
with open("multipath.json") as source:
    traces = json.load(source)["traces"]
assert sorted(t["vantage_point"]["type"] for t in traces) == ["client", "server"]
for trace in traces:
    role = trace["vantage_point"]["type"]
    events = trace["events"]
    params = [e["data"] for e in events if e["name"] == "quic:parameters_set"]
    limits = {p["initiator"]: p["initial_max_path_id"] for p in params}
    expected = {"local" if role == "client" else "remote": 3}
    if negotiated:
        expected["remote" if role == "client" else "local"] = 2
    assert len(params) == len(expected) and limits == expected, params
    paths = [e["path_id"] for e in events if e["name"] == "quic:path_created"]
    assert paths == ([0, 1] if negotiated else []), paths
    if not negotiated:
        assert all("path_id" not in e for e in events)
    assert any(e["name"] == "quic:packets_acked" for e in events) == negotiated
    created = [e for e in events if e["name"] == "quic:frames_created"]
    parsed = [e for e in events if e["name"] == "quic:frames_parsed"]
    assert bool(created) == bool(parsed) == negotiated
    assert all("path_id" not in e for e in created)
    received = {}
    seen = set()
    for event in events:
        if event["name"] not in ("quic:packet_sent", "quic:packet_received"):
            continue
        header = event["data"]["header"]
        if header["packet_type"] == "1RTT" and negotiated:
            assert isinstance(header["packet_number"], int)
            seen.add(event["path_id"])
            if event["name"] == "quic:packet_received":
                key = (event["path_id"], header["packet_number"])
                received[key] = event["data"].get("frames", [])
        else:
            assert "path_id" not in event
    assert seen == ({0, 1} if negotiated else set()), seen
    if not negotiated:
        assert all("frames" not in e["data"] for e in events)
        continue
    for event in parsed:
        key = (event["path_id"], event["data"]["packet_numbers"][0])
        assert event["data"]["frames"][0] in received[key], event
    frames = [f for packet in received.values() for f in packet]
    acks = [f for f in frames if f["frame_type"] == "path_ack"]
    assert acks and all(f["acked_ranges"] and "ect0" not in f for f in acks)
    assert any(f["frame_type"] == "path_new_connection_id" and
               f["connection_id_length"] * 2 == len(f["connection_id"])
               for f in frames)
    if role == "server":
        assert any(f["frame_type"] == "path_status_backup" and f["path_id"] == 1
                   for f in frames)

    # The scheduler may choose either carrier. Compare the actual frame
    # targets with the peer's sent packet on that carrier, including ACKs.
    peer = next(t for t in traces if t["vantage_point"]["type"] != role)
    sent = {(e["path_id"], e["data"]["header"]["packet_number"]): e["data"]["frames"]
            for e in peer["events"] if e["name"] == "quic:packet_sent" and "frames" in e["data"]}
    for key, packet in received.items():
        # Early STREAM frames may have been built before negotiation.
        if any(f["frame_type"] != "stream" for f in packet):
            assert sent.get(key) == packet, (key, sent.get(key), packet)
PY
}

case_observability_qlog_multipath_negotiated()
{
    if run_multipath_qlog 1386 -M; then
        case_print_result "qlog_multipath_negotiated" "pass"
    else
        case_print_result "qlog_multipath_negotiated" "fail"
    fi
}

case_observability_qlog_multipath_client_only()
{
    if run_multipath_qlog 1387; then
        case_print_result "qlog_multipath_client_only" "pass"
    else
        case_print_result "qlog_multipath_client_only" "fail"
    fi
}

case_test_case "qlog_multipath_negotiated" --id 1386 --mode self-reporting --run case_observability_qlog_multipath_negotiated
case_test_case "qlog_multipath_client_only" --id 1387 --mode self-reporting --run case_observability_qlog_multipath_client_only
case_test_case "qlog_disable" --id native --mode self-reporting --run case_observability_qlog_qlog_disable
case_test_case "qlog_importance_selected_1" --id native --mode self-reporting --run case_observability_qlog_qlog_importance_selected_1
case_test_case "qlog_importance_selected_2" --id native --mode self-reporting --run case_observability_qlog_qlog_importance_selected_2
case_test_case "qlog_importance_removed" --id native --mode self-reporting --run case_observability_qlog_qlog_importance_removed
case_test_case "qlog_importance_extra" --id native --mode self-reporting --run case_observability_qlog_qlog_importance_extra
case_test_case "qlog_importance_base" --id native --mode self-reporting --run case_observability_qlog_qlog_importance_base
case_test_case "qlog_importance_core" --id native --mode self-reporting --run case_observability_qlog_qlog_importance_core

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
trap 'case_test_stop_server; case_test_cleanup_udp_port' EXIT

case_test_run

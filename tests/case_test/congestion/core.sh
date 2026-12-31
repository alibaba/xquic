#!/bin/bash
#
# congestion.core endpoint case-test group.


ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"

case_test_group "congestion.core"

case_congestion_core_BBR()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1


clear_log
echo -e "BBR ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -c bbr|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "BBR" "pass"
else
    case_print_result "BBR" "fail"
    echo "$errlog"
fi

}

case_congestion_core_BBR_()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "BBR with cwnd compensation ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -c bbr+|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "BBR+" "pass"
else
    case_print_result "BBR+" "fail"
    echo "$errlog"
fi

}

case_congestion_core_BBRv2()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "BBRv2 ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -c bbr2|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "BBRv2" "pass"
else
    case_print_result "BBRv2" "fail"
    echo "$errlog"
fi

}

case_congestion_core_BBRv2_()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "BBRv2+ ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -c bbr2+|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "BBRv2+" "pass"
else
    case_print_result "BBRv2+" "fail"
    echo "$errlog"
fi

}

case_congestion_core_reno_with_pacing()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "Reno with pacing ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -c reno -C|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "reno_with_pacing" "pass"
else
    case_print_result "reno_with_pacing" "fail"
    echo "$errlog"
fi

}

case_congestion_core_reno_without_pacing()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "Reno without pacing ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -c reno|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "reno_without_pacing" "pass"
else
    case_print_result "reno_without_pacing" "fail"
    echo "$errlog"
fi


}

case_congestion_core_cubic_with_pacing()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token



clear_log
echo -e "Cubic with pacing ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -c cubic -C|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "cubic_with_pacing" "pass"
else
    case_print_result "cubic_with_pacing" "fail"
    echo "$errlog"
fi

}

case_congestion_core_cubic_without_pacing()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "Cubic without pacing ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -c cubic|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "cubic_without_pacing" "pass"
else
    case_print_result "cubic_without_pacing" "fail"
    echo "$errlog"
fi

}

case_congestion_core_unlimited_cc()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "unlimited_cc...\c"
result=`${CLIENT_BIN} -s 102400 -l e -t 1 -E -c u|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "unlimited_cc" "pass"
else
    case_print_result "unlimited_cc" "fail"
    echo "$errlog"
fi

}

case_congestion_core_copa_with_default_parameters()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "Copa with default parameters (delta=0.05, ai_unit=1.0) ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -t 1 -E -c P|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "copa_with_default_parameters" "pass"
else
    case_print_result "copa_with_default_parameters" "fail"
    echo "$errlog"
fi

}

case_congestion_core_copa_with_customized_parameters()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "Copa with customized parameters (delta=0.5, ai_unit=5.0) ...\c"
result=`${CLIENT_BIN} -s 1024000 -l e -t 1 -E -c P --copa_delta 0.5 --copa_ai_unit 5.0 |grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "copa_with_customized_parameters" "pass"
else
    case_print_result "copa_with_customized_parameters" "fail"
    echo "$errlog"
fi


}

case_congestion_core_low_delay_settings()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token



clear_log
echo -e "low_delay_settings...\c"
result=`${CLIENT_BIN} -s 102400 -l e -t 1 -E -x 400|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "low_delay_settings" "pass"
else
    case_print_result "low_delay_settings" "fail"
    echo "$errlog"
fi


}

case_congestion_core_spurious_loss_detect_on()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token



clear_log
result=`${CLIENT_BIN} -s 10240000 -l e -t 1 -E -x 26|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "spurious_loss_detect_on" "pass"
else
    case_print_result "spurious_loss_detect_on" "fail"
    echo "$errlog"
fi
}

case_congestion_core__1_percent_loss()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1

grep_err_log|grep -a -v stream
rm -f ccfc.log

clear_log
echo -e "1% loss ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -d 10|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "1_percent_loss" "pass"
else
    case_print_result "1_percent_loss" "fail"
    echo "$errlog"
fi

}

case_congestion_core__3_percent_loss()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "3% loss ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -d 30|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "3_percent_loss" "pass"
else
    case_print_result "3_percent_loss" "fail"
    echo "$errlog"
fi

}

case_congestion_core__10_percent_loss()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
result=`${CLIENT_BIN} -s 10240000 -t 5 -l e -E -d 100|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "10_percent_loss" "pass"
else
    case_print_result "10_percent_loss" "fail"
    echo "$errlog"
fi
}

case_congestion_core_sengmmsg_with_10_percent_loss()
{
echo -e "10% loss ...\c"
echo "$result"


case_test_stop_server
case_test_start_server ${SERVER_BIN} -l e -e > /dev/null
sleep 1

clear_log
echo -e "sendmmsg with 10% loss ...\c"
result=`${CLIENT_BIN} -s 10240000 -t 5 -l e -E -d 100 -x 20 -c c|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "sengmmsg_with_10_percent_loss" "pass"
else
    case_print_result "sengmmsg_with_10_percent_loss" "fail"
    echo "$errlog"
fi


}

case_congestion_core_max_pkt_out_size()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1

grep_err_log


echo -e "max pkt out size...\c"
${CLIENT_BIN} -l d -x 42 -1 -E > stdlog
result=`grep ">>>>>>>> pass" stdlog`
if [ -n "$result" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "max_pkt_out_size" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "max_pkt_out_size" "fail"
fi


}

# Recovery: a lost PMTUD probe is not a congestion signal (case IDs 804/805)
# RFC 9000 Section 14.4: the loss of a PMTU probe SHOULD NOT trigger a
# congestion control reaction. The client path drops every datagram above
# 1300 bytes, which only PMTUD probes exceed.

# Identify probes from the encrypted datagram length recorded at send time.
# PMTUD uses short-header packets in the application packet number space (2).
case_congestion_core_check_probe_loss()
{
LC_ALL=C awk -F'|' '
function field(prefix,    i) {
    for (i = 1; i <= NF; i++) {
        if (index($i, prefix) == 1) {
            return substr($i, length(prefix) + 1)
        }
    }
    return ""
}
function loss_key() {
    return field("pns:") ":" field("pkt_num:")
}
FNR == NR {
    if (index($0, "|enc_size:") && index($0, "|pkt_type:SHORT_HEADER|") &&
        field("enc_size:") + 0 > 1300) {
        probe["2:" field("pkt_num:")] = 1
    } else if (index($0, "|PMTUD probe lost|")) {
        reported_probe[loss_key()] = 1
    } else if (index($0, "|mark lost|")) {
        marked_sent[field("po_sent_time:")] = 1
    }
    next
}
index($0, "|PMTUD probe lost|") && (loss_key() in probe) {
    saw_probe_loss = 1
}
index($0, "|mark lost|") && (loss_key() in probe || loss_key() in reported_probe) {
    print
    failed = 1
}
index($0, "|OnLostDetection|largest_lost sent time: ") {
    sent = field("largest_lost sent time: ")
    sub(/[^0-9]+$/, "", sent)
    if (!(sent in marked_sent)) {
        print
        failed = 1
    }
}
END {
    if (!saw_probe_loss) {
        print "No lost PMTUD probe matched an oversized send"
        failed = 1
    }
    if (failed) {
        exit 1
    }
}' "$1" "$1"
}

case_congestion_core_lost_pmtud_probe_no_congestion_event()
{
# 804 happy path: the probes are lost, the transfer completes, and no probe
# is marked lost or starts a congestion event. The loopback may also drop
# ordinary packets when an endpoint falls behind: those are marked lost and
# may start congestion events, which must then come from them.
case_test_stop_server
rm -rf tp_localhost test_session xqc_token
case_test_start_server ${SERVER_BIN} -l d -e --pmtud 1 > /dev/null
sleep 1
clear_log
echo -e "lost PMTUD probes start no congestion event ...\c"
${CLIENT_BIN} -s 1024000 -l d -t 1 -E --pmtud 1 -x 804 > stdlog
result=`grep ">>>>>>>> pass:1" stdlog`
local probe_status=0
case_congestion_core_check_probe_loss clog || probe_status=$?
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ -n "$result" ] && [ "$probe_status" -eq 0 ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "lost_pmtud_probe_no_congestion_event" "pass"
else
    echo ">>>>>>>> pass:0 (result:${result:+y} probe_status:$probe_status" \
        "errlog:${errlog:+y})"
    case_print_result "lost_pmtud_probe_no_congestion_event" "fail"
fi
grep_err_log
}

case_congestion_core_lost_data_packet_congestion_event()
{
# 805 abnormal path: the same path also drops one ordinary full-size packet.
# That packet is still marked lost and starts a congestion event, next to
# the probes that do not.
case_test_stop_server
rm -rf tp_localhost test_session xqc_token
case_test_start_server ${SERVER_BIN} -l d -e --pmtud 1 > /dev/null
sleep 1
clear_log
echo -e "a lost data packet still starts a congestion event ...\c"
${CLIENT_BIN} -s 1024000 -l d -t 1 -E --pmtud 1 -x 805 > stdlog
result=`grep ">>>>>>>> pass:1" stdlog`
probe_lost=`grep -a "|PMTUD probe lost|" clog`
marked=`grep -a "|mark lost|" clog`
cc_event=`grep -a "|OnLostDetection|" clog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ -n "$result" ] && [ -n "$probe_lost" ] \
    && [ -n "$marked" ] && [ -n "$cc_event" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "lost_data_packet_congestion_event" "pass"
else
    echo ">>>>>>>> pass:0 (result:${result:+y} probe_lost:${probe_lost:+y}" \
        "marked:${marked:+y} cc_event:${cc_event:+y} errlog:${errlog:+y})"
    case_print_result "lost_data_packet_congestion_event" "fail"
fi
grep_err_log
}

# Recovery: a new peer IP address restarts congestion control (case IDs
# 812/813). RFC 9000 Section 9.4: once the server has validated the client at
# a new IP address, it resets the congestion controller and the RTT estimate
# of the path, the RTT starting from the PATH_CHALLENGE round trip (RFC 9002
# Section 6.2.2); a new port alone keeps both. Path 0 of the client moves to
# its second socket after a tenth of the transfer.
case_congestion_core_move_path0()
{
case_test_stop_server
rm -rf tp_localhost test_session xqc_token
case_test_start_server ${SERVER_BIN} -l d -e -M > /dev/null
clear_log
case_test_sudo ${CLIENT_BIN} -s 102400 -l d -t 8 -M -i lo -i lo -E -n 2 \
    -x $1 > stdlog
result=`grep ">>>>>>>> pass:0" stdlog`
errlog=`grep_err_log | grep -a -v "no match path challenge data" || true`
# Wait until the server has processed the PATH_RESPONSE that validates the
# new address of path 0, after which it writes this line last: slog is read
# line by line as it grows, bounded by the watchdog of the case, and tail
# ends with the server.
while IFS= read -r line; do
    case $line in
    *"|path:0|REBINDING|validate NAT rebinding addr|conn:"*) break ;;
    esac
done < <(tail -n +1 -f --pid="${CASE_TEST_SERVER_PID}" slog)
rebind=`grep -a "|path:0|REBINDING|validate NAT rebinding addr|" slog`
reset=`grep -a "|path:0|cc and rtt reset|" slog`
challenge_rtt=`grep -a "|path:0|initial rtt from PATH_CHALLENGE|" slog`
}

case_congestion_core_new_ip_resets_cc()
{
# 812 happy path: path 0 moves from 127.0.0.1 to 127.0.0.2; the server
# restarts its congestion control and RTT estimate, and the transfer
# completes.
echo -e "a new peer IP address restarts congestion control ...\c"
case_congestion_core_move_path0 812
new_ip=`echo "$rebind" | grep -a "p-127.0.0.2-"`
if [ -z "$errlog" ] && [ -z "$result" ] && [ -n "$new_ip" ] \
    && [ -n "$reset" ] && [ -n "$challenge_rtt" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "new_ip_resets_cc" "pass"
else
    echo ">>>>>>>> pass:0 (result:${result:+y} new_ip:${new_ip:+y}" \
        "reset:${reset:+y} challenge_rtt:${challenge_rtt:+y}" \
        "errlog:${errlog:+y})"
    case_print_result "new_ip_resets_cc" "fail"
fi
}

case_congestion_core_new_port_keeps_cc()
{
# 813 abnormal path: path 0 moves to another port of 127.0.0.1; the server
# validates it there but keeps its congestion control and RTT estimate.
echo -e "a new peer port keeps congestion control ...\c"
case_congestion_core_move_path0 813
if [ -z "$errlog" ] && [ -z "$result" ] && [ -n "$rebind" ] \
    && [ -z "$reset" ] && [ -z "$challenge_rtt" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "new_port_keeps_cc" "pass"
else
    echo ">>>>>>>> pass:0 (result:${result:+y} rebind:${rebind:+y}" \
        "reset:${reset:+y} challenge_rtt:${challenge_rtt:+y}" \
        "errlog:${errlog:+y})"
    case_print_result "new_port_keeps_cc" "fail"
fi
}

# Recovery: a new peer IP address restarts PMTUD (case IDs 814/815). RFC 9000
# Section 14.2: each pair of addresses can have a PMTU of its own. Once PMTUD
# has raised the packet size of the server, during the second or third of
# three requests, path 1 of the client closes, path 0 moves to its second
# socket, and its old address is gone. At a new IP address, whose path drops
# the datagrams above 1300 bytes, the server goes back to the base size,
# resends in smaller packets the lost ones that no longer fit, and PMTUD
# searches again; a new port alone keeps the size. The connection uses h3-ext
# (-T 2), whose application gets the datagram MSS: once path 0 moved, the
# server sends a datagram of the MSS it had, and one of the MSS of now.
case_congestion_core_move_path0_pmtud()
{
case_test_stop_server
rm -rf tp_localhost test_session xqc_token
case_test_start_server ${SERVER_BIN} -l d -e -M --pmtud 1 -Q 65535 -x $1 \
    > svr_stdlog
clear_log
case_test_sudo ${CLIENT_BIN} -s 512000 -l d -t 8 -M -i lo -i lo -E -n 3 \
    --pmtud 1 -T 2 -Q 65535 -x $1 > stdlog
# the three requests complete
passed=`grep -c ">>>>>>>> pass:1" stdlog`
result=`grep ">>>>>>>> pass:0" stdlog`
if [ "$passed" != 3 ]; then
    result="${result:-requests passed: $passed}"
fi
moved=`grep -a "\[case-$1\]|path 0 moves|" stdlog`
errlog=`grep_err_log | grep -a -v "no match path challenge data" || true`
# Wait until the server has processed the PATH_RESPONSE that validates the
# new address of path 0, after which it writes this line last: slog is read
# line by line as it grows, bounded by the watchdog of the case, and tail
# ends with the server.
while IFS= read -r line; do
    case $line in
    *"|path:0|REBINDING|validate NAT rebinding addr|conn:"*) break ;;
    esac
done < <(tail -n +1 -f --pid="${CASE_TEST_SERVER_PID}" slog)
rebind=`grep -a "|path:0|REBINDING|validate NAT rebinding addr|" slog`
pmtu_reset=`grep -a "|path:0|REBINDING|path MTU reset|" slog`
# the datagrams that the server sends once path 0 moved: of the MSS that the
# application learned before, and of the MSS of now
dgram=`grep -a -m 1 "\[case-$1\]|datagram after the move|" svr_stdlog`
read -r mss_before ret_before <<< "`echo "$dgram" \
    | sed -n 's/.*|cached_mss:\([0-9]*\)|ret:\(-*[0-9]*\)|.*/\1 \2/p'`"
read -r mss_now ret_now <<< "`echo "$dgram" \
    | sed -n 's/.*|mss:\([0-9]*\)|ret:\(-*[0-9]*\)|$/\1 \2/p'`"
}

case_congestion_core_new_ip_resets_pmtu()
{
# 814 happy path: path 0 moves to 127.0.0.2, whose path takes no datagram
# above 1300 bytes; the server goes back to the base size there, resends in
# smaller packets the lost ones that no longer fit, and the requests
# complete.
echo -e "a new peer IP address restarts PMTUD ...\c"
case_congestion_core_move_path0_pmtud 814
new_ip=`echo "$rebind" | grep -a "p-127.0.0.2-"`
dropped=`grep -a "\[case-814\]|new path drops a datagram|" svr_stdlog`
split=`grep -a "|split lost packet|" slog`
# the MSS went down: the cached one is too large (-XQC_EDGRAM_TOO_LARGE), the
# MSS of now is sent
dgram_ok=""
if [ -n "$ret_now" ] && [ "$mss_before" -gt "$mss_now" ] \
    && [ "$ret_before" -eq -681 ] && [ "$ret_now" -eq 0 ]; then
    dgram_ok=y
fi
if [ -z "$errlog" ] && [ -z "$result" ] && [ -n "$moved" ] \
    && [ -n "$new_ip" ] && [ -n "$pmtu_reset" ] && [ -n "$dropped" ] \
    && [ -n "$split" ] && [ -n "$dgram_ok" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "new_ip_resets_pmtu" "pass"
else
    echo ">>>>>>>> pass:0 (result:${result:+y} moved:${moved:+y}" \
        "new_ip:${new_ip:+y} pmtu_reset:${pmtu_reset:+y}" \
        "dropped:${dropped:+y} split:${split:+y} dgram:${dgram_ok:+y}" \
        "errlog:${errlog:+y})"
    case_print_result "new_ip_resets_pmtu" "fail"
fi
}

case_congestion_core_new_port_keeps_pmtu()
{
# 815 abnormal path: path 0 moves to another port of 127.0.0.1; the server
# validates it there and keeps the packet size that PMTUD found.
echo -e "a new peer port keeps the PMTU ...\c"
case_congestion_core_move_path0_pmtud 815
old_ip=`echo "$rebind" | grep -a "p-127.0.0.1-"`
# the MSS stays: a datagram of the cached MSS is sent
dgram_ok=""
if [ -n "$ret_now" ] && [ "$mss_before" -eq "$mss_now" ] \
    && [ "$ret_before" -eq 0 ] && [ "$ret_now" -eq 0 ]; then
    dgram_ok=y
fi
if [ -z "$errlog" ] && [ -z "$result" ] && [ -n "$moved" ] \
    && [ -n "$old_ip" ] && [ -z "$pmtu_reset" ] && [ -n "$dgram_ok" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "new_port_keeps_pmtu" "pass"
else
    echo ">>>>>>>> pass:0 (result:${result:+y} moved:${moved:+y}" \
        "old_ip:${old_ip:+y} pmtu_reset:${pmtu_reset:+y}" \
        "dgram:${dgram_ok:+y} errlog:${errlog:+y})"
    case_print_result "new_port_keeps_pmtu" "fail"
fi
}

case_test_case "BBR" --id native --mode self-reporting --run case_congestion_core_BBR
case_test_case "BBR+" --id native --mode self-reporting --run case_congestion_core_BBR_
case_test_case "BBRv2" --id native --mode self-reporting --run case_congestion_core_BBRv2
case_test_case "BBRv2+" --id native --mode self-reporting --run case_congestion_core_BBRv2_
case_test_case "reno_with_pacing" --id native --mode self-reporting --run case_congestion_core_reno_with_pacing
case_test_case "reno_without_pacing" --id native --mode self-reporting --run case_congestion_core_reno_without_pacing
case_test_case "cubic_with_pacing" --id native --mode self-reporting --run case_congestion_core_cubic_with_pacing
case_test_case "cubic_without_pacing" --id native --mode self-reporting --run case_congestion_core_cubic_without_pacing
case_test_case "unlimited_cc" --id native --mode self-reporting --run case_congestion_core_unlimited_cc
case_test_case "copa_with_default_parameters" --id native --mode self-reporting --run case_congestion_core_copa_with_default_parameters
case_test_case "copa_with_customized_parameters" --id native --mode self-reporting --run case_congestion_core_copa_with_customized_parameters
case_test_case "low_delay_settings" --id native --mode self-reporting --run case_congestion_core_low_delay_settings
case_test_case "spurious_loss_detect_on" --id native --mode self-reporting --run case_congestion_core_spurious_loss_detect_on
case_test_case "1_percent_loss" --id native --mode self-reporting --run case_congestion_core__1_percent_loss
case_test_case "3_percent_loss" --id native --mode self-reporting --run case_congestion_core__3_percent_loss
case_test_case "10_percent_loss" --id native --mode self-reporting --run case_congestion_core__10_percent_loss
case_test_case "sengmmsg_with_10_percent_loss" --id native --mode self-reporting --run case_congestion_core_sengmmsg_with_10_percent_loss
case_test_case "max_pkt_out_size" --id native --mode self-reporting --run case_congestion_core_max_pkt_out_size
case_test_case "lost_pmtud_probe_no_congestion_event" --id 804 --mode self-reporting --run case_congestion_core_lost_pmtud_probe_no_congestion_event
case_test_case "lost_data_packet_congestion_event" --id 805 --mode self-reporting --run case_congestion_core_lost_data_packet_congestion_event
case_test_case "new_ip_resets_cc" --id 812 --mode self-reporting --run case_congestion_core_new_ip_resets_cc --timeout 60
case_test_case "new_port_keeps_cc" --id 813 --mode self-reporting --run case_congestion_core_new_port_keeps_cc --timeout 60
case_test_case "new_ip_resets_pmtu" --id 814 --mode self-reporting --run case_congestion_core_new_ip_resets_pmtu --timeout 60
case_test_case "new_port_keeps_pmtu" --id 815 --mode self-reporting --run case_congestion_core_new_port_keeps_pmtu --timeout 60

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
trap 'case_test_stop_server; case_test_cleanup_udp_port' EXIT

case_test_run

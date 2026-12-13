# Copyright (c) 2022, Alibaba Group Holding Limited

#!/bin/bash

#macOS
#export EVENT_NOKQUEUE=1

LOCAL_TEST=0
#LOCAL_TEST=1

cd ../build

CLIENT_BIN="moq/demo/moq_demo_client"
SERVER_BIN="moq/demo/moq_demo_server"


clear_log() {
    >clog
    >slog
}

grep_err_log() {
    grep "\[error\]" clog
    grep "\[error\]" slog
    #grep "retrans rate:" clog|grep -v "retrans rate:0.0000"
    #grep "retrans rate:" slog|grep -v "retrans rate:0.0000"
}

# params: case_name, result
function case_print_result() {
    echo "[ RUN      ] xquic_case_test.$1"
    if [ "$2" = "pass" ];then
        echo "[       OK ] xquic_case_test.$1 (1 ms)"
    else
        echo "[     FAIL ] xquic_case_test.$1 (1 ms)"
    fi
}


# start moq_demo_server
rm -rf tp_localhost test_session xqc_token
killall moq_demo_server 2> /dev/null
${SERVER_BIN} -r pub -n 100 -c b > /dev/null &
sleep 1


clear_log
echo -e "moq subscribe ...\c"
${CLIENT_BIN} -r sub > stdlog
cli_res=`grep "|on_video|" clog |grep "seq:99"`
errlog=`grep_err_log`
if [ -n "$cli_res" ] && [ -z "$errlog" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "moq_subscribe" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "moq_subscribe" "fail"
    echo "$errlog"
    echo "$cli_res"
fi


killall moq_demo_server 2> /dev/null
${SERVER_BIN} -n 100 -c b > /dev/null &
sleep 1
clear_log
echo -e "moq subscribe and publish ...\c"
${CLIENT_BIN} -n 100 > stdlog
cli_res=`grep "|on_video|" clog |grep "seq:99"`
svr_res=`grep "|on_video|" slog |grep "seq:99"`
errlog=`grep_err_log`
if [ -n "$cli_res" ] && [ -n "$svr_res" ] && [ -z "$errlog" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "moq_subpub" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "moq_subpub" "fail"
    echo "$errlog"
    echo "$cli_res"
    echo "$svr_res"
fi


killall moq_demo_server 2> /dev/null
# Isolate this server's resumption state (RFC 9221 section 3).
rm -f test_session tp_localhost xqc_token
moq/demo/moq_demo_audio_server -c b -p 8443 > /dev/null &
sleep 1
clear_log
echo -e "moq audio server ...\c"
${CLIENT_BIN} -n 100 > stdlog
cli_res=`grep "|on_audio|" clog |grep "seq:99"`
svr_res=`grep "|on_audio|" slog |grep "seq:99"`
errlog=`grep_err_log`
if [ -n "$cli_res" ] && [ -n "$svr_res" ] && [ -z "$errlog" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "moq_audio_server" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "moq_audio_server" "fail"
    echo "$errlog"
    echo "$cli_res"
    echo "$svr_res"
fi
killall moq_demo_audio_server 2> /dev/null


clear_log
killall moq_demo_server 2> /dev/null
${SERVER_BIN} -r pub -n 100 -f -d 10 > /dev/null &
sleep 1
echo -e "moq test fec negotiation ...\c"
${CLIENT_BIN} -r sub -f > stdlog
cli_res=`grep "|xqc_negotiate_fec_schemes|set final encoder fec scheme: Packet-Mask|fec_level: FEC_STREAM_LEVEL|" clog`
svr_res=`grep "|xqc_negotiate_fec_schemes|set final encoder fec scheme: Packet-Mask|fec_level: FEC_STREAM_LEVEL|" slog`
errlog=`grep_err_log`
if [ -n "$cli_res" ] && [ -n "$svr_res" ] && [ -z "$errlog" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "moq_fec" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "moq_fec" "fail"
    echo "$errlog"
    echo "$cli_res"
    echo "$svr_res"
fi

echo -e "check fec recovery effect on moq requests using Packet-Mask scheme ...\c"
${CLIENT_BIN} -r sub -f > stdlog
cli_res=`grep "|process packet of block .\{1,3\} successfully" clog`
errlog=`grep_err_log`
cconn_res=`grep "xqc_conn_destroy" clog`
sconn_res=`grep "xqc_conn_destroy" slog`
if [ -z "$errlog" ] && [ -n "$cli_res" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "fec_recovered_function_of_stream_pm" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "fec_recovered_function_of_stream_pm" "fail"
    echo "$errlog"
    echo "$cli_res"
    echo "$cconn_res"
    echo "$sconn_res"
fi


killall moq_demo_server 2> /dev/null

cd -
# The upstream `cd -` above restores the caller's original cwd, but the MoQ
# cases below locate the demo binaries through relative paths that are only
# valid when cwd is the build directory. Re-enter it explicitly so these
# cases pass regardless of where the script was invoked from.
MOQ_SCRIPT_BUILD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../../build"
cd "${MOQ_SCRIPT_BUILD_DIR}" || exit 1
# A remote peer advertises an Object Payload Length far beyond the receiver's
# object limit. The receiver must reject the object and keep running; sizing a
# buffer from the advertised length used to copy through a NULL pointer.
# The liveness check reads the process state because bash does not reap a
# background child, so a crashed server would otherwise stay visible as a
# zombie and answer kill -0.
moq_server_alive() {
    svr_state=`ps -o state= -p "$1" 2> /dev/null | tr -d ' '`
    if [ -n "$svr_state" ] && [ "$svr_state" != "Z" ]; then
        echo 1
    else
        echo 0
    fi
}

killall moq_demo_server 2> /dev/null
sleep 0.2
clear_log
${SERVER_BIN} -r sub -n 20 -l d > /dev/null &
svr_pid=$!
sleep 1
echo -e "moq track object payload length over limit ...\c"
${CLIENT_BIN} -r pub -n 3 -l d -1 -x 1404 > stdlog
sleep 1
cli_res=`grep "moq_inject|track_alias:2|advertised_len:2090517960788703032" stdlog`
svr_res=`grep "decode message error|ret:-613|msg_type:0xa0|cur_field_idx:2|" slog`
svr_alive=`moq_server_alive "$svr_pid"`
if [ -n "$cli_res" ] && [ -n "$svr_res" ] && [ "$svr_alive" = "1" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "moq_track_obj_payload_len_over_limit" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "moq_track_obj_payload_len_over_limit" "fail"
    echo "svr_alive: $svr_alive"
    echo "cli_res: $cli_res"
    echo "svr_res: $svr_res"
fi
killall moq_demo_server 2> /dev/null


# Paired in-limit case: a complete object far larger than ordinary demo traffic
# but inside the receiver's object limit must still be decoded and dispatched.
# The injected object is deliberately not bound to a subscribed track, so the
# session is closed after it is accepted; the assertion therefore targets the
# object-handler evidence, which is logged before any track lookup.
sleep 0.2
clear_log
${SERVER_BIN} -r sub -n 20 -l d > /dev/null &
svr_pid=$!
sleep 1
echo -e "moq track object payload length within limit ...\c"
${CLIENT_BIN} -r pub -n 3 -l d -1 -x 1405 > stdlog
sleep 1
cli_res=`grep "moq_inject|track_alias:2|advertised_len:1048576" stdlog`
svr_res=`grep "payload_len:1048576|" slog`
svr_alive=`moq_server_alive "$svr_pid"`
if [ -n "$cli_res" ] && [ -n "$svr_res" ] && [ "$svr_alive" = "1" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "moq_track_obj_payload_len_within_limit" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "moq_track_obj_payload_len_within_limit" "fail"
    echo "svr_alive: $svr_alive"
    echo "cli_res: $cli_res"
    echo "svr_res: $svr_res"
fi
killall moq_demo_server 2> /dev/null

cd -

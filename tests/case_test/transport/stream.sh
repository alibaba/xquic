#!/bin/bash
#
# transport.stream endpoint case-test group.


ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"

case_test_group "transport.stream"

case_transport_stream_conn_full_budget_duplicate()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/tests/test_transport_recv"
    "${binary}" -x 755
}

case_transport_stream_conn_full_budget_new_frame()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/tests/test_transport_recv"
    "${binary}" -x 756
}

case_transport_stream_stream_full_budget_duplicate()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/tests/test_transport_recv"
    "${binary}" -x 757
}

case_transport_stream_stream_full_budget_new_frame()
{
    local binary="$(case_test_build_dir "${ROOT_DIR}")/tests/test_transport_recv"
    "${binary}" -x 759
}

case_transport_stream_server_inited_stream()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1



rm -f test_session tp_localhost xqc_token

case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 17 > /dev/null

clear_log
echo -e "server-inited stream ...\c"
${CLIENT_BIN} -l d -E -t 3 >> stdlog
client_refuse=`grep -a "ignore server initiated bidi-streams at client" clog`
client_discard=`grep -a "data discarded" clog`
client_check=`grep -a "xqc_h3_stream_close_notify" clog | grep -a "|stream_id:1|"`
client_std_res=`grep ">>>>>>>> pass" stdlog`
clog_res=`grep -a "xqc_destroy_stream" clog | grep -a "close_msg:finished" | grep -a "stream_id:1"`
if [ -n "$client_refuse" ] && [ -n "$client_discard" ] && [ -n "$client_std_res" ] && [ -n "$clog_res" ] && [ -z "$client_check" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "server_inited_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "server_inited_stream" "fail"
fi



}

case_transport_stream_stream_send_pure_fin()
{



case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 99 > /dev/null
sleep 1

rm -f test_session tp_localhost xqc_token

clear_log
echo -e "stream send pure fin ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 99 -T 1 >> clog
errlog=`grep_err_log`
clog_res=`cat clog | grep -a "|send_state:3|recv_state:3|stream_id:0|stream_type:0|send_bytes:0|read_bytes:0|recv_bytes:0|stream_len:0|"`
slog_res=`cat slog | grep -a "|send_state:3|recv_state:3|stream_id:0|stream_type:0|send_bytes:0|read_bytes:0|recv_bytes:0|stream_len:0|"`
if [ -z "$errlog" ] && [ -n "$clog_res" ] && [ -n "$slog_res" ] ; then
    echo ">>>>>>>> pass:1"
    case_print_result "stream_send_pure_fin" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "stream_send_pure_fin" "fail"
fi

rm -f test_session

}

case_transport_stream_stream_read_notify_fail()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 99 > /dev/null
sleep 1

rm -f test_session tp_localhost xqc_token


rm -rf test_session

case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1

clear_log
echo -e "stream read notify fail ...\c"
${CLIENT_BIN} -s 1024000 -l d -t 1 -E -x 12 >> clog
result=`grep_err_log|grep -a -v xqc_h3_request_on_recv|grep -a -v xqc_h3_stream_process_in|grep -a -v xqc_h3_stream_read_notify|grep -a -v xqc_process_read_streams|grep -a -v xqc_process_conn_close_frame|grep -a -v xqc_h3_stream_process_request`
if [ -z "$result" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "stream_read_notify_fail" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "stream_read_notify_fail" "fail"
fi


}

case_transport_stream_create_stream_fail()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token



clear_log
echo -e "create stream fail ...\c"
${CLIENT_BIN} -s 1024000 -l d -t 1 -E -x 11 >> clog
result=`grep_err_log|grep -a -v xqc_stream_create`
if [ -z "$result" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "create_stream_fail" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "create_stream_fail" "fail"
fi

}

case_transport_stream_fin_only()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1

grep_err_log

clear_log
echo -e "fin only ...\c"
result=`${CLIENT_BIN} -s 5120 -l d -t 1 -E -x 4 |grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "fin_only" "pass"
else
    case_print_result "fin_only" "fail"
    echo "$errlog"
fi

}

case_transport_stream_send_data_after_fin()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "send data after fin ...\c"
result=`${CLIENT_BIN} -s 5120 -l d -t 1 -E -x 50 |grep ">>>>>>>> pass"`
errlog=`grep_err_log | grep -a -v "send data after fin sent"`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "send_data_after_fin" "pass"
else
    case_print_result "send_data_after_fin" "fail"
    echo "$errlog"
fi

}

case_transport_stream_send_header_after_fin()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "send header after fin ...\c"
result=`${CLIENT_BIN} -s 5120 -l d -t 1 -E -x 51 |grep ">>>>>>>> pass"`
errlog=`grep_err_log | grep -a -v "send data after fin sent"`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "send_header_after_fin" "pass"
else
    case_print_result "send_header_after_fin" "fail"
    echo "$errlog"
fi

}

case_transport_stream_send_fin_after_fin()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "send fin after fin ...\c"
result=`${CLIENT_BIN} -s 5120 -l d -t 1 -E -x 52 |grep ">>>>>>>> pass"`
errlog=`grep_err_log | grep -a -v "send data after fin sent"`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "send_fin_after_fin" "pass"
else
    case_print_result "send_fin_after_fin" "fail"
    echo "$errlog"
fi


}

case_transport_stream_reset_stream()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1

grep_err_log|grep -a -v xqc_process_write_streams|grep -a -v xqc_h3_stream_write_notify|grep -a -v xqc_process_conn_close_frame



clear_log
echo -e "Reset stream when sending...\c"
${CLIENT_BIN} -s 1024000 -l d -t 1 -E -x 1 >> clog
if grep -a "send_state:5|recv_state:5" clog >/dev/null; then
    echo ">>>>>>>> pass:1"
    case_print_result "reset_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "reset_stream" "fail"
fi
}

case_transport_stream_reset_stream_when_receiving()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token

grep_err_log|grep -a -v stream


clear_log
echo -e "Reset stream when receiving...\c"
${CLIENT_BIN} -s 1024000 -l d -t 1 -E -x 21 > stdlog
reset=`grep -a "xqc_write_reset_stream_to_packet" clog`
# RFC 9000 Sections 3.1 and 3.4: an acknowledged send stays Data Recvd.
flag=`grep -a 'xqc_destroy_stream|err:0x10c|.*send_state:[35]|recv_state:5|stream_id:0|' clog`
errlog=`grep_err_log|grep -a -v stream`
if [ -n "$flag" ] && [ -z "$errlog" ] && [ -z "$reset" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "reset_stream_when_receiving" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "reset_stream_when_receiving" "fail"
    echo "$flag"
    echo "$errlog"
    echo "$reset"
fi

}

case_transport_stream_send_header_after_reset_stream()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "Send header after reset stream...\c"
${CLIENT_BIN} -s 1024000 -l d -t 1 -E -x 28 > stdlog
result=`grep -a "xqc_conn_destroy.*err:0x0" clog`
# RFC 9000 Sections 3.1 and 3.4: an acknowledged send stays Data Recvd.
flag=`grep -a 'xqc_destroy_stream|err:0x10c|.*send_state:[35]|recv_state:5|stream_id:0|' clog`
errlog=`grep_err_log|grep -a -v stream`
if [ -n "$flag" ] && [ -z "$errlog" ] && [ -n "$result" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "send_header_after_reset_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "send_header_after_reset_stream" "fail"
    echo "$flag"
    echo "$errlog"
fi


}

case_transport_stream_NULL_stream_callback()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l i -e > /dev/null
sleep 1

grep_err_log


clear_log
rm -f test_session
echo -e "NULL stream callback ...\c"
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l i -e -x 2 > /dev/null
sleep 1
${CLIENT_BIN} -l d -T 1 -E >> clog
if grep -a "stream_read_notify is NULL" slog >/dev/null; then
    echo ">>>>>>>> pass:1"
    case_print_result "NULL_stream_callback" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "NULL_stream_callback" "fail"
fi
rm -f test_session

}

case_transport_stream_send_1K_data()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1


clear_log
echo -e "send 1K data ...\c"
result=`${CLIENT_BIN} -s 1024 -l d -t 1 -E --conn_options CBBR|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "send_1K_data" "pass"
else
    case_print_result "send_1K_data" "fail"
    echo "$errlog"
fi

}

case_transport_stream_send_1M_data()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "send 1M data ...\c"
result=`${CLIENT_BIN} -s 1024000 -l d -t 1 -E|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "send_1M_data" "pass"
else
    case_print_result "send_1M_data" "fail"
    echo "$errlog"
fi

}

case_transport_stream_send_10M_data()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "send 10M data ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "send_10M_data" "pass"
else
    case_print_result "send_10M_data" "fail"
    echo "$errlog"
fi

}

case_transport_stream_send_10M_data_mempool_protected()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "send 10M data (mempool protected) ...\c"
result=`${CLIENT_BIN}  -s 10240000 -l e -E -x 600 |grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "send_10M_data_mempool_protected" "pass"
else
    case_print_result "send_10M_data_mempool_protected" "fail"
    echo "$errlog"
fi

}

case_transport_stream_send_4K_every_time()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "send 4K every time ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E -x 49|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "send_4K_every_time" "pass"
else
    case_print_result "send_4K_every_time" "fail"
    echo "$errlog"
fi

}

case_transport_stream_stream_level_flow_control()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1

echo -e "spurious loss detect on ...\c"
echo "$result"


clear_log
echo -e "stream level flow control ...\c"
result=`${CLIENT_BIN} -s 10240000 -l e -E|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "stream_level_flow_control" "pass"
else
    case_print_result "stream_level_flow_control" "fail"
    echo "$errlog"
fi

}

case_transport_stream_connection_level_flow_control()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "connection level flow control ...\c"
${CLIENT_BIN} -s 512000 -l e -E -n 10 > stdlog
sleep 1
if [[ `grep ">>>>>>>> pass:1" stdlog|wc -l` -eq 10 ]]; then
    echo ">>>>>>>> pass:1"
    case_print_result "connection_level_flow_control" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "connection_level_flow_control" "fail"
fi
}

case_transport_stream_stream_concurrency_flow_control()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token

grep_err_log

clear_log
echo -e "stream concurrency flow control ...\c"
${CLIENT_BIN} -s 1 -l e -t 1 -E -P 1025 -G > ccfc.log
if [[ `grep ">>>>>>>> pass:1" ccfc.log|wc -l` -eq 1024 ]]; then
    echo ">>>>>>>> pass:1"
    case_print_result "stream_concurrency_flow_control" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "stream_concurrency_flow_control" "fail"
fi
}

case_transport_stream_send_queue_full()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l e -Q 65535 -e -U 2 > /dev/null
sleep 1
rm -f test_session tp_localhost xqc_token

case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -Q 65535 -e -U 1 -s 1 > /dev/null
sleep 1
clear_log
echo -e "send_queue_full...\c"
${CLIENT_BIN} -l d -T 1 -s 40000000 -U 1 -Q 65535 -1 > stdlog
cli_res1=`grep "\[dgram\]|retry_datagram_send_later|" stdlog`
cli_res2=`grep -a "|too many packets used|ctl_packets_used:" clog`
cli_res3=`grep "\[dgram\]|dgram_write|" stdlog`
errlog=`grep_err_log`
if [ -n "$cli_res1" ] && [ -n "$cli_res2" ] && [ -n "$cli_res3" ] && [ -z "$errlog" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "send_queue_full" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "send_queue_full" "fail"
fi

}

case_transport_stream_send_queue_full_batch()
{
case_test_start_server ${SERVER_BIN} -l d -Q 65535 -e -U 1 -s 1 > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "send_queue_full_batch...\c"
${CLIENT_BIN} -l d -T 1 -s 40000000 -U 2 -Q 65535 -1 > stdlog
cli_res1=`grep "\[dgram\]|retry_datagram_send_multiple_later|" stdlog`
cli_res2=`grep -a "|too many packets used|ctl_packets_used:" clog`
cli_res3=`grep "\[dgram\]|dgram_write|" stdlog`
errlog=`grep_err_log`
if [ -n "$cli_res1" ] && [ -n "$cli_res2" ] && [ -n "$cli_res3" ] && [ -z "$errlog" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "send_queue_full_batch" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "send_queue_full_batch" "fail"
fi

}

case_transport_stream_conn_rate_throttling()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -M > /dev/null
sleep 1

rm -rf tp_localhost test_session xqc_token


case_test_sudo rm -rf tp_localhost test_session xqc_token clog stdlog ckeys.log
clear_log
echo -e "conn_rate_throttling ...\c"
result=`${CLIENT_BIN} -s 1024000 -l d -E --rate_limit 1000000 |grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "conn_rate_throttling" "pass"
else
    case_print_result "conn_rate_throttling" "fail"
    echo "$errlog"
fi

}

case_transport_stream_stream_rate_throttling()
{
case_test_start_server ${SERVER_BIN} -l d -e -M > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "stream_rate_throttling ...\c"
result=`${CLIENT_BIN} -s 1024000 -l d -E -x 109 |grep ">>>>>>>> pass"`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "stream_rate_throttling" "pass"
else
    case_print_result "stream_rate_throttling" "fail"
    echo "$errlog"
fi


}

case_transport_stream_reset_stream_on_send_only_stream()
{
case_test_start_server ${SERVER_BIN} -l d -e -x 1014 > /dev/null
sleep 1

case_test_stop_server


# issues #565 / #566 / #567: a frame naming a stream the peer does not own must
# close the connection with STREAM_STATE_ERROR (0x5) per RFC 9000 section 19.4,
# section 19.5 and section 19.8. Each case asserts both the server side reason
# and the error code the client actually observes in CONNECTION_CLOSE, so a
# generic failure or an unrelated close cannot satisfy it.

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1
echo -e "reset_stream_on_send_only_stream ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 705 >> clog
sleep 1
server_rejected=`grep -a "RESET_STREAM on send-only stream|stream_id:3|" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:5|" clog`
if [ -n "$server_rejected" ] && [ -n "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "reset_stream_on_send_only_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "reset_stream_on_send_only_stream" "fail"
fi

}

case_transport_stream_reset_stream_on_recv_only_stream()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 717 > svr_stdlog
sleep 1
echo -e "reset_stream_on_recv_only_stream ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 717 > stdlog
sleep 1
result=`grep ">>>>>>>> pass:1" stdlog`
server_reset=`grep "\[recv-only-reset-test\]|stream_id:.*|ret:0|" svr_stdlog`
server_rejected=`grep -a "RESET_STREAM on send-only stream" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:5|" clog`
if [ -n "$result" ] && [ -n "$server_reset" ] \
    && [ -z "$server_rejected" ] && [ -z "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "reset_stream_on_recv_only_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "reset_stream_on_recv_only_stream" "fail"
fi

}

# RFC 9000 Section 4.5: RESET_STREAM final size must account for the largest
# stream-data offset already received.
case_transport_stream_reset_final_size_accepted()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 722 > /dev/null
sleep 1
echo -e "reset_final_size_accepted ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -T 1 -x 722 > stdlog
sleep 1
result=`grep ">>>>>>>> pass:1" stdlog`
client_injected=`grep \
    "\[reset-final-size-test\]|case:722|stream_id:2|offset:5|"\
"data_length:1|final_size:6|written|" stdlog`
server_parsed=`grep \
    "xqc_parse_reset_stream_frame|type:3|stream_id:2|"\
"err_code:0|final_size:6|" slog`
server_accepted=`grep -a "xqc_stream_recv_state_update|stream_id:2|recv_stream|old:0|new:4|" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:6|" clog`
if [ -n "$result" ] && [ -n "$client_injected" ] \
    && [ -n "$server_parsed" ] && [ -n "$server_accepted" ] \
    && [ -z "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "reset_final_size_accepted" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "reset_final_size_accepted" "fail"
fi

}


case_transport_stream_reset_final_size_too_small()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 723 > /dev/null
sleep 1
echo -e "reset_final_size_too_small ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -T 1 -x 723 > stdlog
sleep 1
client_injected=`grep \
    "\[reset-final-size-test\]|case:723|stream_id:2|offset:5|"\
"data_length:1|final_size:5|written|" stdlog`
server_parsed=`grep \
    "xqc_parse_reset_stream_frame|type:3|stream_id:2|"\
"err_code:0|final_size:5|" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:6|" clog`
if [ -n "$client_injected" ] && [ -n "$server_parsed" ] \
    && [ -n "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "reset_final_size_too_small" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "reset_final_size_too_small" "fail"
fi

}


case_transport_stream_stop_sending_on_recv_only_stream()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1
echo -e "stop_sending_on_recv_only_stream ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 706 >> clog
sleep 1
server_rejected=`grep -a "STOP_SENDING on recv-only stream|stream_id:2|" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:5|" clog`
if [ -n "$server_rejected" ] && [ -n "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "stop_sending_on_recv_only_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "stop_sending_on_recv_only_stream" "fail"
fi

}

case_transport_stream_stream_frame_on_send_only_stream()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1
echo -e "stream_frame_on_send_only_stream ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 707 >> clog
sleep 1
server_rejected=`grep -a "STREAM frame on send-only stream|stream_id:3|" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:5|" clog`
if [ -n "$server_rejected" ] && [ -n "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "stream_frame_on_send_only_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "stream_frame_on_send_only_stream" "fail"
fi

}

case_transport_stream_stream_frame_on_local_uncreated_stream()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1
echo -e "stream_frame_on_local_uncreated_stream ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 708 >> clog
sleep 1
server_rejected=`grep -a "STREAM frame on locally initiated uncreated stream|stream_id:1|" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:5|" clog`
if [ -n "$server_rejected" ] && [ -n "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "stream_frame_on_local_uncreated_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "stream_frame_on_local_uncreated_stream" "fail"
fi

}

case_transport_stream_max_stream_data_on_send_only_stream()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1
echo -e "max_stream_data_on_send_only_stream ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 718 > stdlog
sleep 1
result=`grep ">>>>>>>> pass:1" stdlog`
server_received=`grep \
    "xqc_parse_max_stream_data_frame|type:9|"\
"stream_id:3|max_stream_data:4611686018427387903|" \
    slog`
server_applied=`grep \
    "xqc_process_max_stream_data_frame|"\
"max_stream_data=4611686018427387903|"\
"max_stream_data_old=16777216|" \
    slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:5|" clog`
if [ -n "$result" ] && [ -n "$server_received" ] \
    && [ -n "$server_applied" ] \
    && [ -z "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "max_stream_data_on_send_only_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "max_stream_data_on_send_only_stream" "fail"
fi

}

case_transport_stream_max_stream_data_on_recv_only_stream()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1
echo -e "max_stream_data_on_recv_only_stream ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 719 >> clog
sleep 1
server_rejected=`grep -a "MAX_STREAM_DATA on recv-only stream|stream_id:2|" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:5|" clog`
if [ -n "$server_rejected" ] && [ -n "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "max_stream_data_on_recv_only_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "max_stream_data_on_recv_only_stream" "fail"
fi

}

case_transport_stream_close_send_only_stream()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 724 > /dev/null
sleep 1
echo -e "close_send_only_stream ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -T 1 -x 724 > stdlog
sleep 1
client_closed=`grep \
    "\[stream-close-direction-test\]|case:724|stream_id:2|close_ret:0|" \
    stdlog`
server_reset=`grep \
    "xqc_parse_reset_stream_frame|type:3|stream_id:2|" slog`
server_rejected=`grep -a "STOP_SENDING on recv-only stream|stream_id:2|" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:5|" clog`
if [ -n "$client_closed" ] && [ -n "$server_reset" ] \
    && [ -z "$server_rejected" ] && [ -z "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "close_send_only_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "close_send_only_stream" "fail"
fi

}

case_transport_stream_close_recv_only_stream()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 725 > svr_stdlog
sleep 1
echo -e "close_recv_only_stream ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -T 1 -x 725 > stdlog
sleep 1
server_sent=`grep \
    "\[stream-close-direction-test\]|case:725|stream_id:3|send_ret:1|" \
    svr_stdlog`
client_closed=`grep \
    "\[stream-close-direction-test\]|case:725|stream_id:3|"\
"first_ret:0|second_ret:0|" stdlog`
server_stop=`grep \
    "xqc_parse_stop_sending_frame|type:4|stream_id:3|" slog`
client_reset=`grep \
    "xqc_parse_reset_stream_frame|type:3|stream_id:3|" clog`
server_rejected=`grep -a "RESET_STREAM on send-only stream|stream_id:3|" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:5|" clog`
if [ -n "$server_sent" ] && [ -n "$client_closed" ] \
    && [ -n "$server_stop" ] && [ -n "$client_reset" ] \
    && [ -z "$server_rejected" ] && [ -z "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "close_recv_only_stream" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "close_recv_only_stream" "fail"
fi

}


case_transport_stream_close_after_data_recvd()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 726 > /dev/null
sleep 1
echo -e "close_after_data_recvd ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -T 1 -x 726 > stdlog
sleep 1
client_sent=`grep \
    "\[stream-close-data-recvd-test\]|case:726|stream_id:2|send_ret:1|" \
    stdlog`
client_closed=`grep \
    "\[stream-close-data-recvd-test\]|case:726|stream_id:2|"\
"state_before:3|close_ret:0|state_after:3|" stdlog`
server_reset=`grep \
    "xqc_parse_reset_stream_frame|type:3|stream_id:2|" slog`
client_close_code=`grep -a "xqc_parse_conn_close_frame|type:18|err_code:5|" clog`
if [ -n "$client_sent" ] && [ -n "$client_closed" ] \
    && [ -z "$server_reset" ] && [ -z "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "close_after_data_recvd" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "close_after_data_recvd" "fail"
fi

}


# 733 happy path: the client creates six requests before the handshake, and
# the server allows two bidirectional streams. The four requests beyond the
# limit wait for MAX_STREAMS (RFC 9000 Section 4.6), the client reports the
# limit in STREAMS_BLOCKED (Section 19.14), and all six requests complete.
# 734 and 791 abnormal paths: the server allows one bidirectional stream, and
# the client cancels its third request, after the handshake (734) or before
# it (791). The RESET_STREAM and STOP_SENDING of stream 8 reach the server
# only after its MAX_STREAMS covers the stream, and the other two requests
# complete.
# 792 abnormal path: the client resumes with three requests in 0-RTT; the
# server, restarted with a limit of one bidirectional stream, rejects 0-RTT.
# The client sends the rejected requests again in 1-RTT within the new limit
# (RFC 9000 Section 7.4.1): stream 8 only after MAX_STREAMS covers it, and
# all three complete.
case_transport_stream_limit_early_requests()
{
    local id="$1" name="$2" requests="$3" result=fail
    local passed failed max3 frame8 first_rtt="-1"
    local blocked='xqc_parse_streams_blocked_frame|type:13|'
    blocked+='stream_type:bidirectional|limit:2|'
    local frame8_re='xqc_parse_reset_stream_frame|type:3|stream_id:8|'

    case_test_stop_server
    clear_log
    rm -f test_session xqc_token tp_localhost
    if [[ "${id}" = 792 ]]; then
        # a first connection leaves a session ticket for 0-RTT
        case_test_start_server ${SERVER_BIN} -l d -e > svr_stdlog
        ${CLIENT_BIN} -s 1024 -l d -t 1 -E > stdlog
        case_test_stop_server
        clear_log
        first_rtt=""
        frame8_re='xqc_process_stream_frame|offset:0|.*|stream_id:8|path'
    fi
    case_test_start_server ${SERVER_BIN} -l d -e -x "${id}" > svr_stdlog
    ${CLIENT_BIN} -s 1024 -l d -t 2 -E ${first_rtt} -P "${requests}" \
        -n "${requests}" -x "${id}" > stdlog
    passed=$(grep -c '>>>>>>>> pass:1' stdlog)
    failed=$(grep -c '>>>>>>>> pass:0' stdlog)
    max3=$(grep -a -n -m1 \
           'xqc_write_max_streams_to_packet|new_max_stream:3|' slog \
           | cut -d: -f1)
    frame8=$(grep -a -n -m1 "${frame8_re}" slog | cut -d: -f1)
    if grep -q "\[stream-limit-test\]|early_requests:${requests}|" stdlog \
        && ! grep -a -q 'exceed max_streams_bidi_can_recv' slog \
        && ! grep -a -q 'xqc_parse_conn_close_frame|type:18|err_code:4|' clog
    then
        case "${id}" in
        733)
            if [[ "${passed}" -eq 6 && "${failed}" -eq 0 ]] \
                && grep -a -q "${blocked}" slog
            then
                result=pass
            fi
            ;;
        734|791)
            if [[ "${passed}" -eq 2 && "${failed}" -eq 1 ]] \
                && grep -q '|cancel|stream_id:8|ret:0|' stdlog \
                && grep -a -q \
                    'xqc_parse_stop_sending_frame|type:4|stream_id:8|' slog \
                && [[ -n "${max3}" && -n "${frame8}" ]] \
                && [[ "${max3}" -lt "${frame8}" ]]
            then
                result=pass
            fi
            ;;
        792)
            if [[ "${passed}" -eq 3 && "${failed}" -eq 0 ]] \
                && grep -q 'early_data_flag:2,' stdlog \
                && [[ -n "${max3}" && -n "${frame8}" ]] \
                && [[ "${max3}" -lt "${frame8}" ]]
            then
                result=pass
            fi
            ;;
        esac
    fi
    rm -f test_session xqc_token tp_localhost
    case_print_result "${name}" "${result}"
}
case_transport_stream_limit_early_streams()
{
    case_transport_stream_limit_early_requests 733 stream_limit_early_streams 6
}
case_transport_stream_limit_cancel_held()
{
    case_transport_stream_limit_early_requests 734 stream_limit_cancel_held 3
}
case_transport_stream_limit_cancel_early()
{
    case_transport_stream_limit_early_requests 791 stream_limit_cancel_early 3
}
case_transport_stream_limit_0rtt_rejected()
{
    case_transport_stream_limit_early_requests 792 stream_limit_0rtt_rejected \
        3
}


case_transport_stream_reliable_reset()
{
    local id="$1" name="$2" expected_error="$3" result=fail
    local echo_check=""
    [[ "${id}" = 744 ]] && echo_check="-E"
    case_test_stop_server
    clear_log
    rm -f test_session xqc_token tp_localhost
    case_test_start_server ${SERVER_BIN} -l d -e -x "${id}" > svr_stdlog
    sleep 1
    ${CLIENT_BIN} -s 8 -l d -t 1 -T 1 ${echo_check} -x "${id}" > stdlog
    if [[ "${id}" = 739 ]]; then
        if case_test_wait_for_log svr_stdlog \
            '\[reliable-reset-test\]|reset:1|total:3|conn_error:0|' \
            && grep -q '\[reliable-reset-test\]|prefix:abc|total:3|fin:0|' \
                svr_stdlog \
            && ! grep -q 'xqc_parse_conn_close_frame|type:18|err_code:[1-9]' clog
        then
            result=pass
        fi
    elif [[ "${id}" = 741 ]]; then
        if grep -q '\[reliable-reset-test\]|api|set:0|sent:3|reset:0|close:0|conn_error:0|' stdlog \
            && case_test_wait_for_log svr_stdlog \
                '\[reliable-reset-test\]|peer_reset|stream:.*|error:9|prefix:3|' \
            && ! grep -q 'xqc_parse_conn_close_frame|type:18|err_code:[1-9]' clog
        then
            result=pass
        fi
    elif [[ "${id}" = 744 ]]; then
        if grep -Fq '[reliable-reset-test]|opposite|set:0|sent:1|reset:0|' svr_stdlog \
            && grep -Fq '[reliable-reset-test]|lower|set:0|reset:0|' svr_stdlog \
            && grep -Fq '[reliable-reset-test]|duplicate:2|send_error:17|recv_error:9|conn_error:0|' svr_stdlog \
            && grep -q '>>>>>>>> pass:1' stdlog \
            && ! grep -q 'xqc_parse_conn_close_frame|type:18|err_code:[1-9]' clog
        then
            result=pass
        fi
    elif [[ "${id}" = 745 ]]; then
        if grep -Fq '[reliable-reset-test]|case:745|injected|' stdlog \
            && grep -Fq '[reliable-reset-test]|peer_reset|stream:2|error:9|prefix:0|' svr_stdlog \
            && grep -q 'xqc_parse_stream_frame|type:7|data_offset:8|data_length:0|fin:1|' slog \
            && grep -q 'xqc_parse_stream_frame|type:7|data_offset:8|data_length:1|fin:1|' slog \
            && grep -q 'xqc_parse_conn_close_frame|type:18|err_code:6|' clog
        then
            result=pass
        fi
    elif [[ "${id}" = 746 ]]; then
        if grep -Fq '[reliable-reset-test]|api|set:0|sent:3|reset:0|close:0|conn_error:0|' stdlog \
            && grep -Fq '[reliable-reset-test]|repeat_close:0|send_error:9|stop:1|' stdlog \
            && grep -q 'xqc_parse_reset_stream_frame|type:3|stream_id:4|err_code:9|final_size:3|' slog \
            && grep -q 'xqc_parse_stop_sending_frame|type:4|stream_id:4|err_code:268|' slog \
            && ! grep -q 'xqc_parse_conn_close_frame|type:18|err_code:[1-9]' clog
        then
            result=pass
        fi
    elif grep -q "\[reliable-reset-test\]|case:${id}|injected|" stdlog \
        && grep -q "xqc_parse_conn_close_frame|type:18|err_code:${expected_error}|" clog
    then
        result=pass
    fi
    case_print_result "${name}" "${result}"
}

case_reliable_reset_prefix()
{
    case_transport_stream_reliable_reset 739 reliable_reset_prefix 0
}
case_reliable_reset_invalid_size()
{
    case_transport_stream_reliable_reset 740 reliable_reset_invalid_size 7
}
case_reliable_reset_close()
{
    case_transport_stream_reliable_reset 741 reliable_reset_close 0
}
case_reliable_reset_zero_final()
{
    case_transport_stream_reliable_reset 742 reliable_reset_zero_final 6
}
case_reliable_reset_zero_error()
{
    case_transport_stream_reliable_reset 743 reliable_reset_zero_error 5
}
case_reliable_reset_direction_error()
{
    case_transport_stream_reliable_reset 744 reliable_reset_direction_error 0
}
case_reliable_reset_zero_fin()
{
    case_transport_stream_reliable_reset 745 reliable_reset_zero_fin 6
}
case_reliable_reset_zero_close()
{
    case_transport_stream_reliable_reset 746 reliable_reset_zero_close 0
}

# XQ-02 (CWE-770, RFC 9000 Section 21.7): sparse 1-byte STREAM frames at odd
# offsets make the receiver buffer one list node per frame while consuming
# almost no flow-control credit. The client floods 9 streams x 8000 sparse
# frames (72000 nodes > the 65536 aggregate budget; each stream stays under
# the per-stream cap of 8192), so the server must reject once the connection
# budget is exhausted and close the connection with INTERNAL_ERROR (1).
case_transport_stream_sparse_stream_frame_flood()
{
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1
echo -e "sparse_stream_frame_flood ...\c"
${CLIENT_BIN} -s 1024 -l d -t 10 -E -x 737 >> clog
sleep 1
server_rejected=`grep "|conn buffered stream frame count exceed|" slog`
client_close_code=`grep -E "xqc_parse_conn_close_frame\\|type:18\\|err_code:1\\|" clog`
if [ -z "$server_rejected" ]; then
    case_test_wait_for_log slog '|conn buffered stream frame count exceed|' 50 0.2
    server_rejected=`grep "|conn buffered stream frame count exceed|" slog`
fi
if [ -z "$client_close_code" ]; then
    case_test_wait_for_log clog 'xqc_parse_conn_close_frame' 50 0.2
    client_close_code=`grep -E "xqc_parse_conn_close_frame\\|type:18\\|err_code:1\\|" clog`
fi
if [ -n "$server_rejected" ] && [ -n "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "sparse_stream_frame_flood" "pass"
else
    echo ">>>>>>>> pass:0"
    echo "server_rejected:${server_rejected}"
    echo "client_close_code:${client_close_code}"
    grep "sparse stream frames sent" clog
    case_print_result "sparse_stream_frame_flood" "fail"
fi

}

# Paired happy path of sparse_stream_frame_flood: 2000 sparse frames on one
# stream stay well below the aggregate budget, must not be rejected, and the
# normal H3 requests must still complete without a connection close.
case_transport_stream_sparse_stream_frame_bounded()
{
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1
echo -e "sparse_stream_frame_bounded ...\c"
${CLIENT_BIN} -s 1024 -l d -t 3 -E -x 738 >> clog
sleep 1
client_std_res=`grep ">>>>>>>> pass:1" clog`
client_sent=`grep "sparse stream frames sent:2000" clog`
server_rejected=`grep "|conn buffered stream frame count exceed|" slog`
client_close_code=`grep -E "xqc_parse_conn_close_frame\\|type:18\\|err_code:1\\|" clog`
if [ -n "$client_std_res" ] && [ -n "$client_sent" ] \
    && [ -z "$server_rejected" ] && [ -z "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "sparse_stream_frame_bounded" "pass"
else
    echo ">>>>>>>> pass:0"
    echo "client_std_res:${client_std_res}"
    echo "client_sent:${client_sent}"
    echo "server_rejected:${server_rejected}"
    echo "client_close_code:${client_close_code}"
    case_print_result "sparse_stream_frame_bounded" "fail"
fi

}

# XQ-02 budget-release path: three rounds of 2000 sparse frames, each round
# closed by RESET_STREAM, against a server budget of 5000 delivered through
# xqc_server_set_conn_settings (case 727). The budget stays below the
# cumulative 6000 frames, so a broken release path still trips the cap in the
# third round, while leaving room for one fully delayed/lost RESET round
# (2 rounds in flight = 4000 < 5000). Asserts the server actually parsed all
# three RESET_STREAM frames and that no budget-exceed close ever fires.
case_transport_stream_sparse_stream_frame_release()
{
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 727 > /dev/null
sleep 1
echo -e "sparse_stream_frame_release ...\c"
${CLIENT_BIN} -s 1024 -l d -t 3 -E -x 727 >> clog
sleep 1
client_std_res=`grep ">>>>>>>> pass:1" clog`
client_sent=`grep "sparse stream frames sent:6000" clog`
server_reset_256=`grep "xqc_parse_reset_stream_frame|type:3|stream_id:256|" slog`
server_reset_260=`grep "xqc_parse_reset_stream_frame|type:3|stream_id:260|" slog`
server_reset_264=`grep "xqc_parse_reset_stream_frame|type:3|stream_id:264|" slog`
server_rejected=`grep "|conn buffered stream frame count exceed|" slog`
client_close_code=`grep -E "xqc_parse_conn_close_frame\\|type:18\\|err_code:[1-9][0-9]*\\|" clog`
if [ -n "$client_std_res" ] && [ -n "$client_sent" ] \
    && [ -n "$server_reset_256" ] && [ -n "$server_reset_260" ] \
    && [ -n "$server_reset_264" ] \
    && [ -z "$server_rejected" ] && [ -z "$client_close_code" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "sparse_stream_frame_release" "pass"
else
    echo ">>>>>>>> pass:0"
    echo "client_std_res:${client_std_res}"
    echo "client_sent:${client_sent}"
    echo "server_reset_256:${server_reset_256}"
    echo "server_reset_260:${server_reset_260}"
    echo "server_reset_264:${server_reset_264}"
    echo "server_rejected:${server_rejected}"
    echo "client_close_code:${client_close_code}"
    case_print_result "sparse_stream_frame_release" "fail"
fi

}


case_test_case "server_inited_stream" --id native --mode self-reporting --run case_transport_stream_server_inited_stream
case_test_case "stream_send_pure_fin" --id native --mode self-reporting --run case_transport_stream_stream_send_pure_fin
case_test_case "stream_read_notify_fail" --id native --mode self-reporting --run case_transport_stream_stream_read_notify_fail
case_test_case "create_stream_fail" --id native --mode self-reporting --run case_transport_stream_create_stream_fail
case_test_case "fin_only" --id native --mode self-reporting --run case_transport_stream_fin_only
case_test_case "send_data_after_fin" --id native --mode self-reporting --run case_transport_stream_send_data_after_fin
case_test_case "send_header_after_fin" --id native --mode self-reporting --run case_transport_stream_send_header_after_fin
case_test_case "send_fin_after_fin" --id native --mode self-reporting --run case_transport_stream_send_fin_after_fin
case_test_case "reset_stream" --id native --mode self-reporting --run case_transport_stream_reset_stream
case_test_case "reset_stream_when_receiving" --id native --mode self-reporting --run case_transport_stream_reset_stream_when_receiving
case_test_case "send_header_after_reset_stream" --id native --mode self-reporting --run case_transport_stream_send_header_after_reset_stream
case_test_case "NULL_stream_callback" --id native --mode self-reporting --run case_transport_stream_NULL_stream_callback
case_test_case "send_1K_data" --id native --mode self-reporting --run case_transport_stream_send_1K_data
case_test_case "send_1M_data" --id native --mode self-reporting --run case_transport_stream_send_1M_data
case_test_case "send_10M_data" --id native --mode self-reporting --run case_transport_stream_send_10M_data
case_test_case "send_10M_data_mempool_protected" --id native --mode self-reporting --run case_transport_stream_send_10M_data_mempool_protected
case_test_case "send_4K_every_time" --id native --mode self-reporting --run case_transport_stream_send_4K_every_time
case_test_case "stream_level_flow_control" --id native --mode self-reporting --run case_transport_stream_stream_level_flow_control
case_test_case "connection_level_flow_control" --id native --mode self-reporting --run case_transport_stream_connection_level_flow_control
case_test_case "stream_concurrency_flow_control" --id native --mode self-reporting --run case_transport_stream_stream_concurrency_flow_control
case_test_case "send_queue_full" --id native --mode self-reporting --run case_transport_stream_send_queue_full
case_test_case "send_queue_full_batch" --id native --mode self-reporting --run case_transport_stream_send_queue_full_batch
case_test_case "conn_rate_throttling" --id native --mode self-reporting --run case_transport_stream_conn_rate_throttling
case_test_case "stream_rate_throttling" --id native --mode self-reporting --run case_transport_stream_stream_rate_throttling
case_test_case "reset_stream_on_send_only_stream" --id native --mode self-reporting --run case_transport_stream_reset_stream_on_send_only_stream
case_test_case "reset_stream_on_recv_only_stream" --id native --mode self-reporting --run case_transport_stream_reset_stream_on_recv_only_stream
case_test_case "reset_final_size_accepted" --id 722 \
    --mode self-reporting --run case_transport_stream_reset_final_size_accepted
case_test_case "reset_final_size_too_small" --id 723 \
    --mode self-reporting \
    --run case_transport_stream_reset_final_size_too_small
case_test_case "stop_sending_on_recv_only_stream" --id native --mode self-reporting --run case_transport_stream_stop_sending_on_recv_only_stream
case_test_case "stream_frame_on_send_only_stream" --id native --mode self-reporting --run case_transport_stream_stream_frame_on_send_only_stream
case_test_case "stream_frame_on_local_uncreated_stream" --id native --mode self-reporting --run case_transport_stream_stream_frame_on_local_uncreated_stream
case_test_case "max_stream_data_on_send_only_stream" --id native \
    --mode self-reporting \
    --run case_transport_stream_max_stream_data_on_send_only_stream
case_test_case "max_stream_data_on_recv_only_stream" --id native \
    --mode self-reporting \
    --run case_transport_stream_max_stream_data_on_recv_only_stream
case_test_case "close_send_only_stream" --id 724 \
    --mode self-reporting --run case_transport_stream_close_send_only_stream
case_test_case "close_recv_only_stream" --id 725 \
    --mode self-reporting --run case_transport_stream_close_recv_only_stream
case_test_case "close_after_data_recvd" --id 726 \
    --mode self-reporting --run case_transport_stream_close_after_data_recvd
case_test_case "sparse_stream_frame_flood" --id 737 --mode self-reporting --run case_transport_stream_sparse_stream_frame_flood
case_test_case "sparse_stream_frame_bounded" --id 738 --mode self-reporting --run case_transport_stream_sparse_stream_frame_bounded
case_test_case "sparse_stream_frame_release" --id 727 --mode self-reporting --run case_transport_stream_sparse_stream_frame_release
case_test_case "conn_full_budget_duplicate" --id 755 \
    --run case_transport_stream_conn_full_budget_duplicate
case_test_case "conn_full_budget_new_frame" --id 756 \
    --run case_transport_stream_conn_full_budget_new_frame
case_test_case "stream_full_budget_duplicate" --id 757 \
    --run case_transport_stream_stream_full_budget_duplicate
case_test_case "stream_full_budget_new_frame" --id 759 \
    --run case_transport_stream_stream_full_budget_new_frame
case_test_case "stream_limit_early_streams" --id 733 \
    --mode self-reporting --run case_transport_stream_limit_early_streams
case_test_case "stream_limit_cancel_held" --id 734 \
    --mode self-reporting --run case_transport_stream_limit_cancel_held
case_test_case "stream_limit_cancel_early" --id 791 \
    --mode self-reporting --run case_transport_stream_limit_cancel_early
case_test_case "stream_limit_0rtt_rejected" --id 792 \
    --mode self-reporting --run case_transport_stream_limit_0rtt_rejected

case_test_case "reliable_reset_prefix" --id 739 --mode self-reporting --run case_reliable_reset_prefix
case_test_case "reliable_reset_invalid_size" --id 740 --mode self-reporting --run case_reliable_reset_invalid_size
case_test_case "reliable_reset_close" --id 741 --mode self-reporting --run case_reliable_reset_close
case_test_case "reliable_reset_zero_final" --id 742 --mode self-reporting --run case_reliable_reset_zero_final
case_test_case "reliable_reset_zero_error" --id 743 --mode self-reporting --run case_reliable_reset_zero_error
case_test_case "reliable_reset_direction_error" --id 744 --mode self-reporting --run case_reliable_reset_direction_error
case_test_case "reliable_reset_zero_fin" --id 745 --mode self-reporting --run case_reliable_reset_zero_fin
case_test_case "reliable_reset_zero_close" --id 746 --mode self-reporting --run case_reliable_reset_zero_close


if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
trap 'case_test_stop_server; case_test_cleanup_udp_port' EXIT
case_test_require_sudo

case_test_run

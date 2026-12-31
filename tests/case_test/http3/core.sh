#!/bin/bash
#
# http3.core endpoint case-test group.


ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"

case_test_group "http3.core"

case_http3_core_split_data_fin()
{
    local case_id="$1"
    local sender="$2"
    local receiver="$3"
    local kind="$4"
    local repeats="${CASE_TEST_H3_SPLIT_FIN_REPEATS:-1}"
    local run ok=0 missing_eof=0 other_failure=0
    local sender_log receiver_log run_dir client_status
    local prefix="\[h3-split-fin-test\]|case:${case_id}|"
    local close_state='stream_err:0|failed:0|'
    local data_sent="${prefix}peer:${sender}|stage:data_sent|"
    data_sent+='bytes:117|fin:0|'
    local fin_sent="${prefix}peer:${sender}|stage:fin_sent|kind:${kind}|"
    fin_sent+='ret:0|failed:0|'
    local body_read="${prefix}peer:${receiver}|stage:body_read|"
    body_read+='bytes:117|app_fin:0|'
    local sender_close="${prefix}peer:${sender}|stage:close|"
    sender_close+='bytes:117|app_fin:1|body_before_fin:0|fin_sent:1|'
    # Transport FIN can precede H3 request type identification, leaving
    # the FIN timestamp unset even though application EOF was read.
    sender_close+="fin_seen:[01]|rcv_e_set:1|${close_state}"
    local receiver_close="${prefix}peer:${receiver}|stage:close|"
    local receiver_state='body_before_fin:1|fin_sent:0|fin_seen:1|'
    local receiver_ok="${receiver_close}bytes:117|app_fin:1|${receiver_state}"
    receiver_ok+="rcv_e_set:1|${close_state}"
    local receiver_missing="${receiver_close}bytes:117|app_fin:0|"
    receiver_missing+="${receiver_state}rcv_e_set:0|${close_state}"

    if ! [[ "${repeats}" =~ ^[1-9][0-9]*$ ]]; then
        echo "CASE_TEST_H3_SPLIT_FIN_REPEATS must be a positive integer"
        return 1
    fi

    if [[ "${sender}" == client ]]; then
        sender_log=stdlog
        receiver_log=svr_stdlog
    else
        sender_log=svr_stdlog
        receiver_log=stdlog
    fi

    for ((run = 1; run <= repeats; run++)); do
        case_test_stop_server
        clear_log
        rm -f test_session xqc_token tp_localhost stdlog svr_stdlog
        case_test_start_server ${SERVER_BIN} -l d -e -x "${case_id}" \
            > svr_stdlog 2>&1
        client_status=0
        ${CLIENT_BIN} -s 117 -n 1 -l d -t 2 -E -x "${case_id}" \
            > stdlog 2>&1 || client_status=$?
        case_test_wait_for_log svr_stdlog \
            "${prefix}peer:server|stage:close|" 40 0.05 || true

        local prerequisites=0
        if [[ "${client_status}" -eq 0 ]] \
            && grep -q "${data_sent}" "${sender_log}" \
            && grep -q "${fin_sent}" "${sender_log}" \
            && grep -q "${body_read}" "${receiver_log}" \
            && grep -q "${sender_close}" "${sender_log}" \
            && grep -q 'conn_err:0' stdlog \
            && [[ -z "$(grep_err_log)" ]]; then
            prerequisites=1
        fi

        if [[ "${prerequisites}" -eq 1 ]] \
            && grep -q "${receiver_ok}" "${receiver_log}" \
            && grep -q '>>>>>>>> pass:1' stdlog; then
            ok=$((ok + 1))
            echo "[h3-split-fin-test] case:${case_id} run:${run} EOF received"
        elif [[ "${prerequisites}" -eq 1 ]] \
            && grep -q "${receiver_missing}" "${receiver_log}"; then
            missing_eof=$((missing_eof + 1))
            echo "[h3-split-fin-test] case:${case_id} run:${run} FIN received, application EOF missing"
            grep '\[h3-split-fin-test\]' stdlog svr_stdlog || true
        else
            other_failure=$((other_failure + 1))
            echo "[h3-split-fin-test] case:${case_id} run:${run} precondition or transfer failed"
            grep '\[h3-split-fin-test\]' stdlog svr_stdlog || true
        fi

        run_dir="h3-split-fin-${case_id}/run-${run}"
        mkdir -p "${run_dir}"
        cp stdlog svr_stdlog clog slog "${run_dir}/"
    done

    case_test_stop_server
    echo "[h3-split-fin-test] case:${case_id} runs:${repeats} ok:${ok} missing_eof:${missing_eof} other_failure:${other_failure}"
    [[ "${ok}" -eq "${repeats}" ]]
}

case_http3_core_h3_uplink_pure_fin()
{
    case_http3_core_split_data_fin 1032 client server pure
}

case_http3_core_h3_downlink_pure_fin()
{
    case_http3_core_split_data_fin 1033 server client pure
}

case_http3_core_h3_uplink_empty_data_fin()
{
    case_http3_core_split_data_fin 1034 client server empty_data
}

case_http3_core_h3_downlink_empty_data_fin()
{
    case_http3_core_split_data_fin 1035 server client empty_data
}

case_http3_core_h3_stream_send_pure_fin()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 99 > /dev/null
sleep 1

rm -f test_session tp_localhost xqc_token


rm -f test_session

clear_log
echo -e "h3 stream send pure fin ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 99 >> clog
errlog=`grep_err_log | grep -a -v "send data after fin sent"`
clog_res=`cat clog | grep -a "|send_state:3|recv_state:3|stream_id:0|stream_type:0|send_bytes:0|read_bytes:0|recv_bytes:0|stream_len:0|"`
slog_res=`cat slog | grep -a "|send_state:3|recv_state:3|stream_id:0|stream_type:0|send_bytes:0|read_bytes:0|recv_bytes:0|stream_len:0|"`
if [ -z "$errlog" ] && [ -n "$clog_res" ] && [ -n "$slog_res" ] ; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_stream_send_pure_fin" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_stream_send_pure_fin" "fail"
fi

rm -f test_session

}

case_http3_core_header_header_data()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1



clear_log
echo -e "header header data ...\c"
${CLIENT_BIN} -s 5120 -l d -t 1 -E -x 30 >> clog
header_res=`grep -a "recv header" slog`
trailer_res=`grep -a "recv tailer header" slog`
if [ -n "$header_res" ] && [ -n "$trailer_res" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "header_header_data" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "header_header_data" "fail"
fi
}

case_http3_core_header_data_header()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token

grep_err_log

clear_log
echo -e "header data header ...\c"
${CLIENT_BIN} -s 5120 -l d -t 1 -E -x 31 >> clog
header_res=`grep -a "recv header" slog`
trailer_res=`grep -a "recv tailer header" slog`
if [ -n "$header_res" ] && [ -n "$trailer_res" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "header_data_header" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "header_data_header" "fail"
fi
}

case_http3_core_header_data_fin()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token

grep_err_log


clear_log
echo -e "header data fin ...\c"
${CLIENT_BIN}  -l d -t 2 -s 100 -E -x 35 >> clog
result=`grep -a ">>>>>>>> pass" clog`
sres=`grep -a "|recv_fin|" slog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ -n "$sres" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "header_data_fin" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "header_data_fin" "fail"
fi
}

case_http3_core_header_data_immediate_fin()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token

grep_err_log


clear_log
echo -e "header data immediate fin ...\c"
${CLIENT_BIN}  -l d -t 2 -s 100 -E -x 36 >> clog
result=`grep -a ">>>>>>>> pass" clog`
sres=`grep -a "h3 fin only received" slog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ -z "$sres" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "header_data_immediate_fin" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "header_data_immediate_fin" "fail"
fi
}

case_http3_core_header_fin()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token

grep_err_log


clear_log
echo -e "header fin ...\c"
${CLIENT_BIN}  -l d -t 2 -x 37 >> clog
sres=`grep -a "|recv_fin|" slog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ -n "$sres" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "header_fin" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "header_fin" "fail"
fi
}

case_http3_core_uppercase_header()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1

grep_err_log



clear_log
echo -e "uppercase header ...\c"
${CLIENT_BIN} -s 5120 -l d -t 1 -E -x 34 >> clog
result=`grep -a ">>>>>>>> pass" clog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "uppercase_header" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "uppercase_header" "fail"
fi



}

case_http3_core_forbidden_header_e2e()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token




clear_log
echo -e "forbidden_header_e2e ...\c"
${CLIENT_BIN} -s 5120 -l d -t 1 -E -x 55 >> clog
forbidden_ok=`grep -a "forbidden_header_rejected:1" clog`
echo_ok=`grep -a ">>>>>>>> pass:1" clog`
if [ -n "$forbidden_ok" ] && [ -n "$echo_ok" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "forbidden_header_e2e" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "forbidden_header_e2e" "fail"
fi


}

case_http3_core_h3_ping()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1



clear_log
rm -f test_session xqc_token tp_localhost
echo -e "h3 ping ...\c"
${CLIENT_BIN} -s 1024 -l d -E -x 28 >> clog
ret_ping_id=`grep -a "====>ping_id:" clog`
ret_no_ping_id=`grep -a "====>no ping_id" clog`
if [ -n "$ret_ping_id" ] && [ -n "$ret_no_ping_id" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_ping" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_ping" "fail"
fi


}

case_http3_core_empty_header_value()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l i -e > /dev/null
sleep 1

grep_err_log


clear_log
echo -e "empty header value ...\c"
${CLIENT_BIN} -x 47 -1 -n 10 >> stdlog
result=`grep -E "test_result_speed:.*request_cnt: 10." stdlog`
errlog=`grep_err_log`
if [ -n "$result" ] && [ -z "$errlog" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "empty_header_value" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "empty_header_value" "fail"
    exit 1
fi
}

case_http3_core_GET_request()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 709 > svr_stdlog
sleep 1

rm -rf tp_localhost test_session xqc_token
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1

clear_log
echo -e "GET request ...\c"
result=`${CLIENT_BIN} -l d -t 1 -E -G|grep ">>>>>>>> pass"`
errlog=`grep_err_log`
alpn_res=`grep -a "|selected_alpn:h3|" slog`
echo "$result"
if [ -z "$errlog" ] && [ -n "$alpn_res" ] && [ "$result" == ">>>>>>>> pass:1" ]; then
    case_print_result "GET_request" "pass"
else
    case_print_result "GET_request" "fail"
    echo "$errlog"
fi

}

case_http3_core_set_h3_settings()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1

rm -f test_session xqc_token tp_localhost


clear_log
echo -e "set h3 settings ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 18 >> clog
if grep -a ">>>>>>>> pass:1" clog >/dev/null && \
    grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" clog >/dev/null && \
    grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" slog >/dev/null && \
    grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" slog >/dev/null && \
    grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" slog >/dev/null; then
    echo ">>>>>>>> pass:1"
    case_print_result "set_h3_settings" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "set_h3_settings" "fail"
fi
}

case_http3_core_header_size_constraints()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token

grep_err_log

clear_log
echo -e "header size constraints ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 19 -n 2 >> clog
if grep -a -e "xqc_h3_stream_send_headers.*fields_size.*exceed.*SETTINGS_MAX_FIELD_SECTION_SIZE.*" slog >/dev/null; then
    echo ">>>>>>>> pass:1"
    case_print_result "header_size_constraints" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "header_size_constraints" "fail"
fi
}

case_http3_core_no_h3_init_settings_cb()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token

grep_err_log|grep -a -v xqc_h3_stream_send_headers


clear_log
echo -e "no h3 init settings callback ...\c"
result=`${CLIENT_BIN} -s 1024 -l d -t 1 -E |grep ">>>>>>>> pass"`
clog_res=`grep -a "new_h3_local_settings" clog`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ] && [ -z "$clog_res" ]; then
    case_print_result "no_h3_init_settings_cb" "pass"
else
    case_print_result "no_h3_init_settings_cb" "fail"
    echo "$errlog"
fi

}

case_http3_core_set_h3_init_settings_cb()
{
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
rm -f test_session tp_localhost xqc_token


clear_log
echo -e "set h3 init settings callback ...\c"
result=`${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 502|grep ">>>>>>>> pass"`
clog_res=`grep -a -E "new_h3_local_settings.*qpack_dec_max_table_capacity:65536" clog`
errlog=`grep_err_log`
echo "$result"
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ] && [ -n "$clog_res" ]; then
    case_print_result "set_h3_init_settings_cb" "pass"
else
    case_print_result "set_h3_init_settings_cb" "fail"
    echo "$errlog"
fi

}

case_http3_core_test_client_long_header()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l e -e > /dev/null
sleep 1

clear_log
echo -e "test client long header ...\c"
${CLIENT_BIN} -G -l d -x 29 >> clog
slog_res=`grep -a "field section exceeds local limit" slog`
stream_reset=`grep -a "xqc_parse_reset_stream_frame|" clog \
    | grep -a "err_code:270"`
if [ -n "$stream_reset" ] && [ -n "$slog_res" ]; then
    case_print_result "test_client_long_header" "pass"
else
    case_print_result "test_client_long_header" "fail"
fi


}

case_http3_core_test_server_long_header()
{


case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -x 9 > /dev/null
sleep 1


clear_log
echo -e "test server long header ...\c"
${CLIENT_BIN} -l d >> clog
#slog_res=`grep "xqc_process_conn_close_frame|with err:" slog`
#clog_res=`grep "READ_VALUE error" clog`
slog_res=`grep -a "large nv|conn" slog`
#clog_res=`grep "xqc_process_conn_close_frame|with err:" clog`
if [ -n "$slog_res" ]; then
    case_print_result "test_server_long_header" "pass"
else
    case_print_result "test_server_long_header" "fail"
fi


}

case_http3_core_massive_requests_with_massive_header()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 8 > /dev/null
sleep 1



case_test_stop_server
case_test_start_server ${SERVER_BIN} -l e -e -x 10 > /dev/null
sleep 1
clear_log
echo -e "massive requests with massive header ...\c"
${CLIENT_BIN} -l e -q 50 -n 100 -x 32 -E > stdlog
result=`grep ">>>>>>>> pass:1" stdlog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" != "" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "massive_requests_with_massive_header" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "massive_requests_with_massive_header" "fail"
    echo "$result"
fi

}

case_http3_core_h3_MP_ping()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -M > /dev/null
sleep 1

rm -rf tp_localhost test_session xqc_token


rm -rf tp_localhost test_session xqc_token
clear_log
echo -e "h3 MP ping ...\c"
${CLIENT_BIN} -s 1024 -l d -E -e 1 --epoch_timeout 2000000 -t 3 --mp_ping 1 -M -i lo -i lo >> clog
ret_ping_id=`grep -a "====>ping_id:" clog`
ret_no_ping_id=`grep -a "====>no ping_id" clog`
path0_ping=`grep -a -E "xqc_send_packet_with_pn.*path:0.*PING" clog`
path1_ping=`grep -a -E "xqc_send_packet_with_pn.*path:1.*PING" clog`
if [ -n "$ret_ping_id" ] && [ -n "$ret_no_ping_id" ] && [ -n "$path0_ping" ] && [ -n "$path1_ping" ] ; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_MP_ping" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_MP_ping" "fail"
fi


rm -rf tp_localhost test_session xqc_token
}

case_http3_core_h3_engine_set_settings_api_h3()
{
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -M > /dev/null
sleep 1

rm -rf tp_localhost test_session xqc_token


rm -rf tp_localhost test_session xqc_token clog slog stdlog ckeys.log
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 150 > /dev/null
sleep 1

clear_log
echo -e "h3_engine_set_settings_api_h3 ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 150 >> stdlog
sleep 1
cli_pass=`grep ">>>>>>>> pass:1" stdlog`
cli_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" clog`
cli_log2=`grep -a -e "qpack_enc_compat_dup:1" clog`
cli_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" clog`
cli_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" clog`
cli_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" clog`
svr_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" slog`
svr_log2=`grep -a -e "qpack_enc_compat_dup:1" slog`
svr_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" slog`
svr_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" slog`
svr_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" slog`
err_log=`grep_err_log`

if [ -n "$cli_pass" ] && [ -n "$cli_log1" ] && [ -n "$cli_log2" ] && [ -n "$cli_log3" ] && [ -n "$cli_log4" ] && [ -n "$cli_log5" ] && \
   [ -z "$err_log" ] && [ -n "$svr_log1" ] && [ -n "$svr_log2" ] && [ -n "$svr_log3" ] && [ -n "$svr_log4" ] && [ -n "$svr_log5" ] ; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_engine_set_settings_api_h3" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_engine_set_settings_api_h3" "fail"
fi

}

case_http3_core_h3_engine_set_settings_api_h3_more()
{

rm -rf tp_localhost test_session xqc_token clog slog stdlog ckeys.log
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 151 > /dev/null
sleep 1

clear_log
echo -e "h3_engine_set_settings_api_h3_more ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 151 >> stdlog
sleep 1
cli_pass=`grep ">>>>>>>> pass:1" stdlog`
cli_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" clog`
cli_log2=`grep -a -e "qpack_enc_compat_dup:1" clog`
cli_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" clog`
cli_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" clog`
cli_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" clog`
svr_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" slog`
svr_log2=`grep -a -e "qpack_enc_compat_dup:1" slog`
svr_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" slog`
svr_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" slog`
svr_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" slog`
err_log=`grep_err_log`

if [ -n "$cli_pass" ] && [ -n "$cli_log1" ] && [ -n "$cli_log2" ] && [ -n "$cli_log3" ] && [ -n "$cli_log4" ] && [ -n "$cli_log5" ] && \
   [ -z "$err_log" ] && [ -n "$svr_log1" ] && [ -n "$svr_log2" ] && [ -n "$svr_log3" ] && [ -n "$svr_log4" ] && [ -n "$svr_log5" ] ; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_engine_set_settings_api_h3_more" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_engine_set_settings_api_h3_more" "fail"
fi

}

case_http3_core_h3_engine_set_settings_api_h3_29()
{

rm -rf tp_localhost test_session xqc_token clog slog stdlog ckeys.log
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 152 > /dev/null
sleep 1

clear_log
echo -e "h3_engine_set_settings_api_h3_29 ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 152 >> stdlog
sleep 1
cli_pass=`grep ">>>>>>>> pass:1" stdlog`
cli_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" clog`
cli_log2=`grep -a -e "qpack_enc_compat_dup:1" clog`
cli_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" clog`
cli_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" clog`
cli_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" clog`
svr_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" slog`
svr_log2=`grep -a -e "qpack_enc_compat_dup:1" slog`
svr_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" slog`
svr_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" slog`
svr_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" slog`
err_log=`grep_err_log`

if [ -n "$cli_pass" ] && [ -n "$cli_log1" ] && [ -n "$cli_log2" ] && [ -n "$cli_log3" ] && [ -n "$cli_log4" ] && [ -n "$cli_log5" ] && \
   [ -z "$err_log" ] && [ -n "$svr_log1" ] && [ -n "$svr_log2" ] && [ -n "$svr_log3" ] && [ -n "$svr_log4" ] && [ -n "$svr_log5" ] ; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_engine_set_settings_api_h3_29" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_engine_set_settings_api_h3_29" "fail"
fi

}

case_http3_core_h3_engine_set_settings_api_h3_29_more()
{

rm -rf tp_localhost test_session xqc_token clog slog stdlog ckeys.log
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 153 > /dev/null
sleep 1

clear_log
echo -e "h3_engine_set_settings_api_h3_29_more ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 153 >> stdlog
sleep 1
cli_pass=`grep ">>>>>>>> pass:1" stdlog`
cli_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" clog`
cli_log2=`grep -a -e "qpack_enc_compat_dup:1" clog`
cli_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" clog`
cli_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" clog`
cli_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" clog`
svr_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" slog`
svr_log2=`grep -a -e "qpack_enc_compat_dup:1" slog`
svr_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" slog`
svr_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" slog`
svr_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" slog`
err_log=`grep_err_log`

if [ -n "$cli_pass" ] && [ -n "$cli_log1" ] && [ -n "$cli_log2" ] && [ -n "$cli_log3" ] && [ -n "$cli_log4" ] && [ -n "$cli_log5" ] && \
   [ -z "$err_log" ] && [ -n "$svr_log1" ] && [ -n "$svr_log2" ] && [ -n "$svr_log3" ] && [ -n "$svr_log4" ] && [ -n "$svr_log5" ] ; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_engine_set_settings_api_h3_29_more" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_engine_set_settings_api_h3_29_more" "fail"
fi


}

case_http3_core_h3_engine_set_settings_api_h3_ext()
{


rm -rf tp_localhost test_session xqc_token clog slog stdlog ckeys.log
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 150 > /dev/null
sleep 1

clear_log
echo -e "h3_engine_set_settings_api_h3_ext ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 150 -T 2 >> stdlog
sleep 1
cli_pass=`grep ">>>>>>>> pass:1" stdlog`
cli_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" clog`
cli_log2=`grep -a -e "qpack_enc_compat_dup:1" clog`
cli_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" clog`
cli_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" clog`
cli_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" clog`
svr_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" slog`
svr_log2=`grep -a -e "qpack_enc_compat_dup:1" slog`
svr_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" slog`
svr_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" slog`
svr_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" slog`
err_log=`grep_err_log`

if [ -n "$cli_pass" ] && [ -n "$cli_log1" ] && [ -n "$cli_log2" ] && [ -n "$cli_log3" ] && [ -n "$cli_log4" ] && [ -n "$cli_log5" ] && \
   [ -z "$err_log" ] && [ -n "$svr_log1" ] && [ -n "$svr_log2" ] && [ -n "$svr_log3" ] && [ -n "$svr_log4" ] && [ -n "$svr_log5" ] ; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_engine_set_settings_api_h3_ext" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_engine_set_settings_api_h3_ext" "fail"
fi


}

case_http3_core_h3_engine_set_settings_api_h3_ext_more()
{


rm -rf tp_localhost test_session xqc_token stdlog ckeys.log
case_test_stop_server
case_test_start_server ${SERVER_BIN} -l d -e -x 151 > /dev/null
sleep 1

clear_log
echo -e "h3_engine_set_settings_api_h3_ext_more ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 151 -T 2 >> stdlog
sleep 1
cli_pass=`grep ">>>>>>>> pass:1" stdlog`
cli_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" clog`
cli_log2=`grep -a -e "qpack_enc_compat_dup:1" clog`
cli_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" clog`
cli_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" clog`
cli_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" clog`
svr_log1=`grep -a -e "xqc_h3_conn_send_settings.*qpack_blocked_streams:32|qpack_max_table_capacity:4096|max_field_section_size:512" slog`
svr_log2=`grep -a -e "qpack_enc_compat_dup:1" slog`
svr_log3=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:7.*value:32" slog`
svr_log4=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:1.*value:4096" slog`
svr_log5=`grep -a -e "xqc_h3_conn_on_settings_entry_received.*id:6.*value:512" slog`
err_log=`grep_err_log`

if [ -n "$cli_pass" ] && [ -n "$cli_log1" ] && [ -n "$cli_log2" ] && [ -n "$cli_log3" ] && [ -n "$cli_log4" ] && [ -n "$cli_log5" ] && \
   [ -z "$err_log" ] && [ -n "$svr_log1" ] && [ -n "$svr_log2" ] && [ -n "$svr_log3" ] && [ -n "$svr_log4" ] && [ -n "$svr_log5" ] ; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_engine_set_settings_api_h3_ext_more" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_engine_set_settings_api_h3_ext_more" "fail"
fi

}

case_http3_core_h3_reserved_uni_stream_survives()
{
case_test_start_server ${SERVER_BIN} -l d -e -x 702 > /dev/null
sleep 1
# client uses stale session ticket from test 701
rm -f test_session xqc_token tp_localhost

## RFC 9114 Section 6.2 unidirectional stream handling

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1
echo -e "HTTP/3 reserved unidirectional stream remains usable ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1000 > stdlog
sent=`grep "\\[h3-uni-stream-test\\]|type:0x21|ret:0|" stdlog`
received=`grep -a "|remote|stream_id:.*|stream_type:33|" slog`
result=`grep ">>>>>>>> pass:1" stdlog`
conn_err_zero=`grep -E "conn_err:0[^0-9]" stdlog`
if [ -n "$sent" ] && [ -n "$received" ] && [ -n "$result" ] \
    && [ -n "$conn_err_zero" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_reserved_uni_stream_survives" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_reserved_uni_stream_survives" "fail"
fi

}

case_http3_core_h3_client_push_stream_creation_error()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e > /dev/null
sleep 1
echo -e "HTTP/3 client push stream gets stream creation error ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1001 > stdlog
sent=`grep "\\[h3-uni-stream-test\\]|type:0x1|ret:0|" stdlog`
received=`grep -a "|remote|stream_id:.*|stream_type:1|" slog`
server_err=`grep -a "err:0x103" slog`
client_err=`grep -E "(conn errno:259|conn_err:259)" stdlog`
if [ -n "$sent" ] && [ -n "$received" ] && [ -n "$server_err" ] \
    && [ -n "$client_err" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_client_push_stream_creation_error" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_client_push_stream_creation_error" "fail"
fi
}

case_http3_core_h3_reserved_request_frame_accepted()
{
case_test_stop_server


## RFC 9114 Sections 7.2.5 and 9 request-stream frame handling

clear_log
rm -f test_session xqc_token tp_localhost h3_request_frame_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1002 > h3_request_frame_server.log
sleep 1
echo -e "HTTP/3 reserved request frame remains usable ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1002 > stdlog
case_test_wait_for_log h3_request_frame_server.log \
    "\\[h3-request-frame-test\\]|reserved-frame|conn_err:0|" 30 0.1
sent=`grep "\\[h3-request-frame-test\\]|type:0x21|ret:0|" stdlog`
received=`grep -a "parse frame type success|frame_type:21|" slog`
server_ok=`grep "\\[h3-request-frame-test\\]|reserved-frame|conn_err:0|" \
    h3_request_frame_server.log`
client_ok=`grep "conn errno:256" stdlog`
if [ -n "$sent" ] && [ -n "$received" ] && [ -n "$server_ok" ] \
    && [ -n "$client_ok" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_reserved_request_frame_accepted" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_reserved_request_frame_accepted" "fail"
fi

}

case_http3_core_h3_h2_reserved_request_frame_rejected()
{
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost h3_request_frame_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1015 > h3_request_frame_server.log
sleep 1
echo -e "HTTP/2 reserved frame on request stream gets H3_FRAME_UNEXPECTED ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1015 > stdlog
for wait_idx in 1 2 3 4 5 6 7 8 9 10; do
    server_err=`grep "\\[h3-request-frame-test\\]|http2-reserved|conn_err:261|" \
        h3_request_frame_server.log`
    [ -n "$server_err" ] && break
    sleep 0.2
done
sent=`grep "\\[h3-request-frame-test\\]|type:0x2|ret:0|" stdlog`
wire_err=`grep -a "err:0x105" slog`
client_err=`grep -E "(conn errno:261|conn_err:261)" stdlog`
application_type=`grep "conn_err_type:2" stdlog`
if [ -n "$sent" ] && [ -n "$server_err" ] && [ -n "$wire_err" ] \
    && [ -n "$client_err" ] && [ -n "$application_type" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_h2_reserved_request_frame_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_h2_reserved_request_frame_rejected" "fail"
fi
}

case_http3_core_h3_data_before_headers_rejected()
{
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost h3_request_frame_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1021 \
    > h3_request_frame_server.log
sleep 1
echo -e "HTTP/3 DATA before HEADERS gets H3_FRAME_UNEXPECTED ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1021 > stdlog
for wait_idx in 1 2 3 4 5 6 7 8 9 10; do
    server_err=`grep "data-before-headers|conn_err:261|" \
        h3_request_frame_server.log`
    [ -n "$server_err" ] && break
    sleep 0.2
done
sent=`grep "\[h3-request-frame-test\]|type:0x0|ret:0|" stdlog`
wire_err=`grep -a "err:0x105" slog`
client_err=`grep -E "(conn errno:261|conn_err:261)" stdlog`
application_type=`grep "conn_err_type:2" stdlog`
if [ -n "$sent" ] && [ -n "$server_err" ] && [ -n "$wire_err" ] \
    && [ -n "$client_err" ] && [ -n "$application_type" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_data_before_headers_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_data_before_headers_rejected" "fail"
fi
}

case_http3_core_h3_request_fin_after_frame()
{
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost h3_request_fin_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1028 \
    > h3_request_fin_server.log
sleep 1
echo -e "HTTP/3 request ending after its DATA frame gets its response ...\c"
${CLIENT_BIN} -s 2 -l d -t 1 -E -x 1028 > stdlog
sent=`grep "\[h3-request-fin-test\]|truncated:0|ret:0|" stdlog`
truncated=`grep -a "|stream ends inside a frame|" slog`
result=`grep ">>>>>>>> pass:1" stdlog`
errlog=`grep_err_log`
if [ -n "$sent" ] && [ -z "$truncated" ] && [ -n "$result" ] \
    && [ -z "$errlog" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_request_fin_after_frame" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_request_fin_after_frame" "fail"
fi
}

case_http3_core_h3_request_fin_inside_frame()
{
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost h3_request_fin_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1029 \
    > h3_request_fin_server.log
sleep 1
echo -e "HTTP/3 request ending inside its DATA frame gets H3_FRAME_ERROR ...\c"
${CLIENT_BIN} -s 2 -l d -t 1 -E -x 1029 > stdlog
for wait_idx in 1 2 3 4 5 6 7 8 9 10; do
    server_err=`grep "\[h3-request-fin-test\]|conn_err:262|" \
        h3_request_fin_server.log`
    [ -n "$server_err" ] && break
    sleep 0.2
done
sent=`grep "\[h3-request-fin-test\]|truncated:1|ret:0|" stdlog`
truncated=`grep -a "|stream ends inside a frame|" slog`
wire_err=`grep -a "err:0x106" slog`
client_err=`grep -E "(conn errno:262|conn_err:262)" stdlog`
application_type=`grep "conn_err_type:2" stdlog`
if [ -n "$sent" ] && [ -n "$server_err" ] && [ -n "$truncated" ] \
    && [ -n "$wire_err" ] && [ -n "$client_err" ] \
    && [ -n "$application_type" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_request_fin_inside_frame" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_request_fin_inside_frame" "fail"
fi
}

case_http3_core_h3_client_push_promise_rejected()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost h3_request_frame_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1003 > h3_request_frame_server.log
sleep 1
echo -e "HTTP/3 client PUSH_PROMISE gets frame unexpected ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1003 > stdlog
case_test_wait_for_log h3_request_frame_server.log \
    "\\[h3-request-frame-test\\]|push-promise|conn_err:261|" 30 0.1
sent=`grep "\\[h3-request-frame-test\\]|type:0x5|ret:0|" stdlog`
server_err=`grep "\\[h3-request-frame-test\\]|push-promise|conn_err:261|" \
    h3_request_frame_server.log`
wire_err=`grep -a "err:0x105" slog`
client_err=`grep -E "(conn errno:261|conn_err:261)" stdlog`
application_type=`grep "conn_err_type:2" stdlog`
if [ -n "$sent" ] && [ -n "$server_err" ] && [ -n "$wire_err" ] \
    && [ -n "$client_err" ] && [ -n "$application_type" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_client_push_promise_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_client_push_promise_rejected" "fail"
fi
}

case_http3_core_h3_max_push_id_increase_accepted()
{
case_test_stop_server
rm -f h3_request_frame_server.log


## RFC 9114 Section 7.2.7 MAX_PUSH_ID handling

clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1005 > /dev/null
sleep 1
echo -e "HTTP/3 increasing MAX_PUSH_ID values are accepted ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1005 > stdlog
sent=`grep "\\[h3-max-push-id-test\\]|first:1|second:3|write:0,0|send:0|" \
    stdlog`
first_received=`grep -a "|H3_MAX_PUSH_ID|max_push_id:1|" slog`
second_received=`grep -a "|H3_MAX_PUSH_ID|max_push_id:3|" slog`
result=`grep ">>>>>>>> pass:1" stdlog`
conn_err_zero=`grep -E "conn_err:0[^0-9]" stdlog`
if [ -n "$sent" ] && [ -n "$first_received" ] \
    && [ -n "$second_received" ] && [ -n "$result" ] \
    && [ -n "$conn_err_zero" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_max_push_id_increase_accepted" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_max_push_id_increase_accepted" "fail"
fi

}

case_http3_core_h3_max_push_id_decrease_rejected()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1006 > /dev/null
sleep 1
echo -e "HTTP/3 decreasing MAX_PUSH_ID gets H3_ID_ERROR ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1006 > stdlog
sent=`grep "\\[h3-max-push-id-test\\]|first:3|second:1|write:0,0|send:0|" \
    stdlog`
server_err=`grep -a "err:0x108" slog`
client_err=`grep -E "(conn errno:264|conn_err:264)" stdlog`
if [ -n "$sent" ] && [ -n "$server_err" ] && [ -n "$client_err" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_max_push_id_decrease_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_max_push_id_decrease_rejected" "fail"
fi

}

case_http3_core_h3_goaway_decrease_accepted()
{
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1017 > /dev/null
sleep 1
echo -e "HTTP/3 decreasing GOAWAY IDs are accepted ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1017 > stdlog
sent=`grep "\\[h3-goaway-test\\]|first:3|second:1|write:0,0|send:0|" \
    stdlog`
first_received=`grep -a "|H3_GOAWAY|stream_id:3|" slog`
second_received=`grep -a "|H3_GOAWAY|stream_id:1|" slog`
result=`grep ">>>>>>>> pass:1" stdlog`
id_error=`grep -a "err:0x108" slog`
if [ -n "$sent" ] && [ -n "$first_received" ] \
    && [ -n "$second_received" ] && [ -n "$result" ] \
    && [ -z "$id_error" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_goaway_decrease_accepted" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_goaway_decrease_accepted" "fail"
fi
}

case_http3_core_h3_goaway_increase_rejected()
{
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1018 > /dev/null
sleep 1
echo -e "HTTP/3 increasing GOAWAY ID gets H3_ID_ERROR ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1018 > stdlog
sent=`grep "\\[h3-goaway-test\\]|first:1|second:3|write:0,0|send:0|" \
    stdlog`
server_err=`grep -a "err:0x108" slog`
client_err=`grep -E "(conn errno:264|conn_err:264)" stdlog`
if [ -n "$sent" ] && [ -n "$server_err" ] && [ -n "$client_err" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_goaway_increase_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_goaway_increase_rejected" "fail"
fi
}

case_http3_core_h3_max_push_id_wrong_role_rejected()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1004 > svr_stdlog
sleep 1
echo -e "HTTP/3 server MAX_PUSH_ID gets H3_FRAME_UNEXPECTED ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1004 > stdlog
case_test_wait_for_log svr_stdlog "conn_err:261" 30 0.1
sent=`grep "\\[h3-max-push-id-test\\]|server_send:1|write:0|send:0|" svr_stdlog`
client_err_log=`grep -a "err:0x105" clog`
server_err=`grep -E "(conn errno:261|conn_err:261)" svr_stdlog`
if [ -n "$sent" ] && [ -n "$client_err_log" ] && [ -n "$server_err" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_max_push_id_wrong_role_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_max_push_id_wrong_role_rejected" "fail"
fi

}

case_http3_core_h3_non_minimal_max_push_id_accepted()
{

case_test_stop_server


## RFC 9114 Section 7.1 single-varint frame payload lengths

clear_log
rm -f test_session xqc_token tp_localhost h3_frame_length_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1007 > h3_frame_length_server.log
sleep 1
echo -e "HTTP/3 non-minimal MAX_PUSH_ID length is accepted ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1007 > stdlog
for wait_idx in 1 2 3 4 5 6 7 8 9 10; do
    server_ok=`grep "\\[h3-frame-length-test\\]|case:1007|conn_err:0|" \
        h3_frame_length_server.log`
    if [ -n "$server_ok" ]; then
        break
    fi
    sleep 0.2
done
sent=`grep "\\[h3-frame-length-test\\]|declared:2|actual:2|write:0|send:0|" \
    stdlog`
received=`grep -a "|H3_MAX_PUSH_ID|max_push_id:1|" slog`
result=`grep ">>>>>>>> pass:1" stdlog`
if [ -n "$sent" ] && [ -n "$received" ] && [ -n "$server_ok" ] \
    && [ -n "$result" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_non_minimal_max_push_id_accepted" "pass"
else
    [ -n "$sent" ] && sent_hit=1 || sent_hit=0
    [ -n "$received" ] && received_hit=1 || received_hit=0
    [ -n "$server_ok" ] && server_ok_hit=1 || server_ok_hit=0
    [ -n "$result" ] && result_hit=1 || result_hit=0
    echo ">>>>>>>> pass:0"
    echo "[h3-frame-length-test]|sent:${sent_hit}|received:${received_hit}|server_ok:${server_ok_hit}|result:${result_hit}|"
    case_print_result "h3_non_minimal_max_push_id_accepted" "fail"
fi

}

case_http3_core_h3_overlong_max_push_id_rejected()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost h3_frame_length_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1008 > h3_frame_length_server.log
sleep 1
echo -e "HTTP/3 overlong MAX_PUSH_ID gets H3_FRAME_ERROR ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1008 > stdlog
case_test_wait_for_log h3_frame_length_server.log \
    "\\[h3-frame-length-test\\]|case:1008|conn_err:262|" 30 0.1
sent=`grep "\\[h3-frame-length-test\\]|declared:5|actual:2|write:0|send:0|" \
    stdlog`
server_err=`grep "\\[h3-frame-length-test\\]|case:1008|conn_err:262|" \
    h3_frame_length_server.log`
wire_err=`grep -a "err:0x106" slog`
client_err=`grep -E "(conn errno:262|conn_err:262)" stdlog`
applied=`grep -a "|H3_MAX_PUSH_ID|max_push_id:1|" slog`
if [ -n "$sent" ] && [ -n "$server_err" ] && [ -n "$wire_err" ] \
    && [ -n "$client_err" ] && [ -z "$applied" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_overlong_max_push_id_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_overlong_max_push_id_rejected" "fail"
fi

}

case_http3_core_h3_reserved_control_frame_accepted()
{

case_test_stop_server
rm -f h3_frame_length_server.log


## RFC 9114 Sections 7.2.3 and 9 control-frame handling

clear_log
rm -f test_session xqc_token tp_localhost h3_control_frame_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1009 > h3_control_frame_server.log
sleep 1
echo -e "HTTP/3 reserved control frame remains usable ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1009 > stdlog
for wait_idx in 1 2 3 4 5 6 7 8 9 10; do
    server_ok=`grep "\\[h3-control-frame-test\\]|case:1009|conn_err:0|" \
        h3_control_frame_server.log`
    if [ -n "$server_ok" ]; then
        break
    fi
    sleep 0.2
done
sent=`grep "\\[h3-control-frame-test\\]|type:0x21|write:0|send:0|" \
    h3_control_frame_server.log`
received=`grep -a "ignore unknown frame|type:21|" clog`
client_ok=`grep "\\[h3-control-frame-test\\]|case:1009|conn_err:0|" stdlog`
result=`grep ">>>>>>>> pass:1" stdlog`
if [ -n "$sent" ] && [ -n "$received" ] && [ -n "$client_ok" ] \
    && [ -n "$server_ok" ] && [ -n "$result" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_reserved_control_frame_accepted" "pass"
else
    [ -n "$sent" ] && sent_hit=1 || sent_hit=0
    [ -n "$received" ] && received_hit=1 || received_hit=0
    [ -n "$client_ok" ] && client_ok_hit=1 || client_ok_hit=0
    [ -n "$server_ok" ] && server_ok_hit=1 || server_ok_hit=0
    [ -n "$result" ] && result_hit=1 || result_hit=0
    echo ">>>>>>>> pass:0"
    echo "[h3-control-frame-test]|sent:${sent_hit}|received:${received_hit}|client_ok:${client_ok_hit}|server_ok:${server_ok_hit}|result:${result_hit}|"
    case_print_result "h3_reserved_control_frame_accepted" "fail"
fi

}

case_http3_core_h3_h2_reserved_control_frame_rejected()
{
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost h3_control_frame_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1016 > h3_control_frame_server.log
sleep 1
echo -e "HTTP/2 reserved frame on control stream gets H3_FRAME_UNEXPECTED ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1016 > stdlog
for wait_idx in 1 2 3 4 5 6 7 8 9 10; do
    server_err=`grep "\\[h3-control-frame-test\\]|case:1016|conn_err:261|" \
        h3_control_frame_server.log`
    [ -n "$server_err" ] && break
    sleep 0.2
done
sent=`grep "\\[h3-control-frame-test\\]|type:0x2|write:0|send:0|" \
    h3_control_frame_server.log`
wire_err=`grep -a "err:0x105" clog`
client_err=`grep "\\[h3-control-frame-test\\]|case:1016|conn_err:261|" stdlog`
application_type=`grep "conn_err_type:2" stdlog`
if [ -n "$sent" ] && [ -n "$wire_err" ] && [ -n "$client_err" ] \
    && [ -n "$server_err" ] && [ -n "$application_type" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_h2_reserved_control_frame_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_h2_reserved_control_frame_rejected" "fail"
fi
}

case_http3_core_h3_cancel_push_unset_rejected()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost h3_control_frame_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1010 > h3_control_frame_server.log
sleep 1
echo -e "HTTP/3 CANCEL_PUSH above unset maximum gets H3_ID_ERROR ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -x 1010 > stdlog
case_test_wait_for_log h3_control_frame_server.log \
    "\\[h3-control-frame-test\\]|case:1010|conn_err:264|" 30 0.1
sent=`grep "\\[h3-control-frame-test\\]|type:0x3|write:0|send:0|" \
    h3_control_frame_server.log`
wire_err=`grep -a "err:0x108" clog`
client_err=`grep "\\[h3-control-frame-test\\]|case:1010|conn_err:264|" \
    stdlog`
server_err=`grep "\\[h3-control-frame-test\\]|case:1010|conn_err:264|" \
    h3_control_frame_server.log`
application_type=`grep "conn_err_type:2" stdlog`
if [ -n "$sent" ] && [ -n "$wire_err" ] && [ -n "$client_err" ] \
    && [ -n "$server_err" ] && [ -n "$application_type" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_cancel_push_unset_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_cancel_push_unset_rejected" "fail"
fi

}

case_http3_core_h3_field_section_within_limit_succeeds()
{

case_test_stop_server
rm -f h3_control_frame_server.log


## RFC 9114 Sections 4.1.2 and 10.5.1 field-section limits

clear_log
rm -f test_session xqc_token tp_localhost h3_field_section_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1011 > h3_field_section_server.log
sleep 1
echo -e "HTTP/3 fields within limit keep all request streams usable ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -P 2 -n 2 -x 1011 > stdlog
case_test_wait_for_log h3_field_section_server.log \
    "\\[h3-field-section-test\\]|server_conn_close|case:1011|conn_err:0|" \
    30 0.1
server_limit=`grep "\\[h3-field-section-test\\]|server_limit:512|" \
    h3_field_section_server.log`
received_count=`grep -c "\\[h3-field-section-test\\]|request_received|" \
    h3_field_section_server.log`
success_count=`grep -c ">>>>>>>> pass:1" stdlog`
server_ok=`grep "\\[h3-field-section-test\\]|server_conn_close|case:1011|"\
"conn_err:0|" h3_field_section_server.log`
client_ok=`grep "\\[h3-field-section-test\\]|client_conn_close|case:1011|"\
"conn_err:0|" stdlog`
if [ -n "$server_limit" ] && [ "$received_count" -eq 2 ] \
    && [ "$success_count" -eq 2 ] && [ -n "$server_ok" ] \
    && [ -n "$client_ok" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_field_section_within_limit_succeeds" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_field_section_within_limit_succeeds" "fail"
fi

}

case_http3_core_h3_field_section_over_limit_is_stream_error()
{

local server_close_pattern

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost h3_field_section_server.log
case_test_start_server ${SERVER_BIN} -l d -e -x 1012 > svr_stdlog
sleep 1
echo -e "HTTP/3 oversized fields reset one stream only ...\c"
${CLIENT_BIN} -s 1024 -l d -t 1 -E -P 2 -n 2 -x 1012 > stdlog
server_close_pattern="\\[h3-field-section-test\\]|server_conn_close|"\
"case:1012|conn_err:0|"
case_test_wait_for_log svr_stdlog "${server_close_pattern}" 30 0.1
oversized=`grep "\\[h3-field-section-test\\]|oversized_request_sent|" stdlog`
stream_reset=`grep "\\[h3-field-section-test\\]|server_stream_close|"\
".*|stream_err:270|" svr_stdlog`
peer_error=`grep "\\[h3-field-section-test\\]|client_stream_closing|"\
".*|err:270|" stdlog`
received_count=`grep -c "\\[h3-field-section-test\\]|request_received|" \
    svr_stdlog`
success_count=`grep -c ">>>>>>>> pass:1" stdlog`
server_ok=`grep "${server_close_pattern}" svr_stdlog`
client_ok=`grep "\\[h3-field-section-test\\]|client_conn_close|case:1012|"\
"conn_err:0|" stdlog`
if [ -n "$oversized" ] && [ -n "$stream_reset" ] \
    && [ -n "$peer_error" ] && [ "$received_count" -eq 1 ] \
    && [ "$success_count" -eq 1 ] && [ -n "$server_ok" ] \
    && [ -n "$client_ok" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_field_section_over_limit_is_stream_error" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_field_section_over_limit_is_stream_error" "fail"
fi

}

## RFC 9114 Section 4.2.2: the size that a client checks against the
## server's SETTINGS_MAX_FIELD_SECTION_SIZE counts the field lines that it
## sends, not an entry with an empty name, which it leaves out. The second
## request of each case follows the server's SETTINGS.

case_http3_core_h3_empty_name_field_within_limit_sent()
{

local empty_value

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1030 > /dev/null
sleep 1
echo -e "HTTP/3 empty-name entry left out of the field section size ...\c"
empty_value=`printf 'v%.0s' $(seq 1 230)`
${CLIENT_BIN} -s 1024 -l d -t 1 -E -n 2 -H ":${empty_value}" -H "a:b" \
    > stdlog
success_count=`grep -c ">>>>>>>> pass:1" stdlog`
refused=`grep -a "SETTINGS_MAX_FIELD_SECTION_SIZE:512" clog`
if [ "$success_count" -eq 2 ] && [ -z "$refused" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_empty_name_field_within_limit_sent" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_empty_name_field_within_limit_sent" "fail"
fi

}

case_http3_core_h3_empty_name_field_over_limit_refused()
{

local large_value
local server_rejected

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1031 > /dev/null
sleep 1
echo -e "HTTP/3 field section over the limit refused by the client ...\c"
large_value=`printf 'v%.0s' $(seq 1 240)`
${CLIENT_BIN} -s 1024 -l d -t 1 -E -n 2 -H ":" -H "x-large:${large_value}" \
    > stdlog
refused=`grep -a "xqc_h3_stream_send_headers.*large nv.*exceed" clog \
    | grep -a "SETTINGS_MAX_FIELD_SECTION_SIZE:512"`
send_error=`grep "xqc_h3_request_send_headers error -823" stdlog`
server_rejected=`grep -a -c "field section exceeds local limit" slog`
if [ -n "$refused" ] && [ -n "$send_error" ] \
    && [ "$server_rejected" -le 1 ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_empty_name_field_over_limit_refused" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_empty_name_field_over_limit_refused" "fail"
fi

}

case_http3_core_h3_lowercase_response_field_name_accepted()
{

case_test_stop_server
rm -f h3_field_section_server.log


## RFC 9114 Sections 4.2 and 4.1.2 field-name validation

clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1013 > /dev/null
sleep 1
echo -e "HTTP/3 lowercase response field name is accepted ...\c"
${CLIENT_BIN} -G -l d -t 1 -x 1013 >> clog
lowercase_ok=`grep -a "lowercase_header_received:1" clog`
stream_ok=`grep -a "lowercase_header_request_succeeded:1" clog`
if [ -n "$lowercase_ok" ] && [ -n "$stream_ok" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_lowercase_response_field_name_accepted" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_lowercase_response_field_name_accepted" "fail"
fi

}

case_http3_core_h3_uppercase_response_field_name_rejected()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1014 > /dev/null
sleep 1
echo -e "HTTP/3 uppercase response field name resets only stream ...\c"
${CLIENT_BIN} -G -l d -n 2 -t 2 -x 1014 >> clog
stream_error_ok=`grep -a "uppercase_header_stream_error:1" clog`
connection_reuse_ok=`grep -a "post_error_request_succeeded:1" clog`
transport_error=`grep -a "conn_err:1" clog`
if [ -n "$stream_error_ok" ] && [ -n "$connection_reuse_ok" ] \
    && [ -z "$transport_error" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_uppercase_response_field_name_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_uppercase_response_field_name_rejected" "fail"
fi

}

case_http3_core_h3_pseudo_header_order_accepted()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1019 > /dev/null
sleep 1
echo -e "HTTP/3 pseudo-header before regular field is accepted ...\c"
${CLIENT_BIN} -G -l d -t 1 -x 1019 >> clog
header_ok=`grep -a "pseudo_header_order_received:1" clog`
stream_ok=`grep -a "pseudo_header_order_request_succeeded:1" clog`
if [ -n "$header_ok" ] && [ -n "$stream_ok" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_pseudo_header_order_accepted" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_pseudo_header_order_accepted" "fail"
fi

}

case_http3_core_h3_pseudo_header_after_regular_rejected()
{

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x 1020 > /dev/null
sleep 1
echo -e "HTTP/3 misplaced pseudo-header resets only stream ...\c"
${CLIENT_BIN} -G -l d -n 2 -t 2 -x 1020 >> clog
stream_error_ok=`grep -a "pseudo_header_order_stream_error:1" clog`
connection_reuse_ok=`grep \
    "post_pseudo_header_order_error_request_succeeded:1" clog`
transport_error=`grep -a "conn_err:1" clog`
if [ -n "$stream_error_ok" ] && [ -n "$connection_reuse_ok" ] \
    && [ -z "$transport_error" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "h3_pseudo_header_after_regular_rejected" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "h3_pseudo_header_after_regular_rejected" "fail"
fi

}

case_http3_core_custom_settings()
{
local id="$1" name="$2" result=fail
case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
case_test_start_server ${SERVER_BIN} -l d -e -x "${id}" > svr_stdlog
sleep 1
${CLIENT_BIN} -s 8 -l d -t 1 -E -x "${id}" > stdlog
if [[ "${id}" = 1026 ]]; then
    if grep -q '\[h3-custom-settings-test\]|register:0,0|' stdlog \
        && grep -q '\[h3-custom-settings-test\]|peer|matched:3|reject:0|' svr_stdlog \
        && grep -q '>>>>>>>> pass:1' stdlog \
        && [ -z "$(grep_err_log)" ]
    then
        result=pass
    fi
elif grep -q '\[h3-custom-settings-test\]|peer|matched:3|reject:1|' svr_stdlog \
    && grep -q 'xqc_parse_conn_close_frame|type:18|err_code:265|' clog
then
    result=pass
fi
case_print_result "${name}" "${result}"
}

case_http3_core_custom_settings_accept()
{
case_http3_core_custom_settings 1026 h3_custom_settings_accept
}

case_http3_core_custom_settings_reject()
{
case_http3_core_custom_settings 1027 h3_custom_settings_reject
}

case_test_case "h3_uplink_pure_fin" --id 1032 \
    --run case_http3_core_h3_uplink_pure_fin
case_test_case "h3_downlink_pure_fin" --id 1033 \
    --run case_http3_core_h3_downlink_pure_fin
case_test_case "h3_uplink_empty_data_fin" --id 1034 \
    --run case_http3_core_h3_uplink_empty_data_fin
case_test_case "h3_downlink_empty_data_fin" --id 1035 \
    --run case_http3_core_h3_downlink_empty_data_fin

case_test_case "h3_stream_send_pure_fin" --id native --mode self-reporting --run case_http3_core_h3_stream_send_pure_fin
case_test_case "header_header_data" --id native --mode self-reporting --run case_http3_core_header_header_data
case_test_case "header_data_header" --id native --mode self-reporting --run case_http3_core_header_data_header
case_test_case "header_data_fin" --id native --mode self-reporting --run case_http3_core_header_data_fin
case_test_case "header_data_immediate_fin" --id native --mode self-reporting --run case_http3_core_header_data_immediate_fin
case_test_case "header_fin" --id native --mode self-reporting --run case_http3_core_header_fin
case_test_case "uppercase_header" --id native --mode self-reporting --run case_http3_core_uppercase_header
case_test_case "forbidden_header_e2e" --id native --mode self-reporting --run case_http3_core_forbidden_header_e2e
case_test_case "h3_ping" --id native --mode self-reporting --run case_http3_core_h3_ping
case_test_case "empty_header_value" --id native --mode self-reporting --run case_http3_core_empty_header_value
case_test_case "GET_request" --id native --mode self-reporting --run case_http3_core_GET_request
case_test_case "set_h3_settings" --id native --mode self-reporting --run case_http3_core_set_h3_settings
case_test_case "header_size_constraints" --id native --mode self-reporting --run case_http3_core_header_size_constraints
case_test_case "no_h3_init_settings_cb" --id native --mode self-reporting --run case_http3_core_no_h3_init_settings_cb
case_test_case "set_h3_init_settings_cb" --id native --mode self-reporting --run case_http3_core_set_h3_init_settings_cb
case_test_case "test_client_long_header" --id native --mode self-reporting --run case_http3_core_test_client_long_header
case_test_case "test_server_long_header" --id native --mode self-reporting --run case_http3_core_test_server_long_header
case_test_case "massive_requests_with_massive_header" --id native --mode self-reporting --run case_http3_core_massive_requests_with_massive_header
case_test_case "h3_MP_ping" --id native --mode self-reporting --run case_http3_core_h3_MP_ping
case_test_case "h3_engine_set_settings_api_h3" --id native --mode self-reporting --run case_http3_core_h3_engine_set_settings_api_h3
case_test_case "h3_engine_set_settings_api_h3_more" --id native --mode self-reporting --run case_http3_core_h3_engine_set_settings_api_h3_more
case_test_case "h3_engine_set_settings_api_h3_29" --id native --mode self-reporting --run case_http3_core_h3_engine_set_settings_api_h3_29
case_test_case "h3_engine_set_settings_api_h3_29_more" --id native --mode self-reporting --run case_http3_core_h3_engine_set_settings_api_h3_29_more
case_test_case "h3_engine_set_settings_api_h3_ext" --id native --mode self-reporting --run case_http3_core_h3_engine_set_settings_api_h3_ext
case_test_case "h3_engine_set_settings_api_h3_ext_more" --id native --mode self-reporting --run case_http3_core_h3_engine_set_settings_api_h3_ext_more
case_test_case "h3_reserved_uni_stream_survives" --id native --mode self-reporting --run case_http3_core_h3_reserved_uni_stream_survives
case_test_case "h3_client_push_stream_creation_error" --id native --mode self-reporting --run case_http3_core_h3_client_push_stream_creation_error
case_test_case "h3_reserved_request_frame_accepted" --id native --mode self-reporting --run case_http3_core_h3_reserved_request_frame_accepted
case_test_case "h3_h2_reserved_request_frame_rejected" --id 1015 --mode self-reporting --run case_http3_core_h3_h2_reserved_request_frame_rejected
case_test_case "h3_data_before_headers_rejected" --id 1021 \
    --mode self-reporting --run case_http3_core_h3_data_before_headers_rejected
case_test_case "h3_request_fin_after_frame" --id 1028 \
    --mode self-reporting --run case_http3_core_h3_request_fin_after_frame
case_test_case "h3_request_fin_inside_frame" --id 1029 \
    --mode self-reporting --run case_http3_core_h3_request_fin_inside_frame
case_test_case "h3_client_push_promise_rejected" --id native --mode self-reporting --run case_http3_core_h3_client_push_promise_rejected
case_test_case "h3_max_push_id_increase_accepted" --id native --mode self-reporting --run case_http3_core_h3_max_push_id_increase_accepted
case_test_case "h3_max_push_id_decrease_rejected" --id native --mode self-reporting --run case_http3_core_h3_max_push_id_decrease_rejected
case_test_case "h3_goaway_decrease_accepted" --id 1017 --mode self-reporting --run case_http3_core_h3_goaway_decrease_accepted
case_test_case "h3_goaway_increase_rejected" --id 1018 --mode self-reporting --run case_http3_core_h3_goaway_increase_rejected
case_test_case "h3_max_push_id_wrong_role_rejected" --id native --mode self-reporting --run case_http3_core_h3_max_push_id_wrong_role_rejected
case_test_case "h3_non_minimal_max_push_id_accepted" --id native --mode self-reporting --run case_http3_core_h3_non_minimal_max_push_id_accepted
case_test_case "h3_overlong_max_push_id_rejected" --id native --mode self-reporting --run case_http3_core_h3_overlong_max_push_id_rejected
case_test_case "h3_reserved_control_frame_accepted" --id native --mode self-reporting --run case_http3_core_h3_reserved_control_frame_accepted
case_test_case "h3_h2_reserved_control_frame_rejected" --id 1016 --mode self-reporting --run case_http3_core_h3_h2_reserved_control_frame_rejected
case_test_case "h3_cancel_push_unset_rejected" --id native --mode self-reporting --run case_http3_core_h3_cancel_push_unset_rejected
case_test_case "h3_field_section_within_limit_succeeds" --id native --mode self-reporting --run case_http3_core_h3_field_section_within_limit_succeeds
case_test_case "h3_field_section_over_limit_is_stream_error" --id native --mode self-reporting --run case_http3_core_h3_field_section_over_limit_is_stream_error
case_test_case "h3_empty_name_field_within_limit_sent" --id 1030 --mode self-reporting --run case_http3_core_h3_empty_name_field_within_limit_sent
case_test_case "h3_empty_name_field_over_limit_refused" --id 1031 --mode self-reporting --run case_http3_core_h3_empty_name_field_over_limit_refused
case_test_case "h3_lowercase_response_field_name_accepted" --id native --mode self-reporting --run case_http3_core_h3_lowercase_response_field_name_accepted
case_test_case "h3_uppercase_response_field_name_rejected" --id native --mode self-reporting --run case_http3_core_h3_uppercase_response_field_name_rejected
case_test_case "h3_pseudo_header_order_accepted" --id 1019 --mode self-reporting --run case_http3_core_h3_pseudo_header_order_accepted
case_test_case "h3_pseudo_header_after_regular_rejected" --id 1020 --mode self-reporting --run case_http3_core_h3_pseudo_header_after_regular_rejected

case_test_case "h3_custom_settings_accept" --id 1026 --mode self-reporting --run case_http3_core_custom_settings_accept
case_test_case "h3_custom_settings_reject" --id 1027 --mode self-reporting --run case_http3_core_custom_settings_reject

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
trap 'case_test_stop_server; case_test_cleanup_udp_port' EXIT

case_test_run

# Anti-amplification checks of endpoint cases, which the transport.core and
# transport.sendmmsg groups share.

# RFC 9000 Section 8.1: until a server validates the address of a client,
# it sends at most three times the bytes it received from it. Walks the
# server log $1 in order, from each datagram received and each packet sent
# by a connection until it validated the client's address, and prints the
# packets counted, those that took the connection beyond the limit, and
# those sent in a burst of sendmmsg.
case_test_amplification_walk()
{
awk '
    {
        conn = ""
        size = 0
        enc = 0
        n = split($0, f, "|")
        for (i = 1; i <= n; i++) {
            if (f[i] ~ /^conn:/) {
                conn = substr(f[i], 6)
            } else if (f[i] ~ /^size:[0-9]+$/ && size == 0) {
                size = substr(f[i], 6) + 0
            } else if (f[i] ~ /^enc_size:[0-9]+$/) {
                enc = substr(f[i], 10) + 0
            }
        }
        if (conn == "") {
            next
        }
    }
    /\|xqc_engine_packet_process\|==>\|/ {
        recv[conn] += size
        next
    }
    /\|Address Validated\|/ {
        validated[conn] = 1
        next
    }
    /\|xqc_send_ctl_on_packet_sent\|/ && !(conn in validated) {
        sent[conn] += enc
        packets++
        if (sent[conn] > 3 * recv[conn]) {
            over++
        }
        next
    }
    /\|xqc_on_packets_send_burst\|<==\|/ && !(conn in validated) {
        bursts++
    }
    END {
        printf "amplification|packets:%d|over:%d|bursts:%d|\n", packets, over, bursts
    }
' "$1"
}

# A server whose first flight, with a large certificate, is over three
# times the client's first Initial: it sends what the limit allows, the
# rest as the client's datagrams raise it, and completes the handshake.
# $1 is the name of the case, $2 an option of the server: with -b, it sends
# with sendmmsg, and each packet it sends before it validates the client
# must leave in a burst.
case_test_large_flight_amplification_limit()
{
local name="$1"
local work_dir=`pwd`
local dir="${work_dir}/large_flight_cert"
local san="DNS:test.xquic.com"
local i
local packets
local bursts

case_test_stop_server
clear_log
rm -f test_session xqc_token tp_localhost
rm -rf "$dir"
mkdir -p "$dir"
for i in $(seq 1 60); do
    san="${san},DNS:$(printf 'a%0249d' "$i")"
done
echo -e "${name} ...\c"
if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -keyout "$dir/server.key" -out "$dir/server.crt" -days 1 \
    -subj "/CN=test.xquic.com" -addext "subjectAltName=${san}" \
    > /dev/null 2>&1
then
    echo ">>>>>>>> pass:0"
    case_print_result "$name" "fail"
    echo "large certificate generation failed"
    rm -rf "$dir"
    return
fi

cd "$dir" && case_test_start_server ${SERVER_BIN} -l d -e \
    -o "${work_dir}/slog" $2 > /dev/null
cd "$work_dir"
${CLIENT_BIN} -s 1024 -l d -t 3 -E > stdlog
result=`grep ">>>>>>>> pass:1" stdlog`
aal=`grep -a "blocked by anti amplification limit" slog`
walk=`case_test_amplification_walk slog`
packets=`echo "$walk" | sed -n 's/.*|packets:\([0-9]*\)|.*/\1/p'`
bursts=`echo "$walk" | sed -n 's/.*|bursts:\([0-9]*\)|.*/\1/p'`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$result" == ">>>>>>>> pass:1" ] && [ -n "$aal" ] \
    && [[ "$walk" == *"|over:0|"* ]] && [[ "$walk" != *"|packets:0|"* ]] \
    && { [ "$2" != "-b" ] || [ "$bursts" == "$packets" ]; }; then
    echo ">>>>>>>> pass:1"
    case_print_result "$name" "pass"
else
    echo ">>>>>>>> pass:0"
    case_print_result "$name" "fail"
    echo "$result"
    echo "aal:${aal:0:200}"
    echo "$walk"
    echo "$errlog"
fi
case_test_stop_server
rm -rf "$dir"
rm -f test_session xqc_token tp_localhost
}

# Features

## Supported TLS 1.3 Cipher Suites

XQUIC supports the following TLS 1.3 cipher suites for QUIC packet protection, as specified in [RFC 9001 Section 5](https://www.rfc-editor.org/rfc/rfc9001#section-5):

| Cipher Suite | AEAD | Header Protection | Status |
|---|---|---|---|
| TLS_AES_128_GCM_SHA256 | AEAD_AES_128_GCM | AES-ECB (128-bit) | Supported |
| TLS_AES_256_GCM_SHA384 | AEAD_AES_256_GCM | AES-ECB (256-bit) | Supported |
| TLS_CHACHA20_POLY1305_SHA256 | AEAD_CHACHA20_POLY1305 | ChaCha20 | Supported |
| TLS_AES_128_CCM_SHA256 | AEAD_AES_128_CCM | — | Not Supported |
| TLS_AES_128_CCM_8_SHA256 | — | — | Not Supported |

The default cipher list is defined by the `XQC_TLS_CIPHERS` macro in `include/xquic/xquic.h`:

```
TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
```

### Why CCM is not supported

CCM-based cipher suites (`TLS_AES_128_CCM_SHA256` and `TLS_AES_128_CCM_8_SHA256`) are not supported for the following reasons:

1. **Optional per RFC 9001**: CCM support is not mandatory for QUIC implementations.
2. **Low security limits**: AEAD_AES_128_CCM has significantly lower confidentiality and integrity limits (2^21.5 ≈ 2,992,530 packets) compared to GCM (confidentiality: 2^23, integrity: 2^52) and ChaCha20-Poly1305 (confidentiality: 2^62, integrity: 2^36). This requires more frequent key updates.
3. **No header protection for CCM_8**: RFC 9001 does not define a header protection scheme for `TLS_AES_128_CCM_8_SHA256`, making it unsuitable for QUIC.

## qlog
Based on qlog ([draft-ietf-quic-qlog-main-schema](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-main-schema/), [draft-ietf-quic-qlog-quic-events](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-quic-events/) and [draft-ietf-quic-qlog-h3-events](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-h3-events/))，xquic implements quic event logging.

### Activate qlog by DXQC_ENABLE_EVENT_LOG
```shell
cd build
rm -rf * 
# add "-DXQC_ENABLE_EVENT_LOG=1"
cmake -DGCOV=on -DCMAKE_BUILD_TYPE=Debug -DXQC_ENABLE_TESTING=1 -DXQC_SUPPORT_SENDMMSG_BUILD=1 -DXQC_ENABLE_EVENT_LOG=1 -DXQC_ENABLE_BBR2=1 -DXQC_ENABLE_RENO=1 -DSSL_TYPE=${SSL_TYPE_STR} -DSSL_PATH=${SSL_PATH_STR} ..

make -j
```
### Example
Qlog defines three event importance levels, in decreasing order of importance and expected usage: core, base, extra. The level can be set by "--qlog_importance" argument：
```shell
./tests/test_server -l e -e --qlog_importance extra

./tests/test_client -s 10240 -l e -t 1 -E --qlog_importance extra
```

To disable qlog, using "--qlog_disable":
```shell
./tests/test_server -l e -e --qlog_disable

./tests/test_client -s 10240 -l e -t 1 -E --qlog_disable
```

### JSON format serialization

Use [qlog_parser.py](../scripts/qlog_parser.py) to convert XQUIC event logs
to qlog JSON. The script sets `qlog_version` to `0.4` by default, as defined in
[draft-ietf-quic-qlog-main-schema-07, Section 3](https://www.ietf.org/archive/id/draft-ietf-quic-qlog-main-schema-07.html#section-3).

The script converts a subset of events and fields in `connectivity`, `quic`,
`recovery`, and `h3`. It skips `security` and `qpack` events. See `parse_line()`
in the script for the supported events.

From the build directory, specify the client log with `--clog`, the server log
with `--slog`, or both as shown below.

```shell
python ../scripts/qlog_parser.py --clog clog --slog slog --qlog_path demo_qlog.json
```

### Export multipath qlog

The default export keeps the qlog 0.4 format. For the packet, path and frame events
in [draft-huitema-quic-qlog-multipath-00 §§3–8](https://datatracker.ietf.org/doc/html/draft-huitema-quic-qlog-multipath-00#section-3),
capture a fresh log with event logging enabled. Use Base for path changes
and Extra for individual acknowledgments and frames. From the build directory, run

```sh
python3 ../scripts/qlog_parser.py --clog clog --slog slog \
    --schema multipath-00 --qlog_path multipath.json
```

Either input can be omitted. Each endpoint and connection has a separate
trace in the qlog main-15 JSON file. Check `quic:parameters_set` for each
side's advertised `initial_max_path_id`. After negotiation, use the event's
top-level `path_id` together with the packet number and sending endpoint.
Path 0 is valid. A missing ID can indicate an earlier handshake packet,
a connection-wide update or a log without negotiation evidence.
If only one peer offers multipath, the export records that offer alone.
Ordinary connections keep their existing qlog events. The default exporter
reads the received ranges (`low` and `high`) in `packets_acked`. After
multipath negotiation, the same event also records each newly acknowledged
packet (`pkt_num`). The multipath exporter uses only these first
acknowledgments and reports the original sending path for 1-RTT packets.

The export includes path creation, abandonment and preference changes,
packet events and path-specific recovery updates. For HTTP/3 and QPACK
events, use the default format.

With Extra or Selected at Debug, inspect `quic:frames_created` and
`quic:frames_parsed`. A newly built frame may have no carrier yet. After
a successful send or receive, `data.frames` contains the recorded frames in
wire order. For example, a packet on path 0 acknowledging path 1 has
`path_id: 0` on the event and `path_id: 1` on the `path_ack` frame.
`ack_delay` is in milliseconds and `acked_ranges` contains inclusive ranges.

| Coverage | Frames and events |
| --- | --- |
| Paired endpoint logs | `path_ack` without ECN, `path_status_backup`, `path_new_connection_id` and STREAM metadata. |
| Transport fixtures | `path_status_available`, `path_abandon`, `path_retire_connection_id`, `max_path_id` and loss recovery across paths. |
| Converter fixtures only | `path_ack` with all three ECN counts, `paths_blocked` and `path_cids_blocked`. The draft-10 transport does not provide these fields. |

`quic:marked_for_retransmit` identifies the original path and the recorded
frames retained for repair. The new packet reports its actual sending path.
Probes and redundant copies do not imply loss. Frame lists cover only the
types above. Frames built before negotiation or missing from a filtered or
incomplete log can be absent. Private FROZEN has no standard mapping.
The exporter omits payload bytes and stateless reset tokens.



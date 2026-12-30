# XQUIC Architecture Map

This document is a navigation aid and boundary description. Detailed behavior
belongs in module documentation, public headers, tests, and the protocol
specifications that XQUIC implements.

See the [development gates](../development/README.md) for requirements that
apply to repository changes.

## Repository Map

- `include/xquic/`: public XQUIC and HTTP/3 API.
- `src/common/`: shared data structures, memory helpers, logging, and utilities.
  See the [multipath qlog contract](multipath-qlog.md) for event ownership and export.
- `src/transport/`: QUIC engine, connections, streams, packets, recovery, and
  transport extensions. Read callbacks can close other queued streams.
  Dispatch skips removed streams and defers newly queued work to the next pass.
- `src/tls/`: TLS integration, with backend-specific adapters under
  `src/tls/boringssl/` and `src/tls/babassl/`.
- `src/http3/`: HTTP/3 connection and stream behavior.
- `src/http3/frame/`: HTTP/3 frame encoding and parsing.
- `src/http3/qpack/`: QPACK state, encoding, and decoding.
- `src/webtransport/`: WebTransport over HTTP/3 draft-16, draft-07 and draft-02 sessions
  and streams.
- `src/congestion_control/`: congestion-control implementations.
- `tests/unittest/`: CUnit regression and unit tests.
- `tests/`, `demo/`, and `mini/`: executable test and example applications.
- `moq/` and `include/moq/`: optional Media over QUIC support, enabled with
  `XQC_ENABLE_MOQ`.
- `cmake/` and the root `CMakeLists.txt`: build graph and dependency discovery.
- `scripts/`: repository-wide build, test, interoperability, and analysis tools.

## Protocol Stack and Specifications

### HTTP/3 Stack

The logical protocol stack for HTTP/3 is:

```text
application protocol    HTTP/3, QPACK, HTTP priority
transport-security      QUIC-TLS
core transport          QUIC Transport, Recovery, QUIC DATAGRAM, Multipath
network                 UDP/IP
```

### MoQ Stack

The logical protocol stack for MoQ is:

```text
application protocol    LOC / MSF
media transport         MoQT
transport-security      QUIC-TLS
core transport          QUIC Transport, Recovery, QUIC DATAGRAM, Multipath
network                 UDP/IP
```

The [LOC/MSF minimum profile](loc-msf/spec.md) provides optional application
format codecs in `moq/loc/` and `moq/msf/`. They reuse MoQT KVP/vi64 and cJSON
without changing Session, Relay, transport, or legacy draft-05 media policy.
Public `xqc_loc_*`/`xqc_msf_*` APIs do not decode or display media.

These views describe protocol relationships, not compile-time dependency
direction. The published standards below map only to capabilities represented
in the repository; they do not imply support for every RFC produced by the
QUIC or HTTP working groups.

### Published Standards

| Protocol or capability | Governing specification | Primary implementation |
|------------------------|-------------------------|------------------------|
| QUIC invariants | [RFC 8999: Version-Independent Properties of QUIC](https://www.rfc-editor.org/rfc/rfc8999.html) | QUIC packet and version processing in `src/transport/` |
| QUIC Transport | [RFC 9000: QUIC: A UDP-Based Multiplexed and Secure Transport](https://www.rfc-editor.org/rfc/rfc9000.html) | `src/transport/` |
| Recovery | [RFC 9002: QUIC Loss Detection and Congestion Control](https://www.rfc-editor.org/rfc/rfc9002.html) | `src/transport/xqc_send_ctl.*` and `src/congestion_control/` |
| QUIC-TLS | [RFC 9001: Using TLS to Secure QUIC](https://www.rfc-editor.org/rfc/rfc9001.html) | `src/tls/` |
| HTTP/3 | [RFC 9114: HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html) | `src/http3/` and `src/http3/frame/` |
| QPACK | [RFC 9204: QPACK: Field Compression for HTTP/3](https://www.rfc-editor.org/rfc/rfc9204.html) | `src/http3/qpack/` |
| HTTP priority | [RFC 9218: Extensible Prioritization Scheme for HTTP](https://www.rfc-editor.org/rfc/rfc9218.html) | HTTP/3 request and stream priority handling in `src/http3/` |
| QUIC DATAGRAM | [RFC 9221: An Unreliable Datagram Extension to QUIC](https://www.rfc-editor.org/rfc/rfc9221.html) | `src/transport/xqc_datagram.*` |

### Work-in-Progress Standards

Internet-Drafts can change or be replaced. Version-independent Datatracker
links resolve to the current revision; a capability specification pins a
revision when a dependent protocol targets that exact version.

| Protocol or capability | Governing draft | Primary implementation |
|------------------------|-----------------|------------------------|
| Reliable Stream Reset | [Implemented draft and applicable sections](transport/reliable-stream-reset.md#scope-and-authority) | `src/transport/xqc_stream.*`, frame and recovery paths |
| QUIC receive timestamps | [Receive Timestamps `-04`, Sections 4–6.1](https://www.ietf.org/archive/id/draft-ietf-quic-receive-ts-04.html#section-4) | `src/transport/xqc_recv_timestamps_info.*`, ACK and PATH_ACK frame handling, transport parameters |
| WebTransport over HTTP/3 | [Native and compatibility draft bindings](webtransport/protocol.md#scope-and-authority) | `src/webtransport/` |
| Multipath QUIC | [Draft `-10` for the negotiated XQUIC version](https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-10) | `src/transport/xqc_multipath.*`, `src/transport/scheduler/`, and `src/transport/reinjection_control/` |
| MoQ Transport | [Draft-22 endpoint contract](moq/moqt-protocol.md) and [draft-05 media compatibility](moq/legacy-video.md#version-and-media-selection) | Optional `moq/` and `include/moq/`, enabled with `XQC_ENABLE_MOQ` |

## Dependency Direction

The intended high-level dependency direction is:

```text
applications and tests
        |
public API (include/xquic)
        |
HTTP/3 and optional application protocols
        |
QUIC transport
        |
TLS adapters, congestion control, and common utilities
```

Public headers must not depend on test or demo code. Core QUIC and HTTP/3 code
must not depend on the optional MoQ module. Backend-specific TLS behavior stays
behind the TLS integration layer.

The optional MoQT endpoint module uses `moq/moqt/`,
`include/moq/xqc_moqt.h`, and `xqc_moqt_*` symbols. Its
[protocol specification](moq/moqt-protocol.md) defines the
draft-22 contract and remaining capability gaps. Session owns transport
state; Request is embedded in its request stream. Track/Group/Subgroup share
bounded content summaries. Object is an incrementally borrowed view.
Subscription and Fetch delivery can outlive their request streams. Common
containers, buffers, and allocation are reused. The MoQT codec owns draft-22
vi64. Legacy `moq/moq_transport/` retains its draft-05 behavior. The separate
`moq/moqt_relay/` module consumes public endpoint APIs and shared MoQT codecs,
owning cross-session routes and delivery mappings without accessing private
Session state. Its public API is `include/moq/xqc_moqt_relay.h`. See the
[Relay specification](moq/moqt-relay.md).

For [Native QUIC startup](moq/moqt-protocol.md#moqt-0rtt-negotiation),
MoQT owns the opt-in policy and defers SETUP until a control stream can
open. TLS checks whether the ticket permits early data for the chosen ALPN.
QUIC owns stream credit notifications, STREAMS_BLOCKED frames, and replay
of buffered stream bytes under the current flow control limits.

Optional MoQT-over-WebTransport binds to an established WT session through a
protocol-independent private WT callback binding. Stream/datagram operations
reuse the existing WT framing and reset mapping; shared MoQT protocol state
does not duplicate them. WT and HTTP/3 retain connection-level context and
have no dependency on MoQT types. Native QUIC retains its separate ALPN path.

QUIC transport owns Reliable Stream Reset negotiation, state, and recovery.
Applications consume this capability through the public stream API.
TLS integration binds only its reset flag through the backend's native context
or ticket callbacks; see the
[ticket contract](transport/reliable-stream-reset.md#0-rtt-session-tickets).

HTTP/3 owns the generic local SETTINGS registry and receive dispatch described
in the [SETTINGS registration specification](http3/settings-registration.md).
A consuming extension owns its setting identifiers, values, and negotiation
policy. Optional WebTransport (`XQC_ENABLE_WEBTRANSPORT`, default OFF)
consumes both foundations through an HTTP/3 adapter.
It chains existing HTTP/3 callbacks and stores extension state separately
from application user data. The transport's private STOP_SENDING preparation
hook lets the adapter queue its reliable prefix before resetting a blocked
stream; transport retains reset state and recovery ownership. Neither
foundation depends on WebTransport types or setting identifiers. Disabling
WebTransport removes its adapter state and framing/reset hooks while retaining
both independent foundations.

## Protocol Invariants

- Wire behavior is governed by the applicable IETF RFC or draft.
- Normative requirements take precedence over local implementation
  convenience.
- Protocol errors must use the most specific error code required by the
  governing specification.
- Unsupported extensions must follow the specification's negotiation and
  error-handling rules.
- A protocol fix requires a regression test at the lowest layer that can
  observe the invariant reliably.

These boundaries are initially documented rather than mechanically enforced.
When the same class of violation recurs, promote the invariant into a test,
lint, or structural check.

# Multipath qlog

The [feature guide](../../docs/Features.md#export-multipath-qlog) describes
the opt-in exporter for [multipath qlog draft-00 §§3–8](https://datatracker.ietf.org/doc/html/draft-huitema-quic-qlog-multipath-00#section-3).
The default converter keeps the qlog 0.4 interface. The new mode writes
[qlog main-15](https://datatracker.ietf.org/doc/html/draft-ietf-quic-qlog-main-schema-15)
contained JSON with [QUIC events-14](https://datatracker.ietf.org/doc/html/draft-ietf-quic-qlog-quic-events-14)
and declares the versioned extension only on traces that use it.

## Ownership

- Transport supplies the endpoint, connection and affected path at the
  operation. A local advertisement requires a successful write of the
  CRYPTO data carrying the parameters. Remote values come from accepted
  handshake parameters. Restored settings and preallocated CIDs never
  establish negotiation. Preserve each advertised limit, including zero.
  A one-sided offer produces only the offering endpoint's parameter record.
- Pass optional event fields to the common qlog writer for packet and
  recovery events. The path event helper is reserved for creation,
  abandonment and preference changes, which require a valid path ID.
  Evaluate path metadata only after negotiation. Keep ordinary connections
  on the existing event set. Transport reports the accepted part of a
  burst. The qlog callback filters burst records before negotiation.
- Use `TRA_PACKETS_ACKED` for received ranges and first acknowledgments.
  The default exporter consumes `low` and `high` records, including repeats.
  The multipath exporter consumes only `pkt_num` records from the send
  controller, once per newly acknowledged packet, as specified in
  [QUIC events-14 §5.9](https://www.ietf.org/archive/id/draft-ietf-quic-qlog-quic-events-14.html#section-5.9).
- Common logging applies the existing event switch and importance filters.
  Preserve Core parameter records, Base path transitions and Extra newly
  acknowledged packets. Selected uses Info for path changes and Debug for
  packet acknowledgments and frames. Extra frame records may include the
  advertised CID and STREAM offsets and lengths. Keep application bytes,
  reset tokens, object addresses and private FROZEN out of these records.
- The converter groups by endpoint and the stable connection log prefix.
  Multiple address announcements can occur within one connection.
  Only an explicit `mp_ready` and `event_path_id` on the same record establish
  an event's path. Keep input order. Diagnose malformed event fields on
  standard error and continue processing subsequent records.

## Event boundaries

| Event | Source and scope |
| --- | --- |
| `parameters_set` | Once per initiator that advertised the parameter in this handshake. No event path. |
| `path_created` | Path 0 at handshake completion. Other IDs on successful local initiation or peer acceptance, before validation completes. |
| `path_abandoned` | First local or accepted remote decision, including an unused ID. Echoes and cleanup do not repeat it. |
| `path_status_updated` | Track each initiator independently. Log successful announcements and accepted preferences. Omit identical, stale and private states. |
| Packet events | Only known 1-RTT paths. Log successful writes, including the accepted portion of a batch. Loss and new acknowledgments use the original sent packet. |
| Recovery | Take the path from the affected send controller. For loss detection, use the controller in the timer's `user_data`. Convert RTT and timer intervals to milliseconds. Connection-wide MTU updates omit the ID. |
| `frames_created` | Successful encode on a negotiated connection. Frame path is the target. Defer the carrier until send. |
| `frames_parsed` | Successful decode, even when the preference is stale. Bind to the incoming carrier and packet number. |
| `marked_for_retransmit` | Repair after loss, on the original path. Omit truncated ACKs, probes and redundant copies. |

## Frame association

- For [§8](https://datatracker.ietf.org/doc/html/draft-huitema-quic-qlog-multipath-00#section-8)
  record ACK_MP, ABANDON, AVAILABLE, STANDBY, path CID issue and retirement,
  and the maximum path ID. Decode the quantized ACK delay once and export
  milliseconds. Require complete indexed ranges, including singleton ranges.
  Missing segments produce a diagnostic and no range list. ECN and the two
  blocked frames are converter-only until transport supplies the fields.
- Pass the carrier path and the last frame ID to the common qlog writer on
  packet send and receive. Omit the frame ID when the packet has no frame
  records or its path is unknown.
- Use a connection-local frame ID and predecessor on each packet. Reset on
  reuse. Follow the links in wire order and retain repeated frames. Fold
  STREAM appends at the same byte offset. A copy forks at its retained byte
  count, so appending to the copy cannot alter the original packet.
- Limit history to 4096 records per active connection. With an incomplete
  chain, keep independent events and the packet, report the gap and omit its
  frame list. Never join by adjacency, packet number alone or an address.
  Keep Core and Base usable without detailed records.

Run `python3 -B tests/test_qlog_multipath.py`, the CUnit suite and
`observability.qlog` for the converter, transport transitions and endpoint
logs. Include `transport.multipath` and a build with event logging disabled
when changing collection sites.

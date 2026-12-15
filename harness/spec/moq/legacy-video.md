# Legacy MoQ Video Compatibility

## Version and media selection

The [draft-22 transport](moqt-protocol.md#stable-naming-and-compatibility-boundaries)
and legacy media API use distinct ALPNs. The legacy path uses the
[draft-05 SETUP exchange](https://datatracker.ietf.org/doc/html/draft-ietf-moq-transport-05#section-3.2)
over XQUIC's `moq-quic` ALPN. A client selecting draft-22 offers `moqt-22`.
A peer offering only `moq-quic` rejects that handshake with
`no_application_protocol`. The [demo](../../../moq/demo/xqc_moq_demo_client.c)
selects draft-05 explicitly
with `-v 05` for legacy peers. A server can register both ALPNs and dispatch
on the negotiated value.

On the legacy path, the
[public media API](../../../include/moq/xqc_moq.h) sends video using
[LOC framing](../../../moq/moq_media/xqc_moq_container_loc.c).
[Catalog and track handling](../../../moq/moq_media/xqc_moq_catalog.c)
identify the advertised media tracks. The
[receive path](../../../moq/moq_media/xqc_moq_media_track.c) decodes and
de-jitters frames before delivering type, sequence, timestamp, bytes, and
length to the application. The
[`xqc_moq_video_frame_ext_t` wrapper](../../../moq/moq_media/xqc_moq_av_frame_ext.h)
carries internal Group/Object metadata through de-jittering. This tree
exposes no negotiated video extension or automatic cross-draft downgrade.

Legacy audio and video carry `timestamp_us` as eight network-order bytes
after the variable-length sequence number. Both readers use the same host
byte order as the writer. The timestamp uses all 64 bits.

## Evidence

Build with `./scripts/validate.sh build --feature moqt`. From the repository
root select the registered case names:

```bash
XQC_BUILD_DIR=build/validation bash scripts/case_test.sh --execution-plan \
  --group moqt.negotiation --case moqt_alpn_coexist --case moqt_alpn_reject
```

Use `--execute` in place of `--execution-plan` for live loopback evidence.
The [ALPN runner](../../../tests/case_test/moq/negotiation.sh) and its
[demo harness](../../../scripts/moq_scripts/moq_alpn_test.py) prove same-build
ALPN selection, exact audio and video timestamps by sequence number, and
the incompatible handshake boundary. The [cross-endian workflow](../../../.github/workflows/moq-endian.yml)
runs the demo exchange from an amd64 publisher to an s390x subscriber under
QEMU, with the optional libc byte-order aliases hidden for the LOC decoder.
The standalone [catalog](../../../moq/tests/catalog_test.c) and
[video buffering](../../../moq/tests/video_jitter_buffer_test.c) programs
exercise those components and report their output. The
[legacy example runner](../../../scripts/moq_scripts/moq_case_test.sh)
uses binaries built from the current tree.

Cross-version media acceptance requires the specific old receiver build,
a known fixture, an old-to-old control, and recorded negotiated ALPN.
Compare the old receiver's callback sequence, payload length and bytes, and
the received Group/Object identifiers when that behavior is under test.
For display claims, record actual decoded or displayed frames.
The same-build synthetic video smoke case leaves those assertions open.

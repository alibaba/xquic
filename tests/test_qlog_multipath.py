"""Exercise both qlog CLI formats without building the endpoints."""

import json
from pathlib import Path
# Exercise the repository's CLI with the current Python interpreter.
import subprocess  # nosec B404
import sys
import tempfile
import unittest


PARSER = Path(__file__).resolve().parents[1] / "scripts" / "qlog_parser.py"
QUIC = "urn:ietf:params:qlog:events:quic-14"
MP = "urn:ietf:params:qlog:events:quic#multipath-00"
PACKET = "pkt_type:SHORT_HEADER|pkt_num:37|path_id:0|size:90"


def record(tag, fields, scid="aa"):
    return f"[2026/12/16 14:46:27 192541] [{tag}] |scid:{scid}|fn|{fields}|\n"


def path(number):
    return f"mp_ready:1|event_path_id:{number}|"


def created(key, fields, prev=0, start=13):
    return record("mp_frame", f"mp_ready:1|op:created|id:{key}|prev:{prev}|"
                  f"start:{start}|frame_type:{fields}")


class MultipathExport(unittest.TestCase):
    def convert(self, client, server=None, legacy=False):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "trace.json"
            args = [sys.executable, "-B", str(PARSER), "--qlog_path", str(output)]
            for flag, data in (("clog", client), ("slog", server)):
                if data is not None:
                    source = Path(directory) / flag
                    source.write_text(data, encoding="utf-8")
                    args.extend(["--" + flag, str(source)])
            if not legacy:
                args.extend(["--schema", "multipath-00"])
            # Fixtures supply file contents only. No shell or user-supplied arguments.
            result = subprocess.run(  # nosec B603
                args, capture_output=True, text=True, check=True)
            self.errors = result.stderr
            return json.loads(output.read_text(encoding="utf-8"))

    def test_frame_chain_and_loss(self):
        stream = "stream|stream_id:4|offset:0|length:7|fin:1"
        ack = "path_ack|frame_path_id:0|ack_delay_us:0"
        packet = "pkt_type:4|pkt_num:"
        lines = (created(1, stream.replace("length:7", "length:2"))
                 + created(2, stream, prev=1)  # coalesced at the same offset
                 + created(3, ack, prev=2, start=25)
                 + record("packet_sent", path(1) + packet + "21|mp_frame_id:3")
                 + record("packet_lost", path(1) + packet + "21")
                 + record("mp_frame", path(1) + "op:copy|id:4|prev:3|cut:25|retransmit:1")
                 + record("mp_frame", path(1) + "op:copy|id:5|prev:3|cut:25|retransmit:0")
                 + created(6, "max_path_id|maximum:9", prev=4, start=25)
                 + record("packet_sent", path(0) + packet + "46|mp_frame_id:6")
                 + record("packet_sent", path(1) + packet + "47|mp_frame_id:5"))
        events = self.convert(lines)["traces"][0]["events"]
        self.assertFalse(self.errors)
        self.assertNotIn("path_id", events[0])
        original, loss, marked, _, resent, probe = events[3:]
        self.assertEqual([loss["path_id"], marked["path_id"], resent["path_id"]], [1, 1, 0])
        self.assertEqual(marked["name"], "quic:marked_for_retransmit")
        payload = {"frame_type": "stream", "stream_id": 4, "offset": 0,
                   "raw": {"length": 7}, "fin": True}
        self.assertEqual(original["data"]["frames"], [payload, events[2]["data"]["frames"][0]])
        self.assertEqual(marked["data"], {"frames": [payload]})
        self.assertEqual(probe["data"]["frames"], [payload])
        self.assertEqual(resent["data"]["frames"], [payload, {"frame_type": "max_path_id",
                                                              "maximum": 9}])
        self.assertEqual(resent["data"]["header"]["packet_number"], 46)

    def test_parsed_frames_and_missing_links(self):
        status = "frame_type:path_status_backup|frame_path_id:2|sequence_number:1"

        def parsed(key, prev):
            return record("mp_frame", path(0) + f"op:parsed|id:{key}|prev:{prev}|pkt_num:37|" + status)

        def packet(key, carrier=0):
            return record("packet_received", path(carrier) + PACKET + f"|mp_frame_id:{key}")

        lines = (parsed(1, 0) + parsed(2, 1) + packet(2) + packet(2, 1)
                 + parsed(4, 3) + packet(4)
                 + record("packet_sent", path(0) + PACKET + "|mp_frame_id:2")
                 + record("connection_closed", "") + packet(2)
                 + parsed(1, 0) + packet(1))
        first, second = self.convert(lines)["traces"]
        events = first["events"]
        self.assertEqual(events[0]["name"], "quic:frames_parsed")
        self.assertEqual(events[0]["path_id"], 0)
        self.assertEqual(events[0]["data"]["packet_numbers"], [37])
        frame = events[0]["data"]["frames"][0]
        self.assertEqual(frame["path_id"], 2)
        self.assertEqual(events[2]["data"]["frames"], [frame, frame])
        self.assertEqual(events[4]["data"]["frames"], [frame])
        for packet_event in [events[3], events[5], events[6], second["events"][0]]:
            self.assertNotIn("frames", packet_event["data"])
        self.assertEqual(second["events"][-1]["data"]["frames"], [frame])
        self.assertEqual(self.errors.count("cannot associate frames"), 4)
        self.assertIn("cannot associate frames: missing frame history", self.errors)

    def test_ack_ranges_and_ecn(self):
        ack = "path_ack|frame_path_id:1|ack_delay_us:1000"
        lines = (record("mp_frame", "op:range|id:1|index:0|low:11|high:11")
                 + record("mp_frame", "op:range|id:1|index:1|low:5|high:7")
                 + created(1, ack + "|range_count:2")
                 + created(2, ack + "|ect0:2|ect1:0|ce:0")
                 + created(3, ack + "|ect0:0|ect1:0|ce:0")
                 + created(4, ack + "|ect0:0|ce:0")
                 + created(5, ack + "|ecn:1")
                 + record("mp_frame", "op:range|id:6|index:0|low:11|high:11")
                 + created(6, ack + "|range_count:2")
                 + created(7, ack + "|padding:" + "x" * 2048)
                 + created(8, "paths_blocked|limit:0"))
        frames = [e["data"]["frames"][0] for e in self.convert(lines)["traces"][0]["events"]]
        plain = {"frame_type": "path_ack", "path_id": 1, "ack_delay": 1.0}
        self.assertEqual(frames, [
            dict(plain, acked_ranges=[[5, 7], [11]]),
            dict(plain, ect0=2, ect1=0, ce=0),
            dict(plain, ect0=0, ect1=0, ce=0),
            plain, {"frame_type": "paths_blocked", "limit": 0},
        ])
        self.assertIn("incomplete ACK ranges", self.errors)
        self.assertIn("truncated record", self.errors)
        self.assertEqual(len(self.errors.splitlines()), 4)

    def test_full_ack_and_history_limit(self):
        high = 2**62 - 1
        parts = [record("mp_frame", f"op:range|id:1|index:{i}|low:{high-i*3-1}|high:{high-i*3}")
                 for i in range(64)]
        ack = created(1, "path_ack|frame_path_id:0|range_count:64")
        packet = record("packet_sent", path(1) + PACKET + "|mp_frame_id:1")
        other = "".join(created(i, "max_path_id|maximum:0") for i in range(2, 4098))
        events = self.convert("".join(parts) + ack + packet + other + packet)["traces"][0]["events"]
        ranges = events[1]["data"]["frames"][0]["acked_ranges"]
        self.assertEqual(len(ranges), 64)
        self.assertEqual(ranges[-1], [high - 1, high])
        self.assertNotIn("frames", events[-1]["data"])
        self.assertIn("incomplete frame chain", self.errors)

    def test_path_frame_fields(self):
        limit = 2**62 - 1
        names = {0: "no_error", 10: "protocol_violation", 0x128: "crypto_error_0x128",
                 0x3e: "application_abandon_path", 0x3e75: "path_resource_limit_reached",
                 0x3e76: "path_unstable_or_poor", 0x3e77: "no_cid_available_for_path",
                 limit: "unknown"}
        fields = [f"path_abandon|frame_path_id:0|error_code:{code}" for code in names]
        fields += [
            f"path_status_available|frame_path_id:1|sequence_number:{limit}",
            "path_new_connection_id|frame_path_id:1|sequence_number:3|retire_prior_to:0|connection_id:00FF",
            "path_retire_connection_id|frame_path_id:2|sequence_number:3",
            "path_cids_blocked|frame_path_id:2|next_sequence_number:11",
            "path_status_backup|frame_path_id:4294967296|sequence_number:0",
            "path_status_frozen|frame_path_id:0|sequence_number:1",
            "path_new_connection_id|frame_path_id:0|sequence_number:1|retire_prior_to:0|connection_id:ab1",
            f"path_retire_connection_id|frame_path_id:0|sequence_number:{limit + 1}",
            "paths_blocked|limit:5", "max_path_id|maximum:4294967295",
        ]
        trace = self.convert("".join(created(i, text) for i, text in enumerate(fields, 1)))["traces"][0]
        self.assertEqual(trace["event_schemas"], [QUIC, MP])
        frames = [e["data"]["frames"][0] for e in trace["events"]]
        for frame, (code, name) in zip(frames, names.items()):
            self.assertEqual(frame["error"], name)
            self.assertEqual(frame.get("error_code"), code if name == "unknown" else None)
        self.assertEqual(frames[len(names):], [
            {"frame_type": "path_status_available", "path_id": 1, "sequence_number": limit},
            {"frame_type": "path_new_connection_id", "path_id": 1, "sequence_number": 3,
             "retire_prior_to": 0, "connection_id": "00ff", "connection_id_length": 2},
            {"frame_type": "path_retire_connection_id", "path_id": 2, "sequence_number": 3},
            {"frame_type": "path_cids_blocked", "path_id": 2, "next_sequence_number": 11},
            {"frame_type": "paths_blocked", "limit": 5},
            {"frame_type": "max_path_id", "maximum": 4294967295},
        ])
        self.assertEqual(len(self.errors.splitlines()), 4)

    def test_legacy_default(self):
        sample = record("packet_sent", PACKET) + record("packet_received", PACKET)
        legacy = self.convert(sample, legacy=True)
        self.assertEqual(legacy["qlog_version"], "0.4")
        self.assertEqual(legacy["qlog_format"], "JSON")
        event = legacy["traces"][0]["events"][0]
        self.assertEqual(event["name"], "quic:packet_sent")
        self.assertEqual(event["path"], 0)
        self.assertEqual(event["data"], {
            "header": {"packet_number": 37, "packet_type": "SHORT_HEADER"},
            "raw": {"length": 90},
        })
        enriched = record("path_created", path(0)) + sample.replace("|fn|", "|fn|" + path(0))
        enriched = created(1, "max_path_id|maximum:2") + enriched
        self.assertEqual(self.convert(enriched, legacy=True), legacy)
        base = self.convert(sample)["traces"][0]
        self.assertIn("missing negotiation evidence", self.errors)
        self.assertEqual(base["event_schemas"], [QUIC])
        self.assertTrue(all("path_id" not in e for e in base["events"]))

    def test_ack_ranges_and_new_acknowledgments(self):
        ranges = (record("packets_acked", "pkt_space:2|high:37|low:36|path_id:1")
                  + record("packets_acked", "pkt_space:2|high:37|low:37|path_id:1"))
        sample = (ranges + record("packets_acked", path(1) + "pkt_type:4|pkt_num:37")
                  + record("packets_acked", "pkt_type:0|pkt_num:4"))
        legacy = self.convert(sample, legacy=True)
        self.assertEqual(legacy, self.convert(ranges, legacy=True))
        events = legacy["traces"][0]["events"]
        self.assertEqual([e["data"]["packet_numbers"] for e in events], [[36, 37], [37]])
        self.assertTrue(all(e["path"] == 1 for e in events))

        events = self.convert(sample)["traces"][0]["events"]
        self.assertEqual(self.errors, "")
        self.assertEqual([e["name"] for e in events], ["quic:packets_acked"] * 2)
        self.assertEqual(events[0]["path_id"], 1)
        self.assertEqual(events[0]["data"]["packet_numbers"], [37])
        self.assertNotIn("path_id", events[1])
        self.assertEqual(events[1]["data"], {
            "packet_number_space": "initial", "packet_numbers": [4]})

    def test_endpoint_identity_and_interleaving(self):
        first = record("packet_sent", path(0) + PACKET)
        client = (first + record("connection_started", "local:1")
                  + record("packet_received", PACKET, "bb")
                  + record("connection_started", "remote:1")
                  + record("connection_id_updated", "new:cc")
                  + record("packet_sent", path(1) + PACKET)
                  + record("packet_received", path(0) + PACKET)
                  + record("packets_acked", path(1) + "pkt_type:4|pkt_num:37")
                  + record("packets_acked", "path_id:1|low:37|high:37")
                  + record("connection_closed", "") + first)
        result = self.convert(client, first)
        self.assertEqual(result["file_schema"], "urn:ietf:params:qlog:file:contained")
        self.assertEqual(result["serialization_format"], "application/qlog+json")
        self.assertEqual([(t["vantage_point"]["type"], t["common_fields"]["group_id"],
                           len(t["events"])) for t in result["traces"]],
                         [("server", "aa", 1), ("client", "aa", 4),
                          ("client", "bb", 1), ("client", "aa", 1)])
        trace = result["traces"][1]
        self.assertEqual(trace["event_schemas"], [QUIC, MP])
        events = trace["events"]
        self.assertEqual([e["path_id"] for e in events], [0, 1, 0, 1])
        self.assertEqual(events[-1]["name"], "quic:packets_acked")
        self.assertEqual(events[-1]["data"], {
            "packet_number_space": "application_data", "packet_numbers": [37]})
        for event in events:
            self.assertNotIn("path", event)
            self.assertNotIn("path_id", event["data"])
            self.assertNotIn("path_id", event["data"].get("header", {}))

    def test_negotiation_and_packet_types(self):
        sample = (record("parameters_restored", "initial_max_path_id:8")
                  + record("parameters_advertised", "initiator:local|initial_max_path_id:3")
                  + record("packet_sent", PACKET)
                  + record("parameters_advertised", "initiator:remote|initial_max_path_id:0"))
        for kind in ("INIT", "0RTT", "HSK", "RETRY", "VERSION_NEGOTIATION"):
            sample += record("packet_sent", path(1) + f"pkt_type:{kind}|pkt_num:3")
        sample += (record("packet_buffered", "pkt_type:4")
                   + record("packet_dropped", path(0) + "pkt_type:SHORT_HEADER")
                   + record("packet_lost", path(1) + "pkt_type:4|pkt_num:21"))
        events = self.convert(sample)["traces"][0]["events"]
        self.assertEqual(len(events), 11)
        self.assertEqual(events[0]["data"]["initial_max_path_id"], 3)
        self.assertEqual(events[2]["data"]["initial_max_path_id"], 0)
        self.assertTrue(all("path_id" not in e for e in events[:-2]))
        self.assertEqual([e["path_id"] for e in events[-2:]], [0, 1])
        self.assertNotIn("packet_number", events[-2]["data"]["header"])

    def test_recovery_and_lifecycle(self):
        sample = (record("path_created", path(0))
                  + record("path_status_updated", path(1) + "initiator:remote|new:backup")
                  + record("path_status_updated", path(1) +
                           "initiator:remote|old:backup|new:available|sequence_number:4")
                  + record("path_abandoned", path(1) + "initiator:local|error_code:0")
                  + record("rec_metrics_updated", path(1) + "srtt:1250|cwnd:9999")
                  + record("loss_timer_updated", path(1) + "event_type:set|interv:42000")
                  + record("mtu_updated", "new:1350|done:1"))
        events = self.convert(sample)["traces"][0]["events"]
        self.assertEqual(events[0]["data"], {})
        self.assertNotIn("old", events[1]["data"])
        self.assertEqual(events[2]["data"]["sequence_number"], 4)
        self.assertEqual(events[3]["data"]["error_code"], 0)
        self.assertEqual(events[4]["data"], {"smoothed_rtt": 1.25, "congestion_window": 9999})
        self.assertEqual(events[5]["data"]["delta"], 42)
        self.assertNotIn("path_id", events[6])

    def test_bad_input_is_local_to_one_event(self):
        sample = (record("packet_sent", "mp_ready:1|" + PACKET)
                  + record("packet_sent", path(1 << 32) + PACKET)
                  + record("packet_sent", path(0) + PACKET + "|pkt_num:8")
                  + record("packet_sent", "pkt_type:4|pkt_num:bad")
                  + record("path_created", "path_id:1")
                  + record("packet_sent", path(1) + PACKET).rstrip("|\n") + "\n"
                  + record("packet_sent", path(2**32 - 1) + f"pkt_type:4|pkt_num:{2**62 - 1}"))
        events = self.convert(sample)["traces"][0]["events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["path_id"], 2**32 - 1)
        self.assertEqual(events[0]["data"]["header"]["packet_number"], 2**62 - 1)
        self.assertEqual(len(self.errors.splitlines()), 6)
        self.assertIn("duplicate pkt_num", self.errors)
        self.assertIn("truncated record", self.errors)


if __name__ == "__main__":
    unittest.main()

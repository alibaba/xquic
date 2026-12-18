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


if __name__ == "__main__":
    unittest.main()

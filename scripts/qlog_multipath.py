"""Contained JSON export for draft-huitema-quic-qlog-multipath-00."""

from collections import OrderedDict
import datetime
import re
import sys


QUIC = "urn:ietf:params:qlog:events:quic-14"
MULTIPATH = "urn:ietf:params:qlog:events:quic#multipath-00"
PREFIX = re.compile(r"^\[([^]]+)\]\s*\[(\w+)\]\s*\|scid:([^|]+)\|")
PACKET_TYPES = {
    "INIT": "initial", "0RTT": "0RTT", "HSK": "handshake", "RETRY": "retry",
    "SHORT_HEADER": "1RTT", "VERSION_NEGOTIATION": "version_negotiation",
}
# Some existing callbacks write xqc_pkt_type_t as a decimal value.
PACKET_TYPES.update({
    "0": "initial", "1": "0RTT", "2": "handshake", "3": "retry",
    "4": "1RTT", "5": "version_negotiation",
})
NAMES = {
    "parameters_advertised": "parameters_set",
    "rec_parameters_set": "recovery_parameters_set",
    "rec_metrics_updated": "recovery_metrics_updated",
    "loss_timer_updated": "timer_updated",
}
PACKETS = {"packet_sent", "packet_received", "packet_lost", "packet_dropped",
           "packet_buffered", "packets_acked"}
PATHS = {"path_created", "path_abandoned", "path_status_updated"}
EVENTS = PACKETS | PATHS | set(NAMES.values()) | {"mtu_updated", "congestion_state_updated"}


def number(fields, key, bits=62):
    value = fields[key]
    if not value.isascii() or not value.isdecimal() or int(value) >= 1 << bits:
        raise ValueError(f"invalid {key}")
    return int(value)


def choice(fields, key, options):
    if fields[key] not in options:
        raise ValueError(f"invalid {key}")
    return fields[key]


def packet_data(name, fields):
    kind = PACKET_TYPES[fields["pkt_type"]]
    if name == "packets_acked":
        if kind in ("retry", "version_negotiation"):
            raise ValueError("packet has no packet number space")
        space = kind if kind in ("initial", "handshake") else "application_data"
        return kind, {"packet_number_space": space,
                      "packet_numbers": [number(fields, "pkt_num")]}

    header = {"packet_type": kind}
    # A buffered or dropped packet may not have a decoded packet number.
    if name not in ("packet_buffered", "packet_dropped") and kind not in (
            "retry", "version_negotiation"):
        header["packet_number"] = number(fields, "pkt_num")
    return kind, {"header": header}


def multipath_state_data(name, fields):
    if name == "path_created":
        return {}
    data = {"initiator": choice(fields, "initiator", ("local", "remote"))}
    if name == "parameters_set" and "initial_max_path_id" in fields:
        data["initial_max_path_id"] = number(fields, "initial_max_path_id", 32)
    elif name == "path_abandoned" and "error_code" in fields:
        data["error_code"] = number(fields, "error_code")
    elif name == "path_status_updated":
        preferences = ("available", "backup")
        data["new"] = choice(fields, "new", preferences)
        if "old" in fields:
            data["old"] = choice(fields, "old", preferences)
        if "sequence_number" in fields:
            data["sequence_number"] = number(fields, "sequence_number")
    return data


def recovery_metrics(fields):
    data = {}
    for key, target in (("cwnd", "congestion_window"),
                        ("inflight", "bytes_in_flight")):
        if key in fields:
            data[target] = number(fields, key, 64)
    for key, target in (("srtt", "smoothed_rtt"), ("latest_rtt", "latest_rtt"),
                        ("ctl_rttvar", "rtt_variance"), ("min_rtt", "min_rtt")):
        if key in fields:
            data[target] = number(fields, key, 64) / 1000
    if "pto_count" in fields:
        data["pto_count"] = number(fields, "pto_count", 16)
    return data


def state_data(name, fields):
    if name in PATHS or name == "parameters_set":
        return multipath_state_data(name, fields)
    if name == "recovery_metrics_updated":
        return recovery_metrics(fields)

    data = {}
    if name == "recovery_parameters_set":
        data["timer_granularity"] = number(fields, "timer_granularity", 16)
        if "initial_rtt" in fields:
            data["initial_rtt"] = number(fields, "initial_rtt", 64)
    elif name == "congestion_state_updated":
        data["new"] = fields["new_state"]
    elif name == "timer_updated":
        kind = choice(fields, "event_type", ("set", "expired", "cancel"))
        data["event_type"] = "cancelled" if kind == "cancel" else kind
        if kind == "set":
            data["delta"] = number(fields, "interv", 64) / 1000
    elif name == "mtu_updated":
        data["new"] = number(fields, "new", 32)
        data["done"] = choice(fields, "done", ("0", "1")) == "1"
    return data


ERRORS = dict(enumerate((
    "no_error", "internal_error", "connection_refused", "flow_control_error",
    "stream_limit_error", "stream_state_error", "final_size_error",
    "frame_encoding_error", "transport_parameter_error", "connection_id_limit_error",
    "protocol_violation", "invalid_token", "application_error", "crypto_buffer_exceeded",
    "key_update_error", "aead_limit_reached", "no_viable_path",
)))
ERRORS.update({
    0x3e: "application_abandon_path", 0x3e75: "path_resource_limit_reached",
    0x3e76: "path_unstable_or_poor", 0x3e77: "no_cid_available_for_path",
})
ECN = ("ect0", "ect1", "ce")


def frame_data(fields):
    kind = fields["frame_type"]
    frame = {"frame_type": kind}
    if kind == "stream":
        for key in ("stream_id", "offset"):
            frame[key] = number(fields, key)
        frame["raw"] = {"length": number(fields, "length")}
        frame["fin"] = choice(fields, "fin", ("0", "1")) == "1"
        return frame
    if kind in ("max_path_id", "paths_blocked"):
        key = "maximum" if kind == "max_path_id" else "limit"
        frame[key] = number(fields, key, 32)
        return frame

    frame["path_id"] = number(fields, "frame_path_id", 32)
    if kind == "path_ack":
        if "ack_delay_us" in fields:
            frame["ack_delay"] = number(fields, "ack_delay_us", 64) / 1000
        if any(key in fields for key in ECN) or fields.get("ecn") == "1":
            for key in ECN:
                frame[key] = number(fields, key)
    elif kind == "path_abandon":
        code = number(fields, "error_code")
        error = ERRORS.get(code, "unknown")
        if 0x100 <= code <= 0x1ff:
            error = f"crypto_error_{code:#x}"
        if error == "unknown":
            frame["error_code"] = code
        frame["error"] = error
    elif kind == "path_cids_blocked":
        frame["next_sequence_number"] = number(fields, "next_sequence_number")
    elif kind in ("path_status_available", "path_status_backup",
                  "path_new_connection_id", "path_retire_connection_id"):
        frame["sequence_number"] = number(fields, "sequence_number")
        if kind == "path_new_connection_id":
            frame["retire_prior_to"] = number(fields, "retire_prior_to")
            cid = fields["connection_id"]
            if not re.fullmatch(r"(?:[a-fA-F0-9]{2}){1,20}", cid):
                raise ValueError("invalid connection_id")
            frame["connection_id"] = cid.lower()
            frame["connection_id_length"] = len(cid) // 2
    else:
        raise ValueError("unsupported frame_type")
    return frame


class FrameLog:
    """Bounded per-connection history. A missing link never implies adjacency."""

    MAX_RECORDS = 4096
    MAX_RANGES = 64  # XQC_MAX_ACK_RANGE_CNT

    def __init__(self):
        """Start a connection with no frame history or pending ACK ranges."""
        self.history = OrderedDict()
        self.ranges = OrderedDict()
        self.last_id = 0

    def frames(self, tail, identity):
        frames = []
        cut = None
        while tail:
            if tail not in self.history:
                raise ValueError("incomplete frame chain")
            tail, source, start, frame = self.history[tail]
            if source != identity:
                raise ValueError("packet or direction mismatch")
            if frame is None:  # A copy after ACK removal.
                cut = start if cut is None else min(cut, start)
            elif start is None or cut is None or start < cut:
                frames.append(frame)
                # Appending to a STREAM rewrites the same byte position.
                cut = start
        return frames[::-1]

    def consume(self, fields, location):
        key = number(fields, "id", 64)
        op = choice(fields, "op", ("range", "copy", "created", "parsed"))
        if key <= self.last_id:
            self.history.pop(key, None)
            raise ValueError("reused frame id")
        if op == "range":
            if len(self.ranges) >= self.MAX_RANGES and key not in self.ranges:
                self.ranges.popitem(last=False)
            ranges = self.ranges.setdefault(key, {})
            index = number(fields, "index")
            low, high = number(fields, "low"), number(fields, "high")
            if index >= self.MAX_RANGES or low > high or index in ranges:
                self.ranges.pop(key)
                raise ValueError("invalid ACK range")
            ranges[index] = [low] if low == high else [low, high]
            return None

        self.last_id = key
        prev = number(fields, "prev", 64)
        if prev >= key or fields.get("mp_ready") != "1":
            raise ValueError("invalid frame link or negotiation")
        if len(self.history) >= self.MAX_RECORDS:
            self.history.popitem(last=False)
        if op == "copy":
            number(fields, "event_path_id", 32)
            cut = number(fields, "cut", 32)
            self.history[key] = (prev, "created", cut, None)
            if choice(fields, "retransmit", ("0", "1")) == "1":
                frames = self.frames(key, "created")
                if frames:
                    return "marked_for_retransmit", {"frames": frames}
            return None

        frame = frame_data(fields)
        if frame["frame_type"] == "path_ack" and "range_count" in fields:
            count = number(fields, "range_count")
            ranges = self.ranges.pop(key, {})
            if count and len(ranges) == count and max(ranges) == count - 1:
                frame["acked_ranges"] = sorted(ranges.values())
            else:
                print(f"{location}: incomplete ACK ranges", file=sys.stderr)
        data = {"frames": [frame]}
        if op == "parsed":
            packet = number(fields, "pkt_num")
            data["packet_numbers"] = [packet]
            identity = (number(fields, "event_path_id", 32), packet)
            start = None
        else:
            identity = "created"
            start = number(fields, "start", 32)
        self.history[key] = (prev, identity, start, frame)
        return "frames_" + op, data


def record_fields(line, start):
    if len(line.rstrip("\r\n")) > 2048 or not line.rstrip().endswith("|"):
        raise ValueError("truncated record")
    fields = {}
    for field in line[start:].strip().split("|"):
        key, sep, value = field.partition(":")
        if sep:
            if key in fields:
                raise ValueError(f"duplicate {key}")
            fields[key] = value
    return fields


def attach_packet_frames(event, fields, log, location):
    try:
        if log is None:
            raise ValueError("missing frame history")
        data = event["data"]
        identity = "created"
        if event["name"] == "quic:packet_received":
            identity = (event["path_id"], data["header"]["packet_number"])
        frames = log.frames(number(fields, "mp_frame_id", 64), identity)
        if frames:
            data["frames"] = frames
    except (KeyError, ValueError) as exc:
        print(f"{location}: cannot associate frames: {exc}", file=sys.stderr)


def event_from_line(match, line, logs, location):
    timestamp, tag, scid = match.groups()
    name = NAMES.get(tag, tag)
    if name not in EVENTS and tag != "mp_frame":
        return None
    fields = record_fields(line, match.end())
    # Received ranges can overlap. Only pkt_num identifies a first ACK.
    if tag == "packets_acked" and "pkt_num" not in fields:
        return None

    instant = datetime.datetime.strptime(timestamp, "%Y/%m/%d %H:%M:%S %f")
    eligible = name not in ("parameters_set", "mtu_updated")
    if tag == "mp_frame":
        if scid not in logs:
            logs[scid] = FrameLog()
        result = logs[scid].consume(fields, location)
        if result is None:
            return None
        name, data = result
    elif name in PACKETS:
        kind, data = packet_data(name, fields)
        eligible = kind == "1RTT"
    else:
        data = state_data(name, fields)

    event = {"time": instant.timestamp() * 1000, "name": "quic:" + name}
    # Section 6 requires explicit negotiation evidence for the event path.
    if eligible and fields.get("mp_ready") == "1":
        if "event_path_id" in fields:
            event["path_id"] = number(fields, "event_path_id", 32)
        elif name in PACKETS - {"packet_dropped", "packet_buffered"}:
            raise ValueError("missing 1RTT path")
    if name in PATHS and "path_id" not in event:
        raise ValueError("missing negotiated path")
    event["data"] = data
    if ("mp_frame_id" in fields and "path_id" in event
            and name in ("packet_sent", "packet_received")):
        attach_packet_frames(event, fields, logs.get(scid), location)
    return event


def endpoint_traces(filename, endpoint):
    traces = []
    active = {}
    logs = {}
    with open(filename, encoding="utf-8", errors="replace") as source:
        for index, line in enumerate(source, 1):
            match = PREFIX.match(line)
            if not match:
                continue
            scid = match[3]
            # A connection can have a start record for each address, after
            # recovery was initialized and even after the first packet.
            if match[2] == "connection_closed":
                active.pop(scid, None)
                logs.pop(scid, None)
                continue
            try:
                event = event_from_line(match, line, logs, f"{filename}:{index}")
            except (KeyError, ValueError, OverflowError, OSError) as exc:
                print(f"{filename}:{index}: {match[2]}: {exc}", file=sys.stderr)
                continue
            if event is None:
                continue
            if scid not in active:
                trace = {
                    "vantage_point": {"type": endpoint},
                    "common_fields": {
                        "group_id": scid, "time_format": "relative_to_epoch",
                        "reference_time": {"clock_type": "system",
                                           "epoch": "1970-01-01T00:00:00Z"},
                    },
                    "event_schemas": [QUIC],
                    "events": [],
                }
                active[scid] = trace
                traces.append(trace)
            trace = active[scid]
            if (match[2] == "mp_frame" or "path_id" in event
                    or "initial_max_path_id" in event["data"]):
                if MULTIPATH not in trace["event_schemas"]:
                    trace["event_schemas"].append(MULTIPATH)
            trace["events"].append(event)
    for trace in traces:
        if MULTIPATH in trace["event_schemas"]:
            continue
        events = trace["events"]
        if (not any(e["name"] == "quic:parameters_set" for e in events)
                and any(e["data"].get("header", {}).get("packet_type") == "1RTT"
                        for e in events)):
            print(f"{filename}: missing negotiation evidence, omitting path IDs",
                  file=sys.stderr)
    return traces


def export(clog, slog):
    result = {"file_schema": "urn:ietf:params:qlog:file:contained",
              "serialization_format": "application/qlog+json"}
    traces = []
    for filename, endpoint in ((slog, "server"), (clog, "client")):
        if filename:
            traces.extend(endpoint_traces(filename, endpoint))
    if traces:
        result["traces"] = traces
    return result

"""Contained JSON export for draft-huitema-quic-qlog-multipath-00."""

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


def event_from_line(match, line):
    timestamp, tag, _ = match.groups()
    name = NAMES.get(tag, tag)
    if name not in EVENTS:
        return None
    if not line.rstrip().endswith("|"):
        raise ValueError("truncated record")
    fields = {}
    for field in line[match.end():].strip().split("|"):
        key, sep, value = field.partition(":")
        if sep:
            if key in fields:
                raise ValueError(f"duplicate {key}")
            fields[key] = value

    # Received ranges can overlap. Only pkt_num identifies a first ACK.
    if tag == "packets_acked" and "pkt_num" not in fields:
        return None

    instant = datetime.datetime.strptime(timestamp, "%Y/%m/%d %H:%M:%S %f")
    event = {"time": instant.timestamp() * 1000, "name": "quic:" + name}
    eligible = name not in ("parameters_set", "mtu_updated")
    if name in PACKETS:
        kind, data = packet_data(name, fields)
        eligible = kind == "1RTT"
    else:
        data = state_data(name, fields)

    # Section 6 requires explicit negotiation evidence for the event path.
    if eligible and fields.get("mp_ready") == "1":
        if "event_path_id" in fields:
            event["path_id"] = number(fields, "event_path_id", 32)
        elif name in PACKETS - {"packet_dropped", "packet_buffered"}:
            raise ValueError("missing 1RTT path")
    if name in PATHS and "path_id" not in event:
        raise ValueError("missing negotiated path")
    event["data"] = data
    return event


def endpoint_traces(filename, endpoint):
    traces = []
    active = {}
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
                continue
            try:
                event = event_from_line(match, line)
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
            if "path_id" in event or "initial_max_path_id" in event["data"]:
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

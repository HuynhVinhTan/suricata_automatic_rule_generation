"""Build signed, packet-derived Hybrid telemetry for the private showcase."""

from __future__ import annotations

import argparse
import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netids import hybrid_provenance
from netids.hybrid_review import calibrate_hybrid_thresholds
from scripts.verify_attack_evidence import verify_attack_evidence


SOURCE_IP = "192.168.10.20"
TARGET_IP = "192.168.10.10"
ATTACK_PORTS = frozenset(range(18100, 18124))
WINDOW_SECONDS = 60
EVE_FLOW_CLOCK_SKEW_TOLERANCE = timedelta(milliseconds=100)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_calibration_json(path: Path) -> str:
    # Git checks out text files with platform-specific newlines on some hosts.
    # Pin the canonical LF bytes so calibration integrity is OS-independent.
    payload = Path(path).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(payload).hexdigest()


def _iso(timestamp: datetime) -> str:
    return timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def _parse_capture(path: Path) -> tuple[list[dict[str, Any]], int]:
    """Parse complete Ethernet/IPv4/TCP records without a packet library."""
    raw = Path(path).read_bytes()
    if len(raw) < 24:
        raise ValueError("PCAP global header is truncated")
    formats = {
        bytes.fromhex("d4c3b2a1"): ("<", False),
        bytes.fromhex("a1b2c3d4"): (">", False),
        bytes.fromhex("4d3cb2a1"): ("<", True),
        bytes.fromhex("a1b23c4d"): (">", True),
    }
    if raw[:4] not in formats:
        raise ValueError("unsupported PCAP magic")
    endian, nanosecond = formats[raw[:4]]
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack(
        f"{endian}HHIIII", raw[4:24]
    )
    if (major, minor) != (2, 4) or snaplen != 96 or linktype != 1:
        raise ValueError("PCAP version, snaplen, or link type is outside the capture contract")

    records: list[dict[str, Any]] = []
    position = 24
    while position < len(raw):
        if len(raw) - position < 16:
            raise ValueError("PCAP packet record header is truncated")
        seconds, fraction, captured, original = struct.unpack_from(
            f"{endian}IIII", raw, position
        )
        position += 16
        if captured != original or captured > snaplen or position + captured > len(raw):
            raise ValueError("PCAP packet record is truncated")
        frame = raw[position:position + captured]
        position += captured
        if len(frame) < 14:
            raise ValueError("Ethernet header is truncated")
        ethertype = struct.unpack_from("!H", frame, 12)[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8):
            if len(frame) < offset + 4:
                raise ValueError("VLAN header is truncated")
            ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        if ethertype != 0x0800 or len(frame) < offset + 20:
            raise ValueError("capture contains a non-IPv4 or truncated packet")
        version_ihl = frame[offset]
        ihl = (version_ihl & 0x0F) * 4
        total_length = struct.unpack_from("!H", frame, offset + 2)[0]
        fragment = struct.unpack_from("!H", frame, offset + 6)[0]
        if (
            version_ihl >> 4 != 4 or ihl < 20 or total_length < ihl
            or total_length > len(frame) - offset
            or frame[offset + 9] != 6
        ):
            raise ValueError("capture contains invalid or non-TCP IPv4 data")
        if fragment & 0x3FFF:
            raise ValueError("fragmented IPv4 packets cannot be used for Hybrid telemetry")
        source = ".".join(str(value) for value in frame[offset + 12:offset + 16])
        destination = ".".join(str(value) for value in frame[offset + 16:offset + 20])
        tcp_offset = offset + ihl
        if total_length < ihl + 20 or len(frame) < tcp_offset + 20:
            raise ValueError("TCP header is truncated")
        source_port, destination_port = struct.unpack_from("!HH", frame, tcp_offset)
        sequence, acknowledgement = struct.unpack_from("!II", frame, tcp_offset + 4)
        tcp_header_length = (frame[tcp_offset + 12] >> 4) * 4
        if tcp_header_length < 20 or total_length < ihl + tcp_header_length:
            raise ValueError("TCP data offset is invalid")
        records.append({
            "timestamp": datetime.fromtimestamp(
                seconds, timezone.utc
            ).replace(microsecond=fraction // 1000 if nanosecond else fraction),
            "src_ip": source,
            "src_port": source_port,
            "dest_ip": destination,
            "dest_port": destination_port,
            "flags": frame[tcp_offset + 13],
            "seq": sequence,
            "ack": acknowledgement,
            "payload_length": total_length - ihl - tcp_header_length,
        })
    if not records:
        raise ValueError("PCAP contains no packet records")
    return records, snaplen


def _max_window(events: list[tuple[datetime, int]], *, distinct: bool) -> int:
    events = sorted(events, key=lambda item: item[0])
    counts: dict[int, int] = {}
    first = 0
    maximum = 0
    for last, (timestamp, value) in enumerate(events):
        counts[value] = counts.get(value, 0) + 1
        while (timestamp - events[first][0]).total_seconds() > WINDOW_SECONDS:
            old = events[first][1]
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]
            first += 1
        maximum = max(maximum, len(counts) if distinct else sum(counts.values()))
    return maximum


def derive_packet_metrics(records: list[dict[str, Any]]) -> tuple[dict, list[dict]]:
    """Derive all Hybrid counters and scoped flow tuples from parsed packets."""
    syns: list[tuple[datetime, int]] = []
    resets: list[tuple[datetime, int]] = []
    flows: dict[tuple, list[dict[str, Any]]] = {}
    for packet_index, packet in enumerate(records):
        source, destination = packet["src_ip"], packet["dest_ip"]
        flags = packet["flags"]
        if source == SOURCE_IP and destination == TARGET_IP:
            key = (source, packet["src_port"], destination, packet["dest_port"])
            if flags & 0x02 and not flags & 0x10:
                if packet["dest_port"] not in ATTACK_PORTS:
                    raise ValueError("PCAP SYN destination is outside the Attack port scope")
                syns.append((packet["timestamp"], packet["dest_port"]))
                flows.setdefault(key, [])
            if key in flows:
                flows[key].append({**packet, "reverse": False, "record_index": packet_index})
        elif source == TARGET_IP and destination == SOURCE_IP:
            key = (destination, packet["dest_port"], source, packet["src_port"])
            if key in flows:
                flows[key].append({**packet, "reverse": True, "record_index": packet_index})
            if flags & 0x04 and packet["src_port"] in ATTACK_PORTS:
                resets.append((packet["timestamp"], packet["src_port"]))
        else:
            raise ValueError("PCAP contains an out-of-scope endpoint")

    if len(syns) != 24 or {port for _time, port in syns} != ATTACK_PORTS:
        raise ValueError("PCAP must contain one initial SYN for each of the 24 Attack ports")
    if len(resets) != 24:
        raise ValueError("PCAP must contain one matching inbound RST for each Attack port")

    confirmed = 0
    bidirectional_payload = 0
    for packets in flows.values():
        syn = next((p for p in packets if not p["reverse"] and p["flags"] & 0x02 and not p["flags"] & 0x10), None)
        syn_ack = next((
            p for p in packets if syn and p["reverse"]
            and p["record_index"] > syn["record_index"]
            and p["timestamp"] >= syn["timestamp"]
            and p["flags"] & 0x12 == 0x12
            and not p["flags"] & (0x01 | 0x04)
            and p["ack"] == (syn["seq"] + 1) & 0xFFFFFFFF
        ), None)
        final_ack = next((
            p for p in packets if syn and syn_ack and not p["reverse"]
            and p["record_index"] > syn_ack["record_index"]
            and p["timestamp"] >= syn_ack["timestamp"]
            and p["flags"] & 0x10 and not p["flags"] & (0x01 | 0x02 | 0x04 | 0x08)
            and p["payload_length"] == 0
            and p["seq"] == (syn["seq"] + 1) & 0xFFFFFFFF
            and p["ack"] == (syn_ack["seq"] + 1) & 0xFFFFFFFF
        ), None)
        reset_before_complete = bool(
            final_ack and any(
                p["flags"] & 0x04 and p["record_index"] < final_ack["record_index"]
                for p in packets
            )
        )
        if syn and syn_ack and final_ack and not reset_before_complete:
            confirmed += 1
            first_reset_index = min(
                (p["record_index"] for p in packets if p["flags"] & 0x04),
                default=len(records),
            )
            established_payload = [
                p for p in packets
                if p["record_index"] > final_ack["record_index"]
                and p["record_index"] < first_reset_index
                and p["timestamp"] >= final_ack["timestamp"]
                and p["payload_length"] > 0
            ]
            if (
                any(not p["reverse"] for p in established_payload)
                and any(p["reverse"] for p in established_payload)
            ):
                bidirectional_payload += 1

    metrics = {
        "initial_syn_packets": len(syns),
        "flows_with_confirmed_handshake": confirmed,
        "flows_with_bidirectional_payload": bidirectional_payload,
        "max_window_distinct_ports": _max_window(syns, distinct=True),
        "max_rst_count_per_window": _max_window(resets, distinct=False),
    }
    flow_rows = []
    for source, source_port, destination, destination_port in flows:
        flow_packets = flows[(source, source_port, destination, destination_port)]
        flow_rows.append({
            "five_tuple": {
                "src_ip": source, "src_port": source_port,
                "dest_ip": destination, "dest_port": destination_port,
                "proto": "TCP",
            },
            "first_syn": min(
                p["timestamp"] for p in flow_packets
                if not p["reverse"] and p["flags"] & 0x02 and not p["flags"] & 0x10
            ),
            "last_packet": max(p["timestamp"] for p in flow_packets),
        })
    flow_rows.sort(key=lambda row: (row["first_syn"], row["five_tuple"]["dest_port"]))
    return metrics, flow_rows


def _calibration_thresholds(config_path: Path, results_path: Path) -> dict[str, int]:
    if _sha256_calibration_json(config_path) != hybrid_provenance.SHOWCASE_DEMO_HYBRID_CALIBRATION_CONFIG_SHA256:
        raise ValueError("Hybrid calibration config SHA256 is not pinned")
    if _sha256_calibration_json(results_path) != hybrid_provenance.SHOWCASE_DEMO_HYBRID_CALIBRATION_RESULT_SHA256:
        raise ValueError("Hybrid calibration results SHA256 is not pinned")
    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    results = json.loads(Path(results_path).read_text(encoding="utf-8"))
    if (
        results.get("status") != "PASS_BOUNDED_REFERENCE_CALIBRATION"
        or results.get("method") != config.get("threshold_provenance", {}).get("method")
        or results.get("calibration_config_sha256") != hybrid_provenance.SHOWCASE_DEMO_HYBRID_CALIBRATION_CONFIG_SHA256
        or results.get("final_holdout_used") is not False
        or config.get("threshold_provenance", {}).get("final_holdout_used") is not False
    ):
        raise ValueError("Hybrid calibration provenance is incomplete or invalid")
    configured_hashes = [ref.get("sha256") for ref in config.get("references", [])]
    result_hashes = [ref.get("sha256") for ref in results.get("references", [])]
    if configured_hashes != result_hashes:
        raise ValueError("Hybrid calibration result references do not match the pinned config")
    evidence = []
    for reference in results["references"]:
        if reference.get("packet_records_complete") is not True or reference.get("snaplen_truncated") is not False or reference.get("capture_drops") != 0:
            raise ValueError("Hybrid calibration reference is incomplete")
        evidence.append({
            "capture_integrity": {"capture_complete": True},
            "initial_syn_packets": reference["initial_syn_packets"],
            "handshake_success_count": reference["handshake_success_count"],
            "unique_destination_ports": reference["max_window_distinct_ports"],
            "max_rst_count_per_window": reference["max_rst_count_per_window"],
        })
    thresholds = calibrate_hybrid_thresholds(evidence)
    if thresholds != results.get("thresholds") or thresholds != hybrid_provenance.SHOWCASE_DEMO_HYBRID_THRESHOLDS:
        raise ValueError("Hybrid thresholds do not match pinned calibration")
    return thresholds


def produce_hybrid_records(
    *, pcap_path: Path, manifest_path: Path, capture_metadata: dict,
    verification_report: dict, calibration_config_path: Path,
    calibration_results_path: Path, private_key: Ed25519PrivateKey,
) -> list[dict]:
    """Return one signed envelope per actual Attack five-tuple."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Hybrid producer private key must be Ed25519")
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    fingerprint = hybrid_provenance.public_key_sha256(public_pem)
    if fingerprint != hybrid_provenance.SHOWCASE_DEMO_HYBRID_PRODUCER_SHA256:
        raise ValueError("Hybrid producer private key does not match the pinned public key")
    if not hybrid_provenance.SHOWCASE_DEMO_HYBRID_PRODUCER_IDENTITY:
        raise ValueError("Hybrid producer identity is not pinned")
    thresholds = _calibration_thresholds(calibration_config_path, calibration_results_path)
    pcap_path, manifest_path = Path(pcap_path), Path(manifest_path)
    computed = verify_attack_evidence(
        pcap_path, manifest_path, capture_metadata_path=None,
    )
    if (
        verification_report.get("status") != "PASS"
        or verification_report.get("packet_status") != "PASS"
        or verification_report.get("capture_metadata_status") != "PASS"
        or computed.get("packet_status") != "PASS"
        or computed.get("pcap", {}).get("sha256") != verification_report.get("pcap", {}).get("sha256")
    ):
        raise ValueError("Attack PCAP verification evidence is missing or failed")
    reported_capture = verification_report.get("capture")
    if not isinstance(reported_capture, dict):
        raise ValueError("Attack verification report has no capture metadata")
    normalized_capture = {
        key: value for key, value in reported_capture.items()
        if key != "drop_statistics_status"
    }
    if normalized_capture != capture_metadata:
        raise ValueError("Attack capture metadata differs from independently verified evidence")
    digest = _sha256(pcap_path)
    if digest != verification_report["pcap"]["sha256"]:
        raise ValueError("Attack PCAP hash differs from its verification report")
    if (
        capture_metadata.get("interface") != "eth1"
        or capture_metadata.get("source_ip") != SOURCE_IP
        or capture_metadata.get("target_ip") != TARGET_IP
        or capture_metadata.get("capture_exit_status") not in (0, "0")
        or capture_metadata.get("generator_exit_status") not in (0, "0")
        or capture_metadata.get("snaplen") != 96
        or capture_metadata.get("packet_limit") != 5000
        or capture_metadata.get("duration_limit_seconds") != 120
        or capture_metadata.get("drop_statistics", {}).get("packets_dropped_by_kernel") != 0
    ):
        raise ValueError("Attack capture metadata is outside the verified contract")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("scenario") != "ATTACK" or not isinstance(manifest.get("run_id"), str):
        raise ValueError("Attack capture manifest identity is invalid")
    if verification_report.get("manifest", {}).get("run_id") != manifest["run_id"]:
        raise ValueError("Attack capture run ID differs from verification evidence")
    if capture_metadata.get("packet_count") != verification_report.get("pcap", {}).get("packet_count"):
        raise ValueError("Attack capture packet count differs from verification evidence")
    try:
        capture_start = _parse_time(capture_metadata["start_utc"])
        capture_end = _parse_time(capture_metadata["end_utc"])
        first_packet = _parse_time(verification_report["pcap"]["first_packet_utc"])
        last_packet = _parse_time(verification_report["pcap"]["last_packet_utc"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Attack capture timestamps are incomplete") from exc
    if (
        capture_end < capture_start
        or (capture_end - capture_start).total_seconds() > 120
        or capture_start > first_packet
        or last_packet > capture_end
    ):
        raise ValueError("Attack capture timestamps do not contain the verified packet range")
    packets, _snaplen = _parse_capture(pcap_path)
    metrics, flows = derive_packet_metrics(packets)
    if len(flows) != 24:
        raise ValueError("Attack PCAP does not contain exactly 24 unique flow tuples")
    payload = {
        "rst_evidence": {
            "capture_integrity": {"capture_complete": True},
            "max_rst_count_per_window": metrics["max_rst_count_per_window"],
        },
        "port_evidence": {"max_window_distinct_ports": metrics["max_window_distinct_ports"]},
        "handshake_evidence": {
            "initial_syn_packets": metrics["initial_syn_packets"],
            "flows_with_confirmed_handshake": metrics["flows_with_confirmed_handshake"],
            "flows_with_bidirectional_payload": metrics["flows_with_bidirectional_payload"],
        },
        "thresholds": thresholds,
    }
    rows = []
    for sequence, flow in enumerate(flows, 1):
        tuple_json = json.dumps(flow["five_tuple"], sort_keys=True, separators=(",", ":"))
        telemetry_id = hashlib.sha256(
            f"{manifest['run_id']}:{digest}:{tuple_json}".encode("utf-8")
        ).hexdigest()
        envelope = {
            "schema_version": "hybrid_telemetry_v1",
            "producer_identity": hybrid_provenance.SHOWCASE_DEMO_HYBRID_PRODUCER_IDENTITY,
            "capture_run_id": manifest["run_id"],
            "telemetry_event_id": telemetry_id,
            "sequence": sequence,
            "source_pcap_sha256": digest,
            "five_tuple": flow["five_tuple"],
            "timestamp_provenance": {
                "first_timestamp": _iso(capture_start), "last_timestamp": _iso(capture_end),
                "flow_first_timestamp": _iso(flow["first_syn"]),
                "flow_last_timestamp": _iso(flow["last_packet"]),
            },
            "producer_key_sha256": fingerprint,
            "payload": payload,
        }
        envelope["signature"] = base64.b64encode(
            private_key.sign(hybrid_provenance.canonical_payload(envelope))
        ).decode("ascii")
        rows.append({"five_tuple": flow["five_tuple"], "envelope": envelope})
    return rows


def attach_hybrid_to_eve(
    events: list[dict], envelope_rows: list[dict], *, expected_run_id: str,
) -> list[dict]:
    """Create a separate EVE stream with signed envelopes on exact flow tuples."""
    by_tuple: dict[tuple, dict] = {}
    for row in envelope_rows:
        if not isinstance(row, dict) or not isinstance(row.get("five_tuple"), dict) or not isinstance(row.get("envelope"), dict):
            raise ValueError("Hybrid envelope mapping is invalid")
        five = row["five_tuple"]
        key = (five.get("proto"), five.get("src_ip"), five.get("src_port"), five.get("dest_ip"), five.get("dest_port"))
        if key in by_tuple:
            raise ValueError("duplicate Hybrid five-tuple mapping")
        by_tuple[key] = row["envelope"]

    seen: set[str] = set()
    sequences: dict[str, int] = {}
    matched: dict[tuple, tuple[int, dict, dict, datetime]] = {}
    for event in events:
        if not isinstance(event, dict) or event.get("event_type") != "flow":
            continue
        key = (
            str(event.get("proto", "")).upper(), event.get("src_ip"), event.get("src_port"),
            event.get("dest_ip"), event.get("dest_port"),
        )
        if key not in by_tuple:
            continue
        if key in matched:
            raise ValueError("multiple EVE flow records match one captured tuple")
        flow_id = event.get("flow_id")
        if not (
            (type(flow_id) is int and flow_id > 0)
            or (isinstance(flow_id, str) and flow_id.isdigit() and int(flow_id) > 0)
        ):
            raise ValueError("correlated EVE flow_id is invalid")
        flow = event.get("flow")
        if not isinstance(flow, dict):
            raise ValueError("correlated EVE flow timestamps are invalid")
        try:
            event_time = _parse_time(event["timestamp"])
            flow_start = _parse_time(flow["start"])
            flow_end = _parse_time(flow["end"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("correlated EVE flow timestamps are invalid") from exc
        if event_time < flow_end:
            raise ValueError("correlated EVE timestamp precedes flow end")
        envelope = by_tuple[key]
        if envelope.get("capture_run_id") != expected_run_id:
            raise ValueError("Hybrid capture/run identity mismatch")
        expected_tuple = {
            "proto": key[0], "src_ip": key[1], "src_port": key[2],
            "dest_ip": key[3], "dest_port": key[4],
        }
        if envelope.get("five_tuple") != expected_tuple:
            raise ValueError("Hybrid envelope does not match the signed flow tuple")
        try:
            capture_start = _parse_time(envelope["timestamp_provenance"]["first_timestamp"])
            capture_end = _parse_time(envelope["timestamp_provenance"]["last_timestamp"])
            packet_first = _parse_time(envelope["timestamp_provenance"]["flow_first_timestamp"])
            packet_last = _parse_time(envelope["timestamp_provenance"]["flow_last_timestamp"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Hybrid capture timestamp provenance is invalid") from exc
        if not capture_start <= packet_first <= packet_last <= capture_end:
            raise ValueError("signed PCAP flow timestamps are outside the capture range")
        if (
            flow_start > flow_end
            or abs(flow_start - packet_first) > EVE_FLOW_CLOCK_SKEW_TOLERANCE
            or abs(flow_end - packet_last) > EVE_FLOW_CLOCK_SKEW_TOLERANCE
        ):
            raise ValueError("correlated EVE flow timestamps do not match signed PCAP flow timestamps")
        if not capture_start <= flow_end <= capture_end:
            raise ValueError("correlated EVE flow timestamps are outside the signed capture range")
        derived = deepcopy(event)
        netids = derived.get("netids")
        if netids is None:
            netids = {}
            derived["netids"] = netids
        if not isinstance(netids, dict) or "hybrid" in netids:
            raise ValueError("EVE record already has a Hybrid payload")
        netids["hybrid"] = envelope
        matched[key] = (envelope["sequence"], derived, envelope, flow_end)

    if set(matched) != set(by_tuple):
        raise ValueError("every captured flow must match exactly one EVE flow record")
    ordered = sorted(matched.values(), key=lambda item: item[0])
    for _sequence, _derived, envelope, event_time in ordered:
        hybrid_provenance.verify_envelope(
            envelope,
            expected_run_id=expected_run_id,
            event_time=event_time,
            seen_capture_ids=seen,
            last_sequences=sequences,
            trust_profile="showcase_demo",
        )
    return [row[1] for row in ordered]


def _load_private_key(path: Path) -> Ed25519PrivateKey:
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("Hybrid producer private key is unavailable")
    info = path.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("Hybrid producer private key must be owner-only mode 0600")
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700:
        raise ValueError("Hybrid producer private key directory must be owner-only mode 0700")
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Hybrid producer private key must be Ed25519")
    return key


def _write_exclusive(path: Path, records: list[dict]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(record, sort_keys=True) + "\n" for record in records).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    produce = sub.add_parser("produce")
    for name in ("pcap", "manifest", "capture-metadata", "verification", "calibration-config", "calibration-results", "private-key", "out"):
        produce.add_argument("--" + name, type=Path, required=True)
    attach = sub.add_parser("attach")
    for name in ("eve", "envelopes", "out"):
        attach.add_argument("--" + name, type=Path, required=True)
    attach.add_argument("--run-id", required=True)
    args = parser.parse_args()
    if args.command == "produce":
        metadata = json.loads(args.capture_metadata.read_text(encoding="utf-8"))
        verification = json.loads(args.verification.read_text(encoding="utf-8"))
        rows = produce_hybrid_records(
            pcap_path=args.pcap, manifest_path=args.manifest,
            capture_metadata=metadata, verification_report=verification,
            calibration_config_path=args.calibration_config,
            calibration_results_path=args.calibration_results,
            private_key=_load_private_key(args.private_key),
        )
    else:
        events = [json.loads(line) for line in args.eve.read_text(encoding="utf-8").splitlines() if line.strip()]
        rows = [json.loads(line) for line in args.envelopes.read_text(encoding="utf-8").splitlines() if line.strip()]
        rows = attach_hybrid_to_eve(events, rows, expected_run_id=args.run_id)
    _write_exclusive(args.out, rows)
    print(json.dumps({"status": "PASS", "records": len(rows), "out": str(args.out)}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"HYBRID_TELEMETRY_BLOCKED: {exc}", file=sys.stderr)
        raise SystemExit(2)

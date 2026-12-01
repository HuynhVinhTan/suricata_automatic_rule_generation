import json
import struct
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netids import hybrid_provenance
from netids.hybrid_review import evaluate_hybrid
from scripts.demo.hybrid_telemetry import _parse_capture, attach_hybrid_to_eve, derive_packet_metrics, produce_hybrid_records
from scripts.test_attack_fixtures import write_complete_attack_fixture
from scripts.verify_attack_evidence import verify_attack_evidence


def _set_trust(monkeypatch, private):
    public = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_PUBLIC_KEY_PEM", public)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_SHA256", hybrid_provenance.public_key_sha256(public))
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_IDENTITY", "test-lab-producer")
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_THRESHOLDS", {
        "min_unique_destination_ports": 4,
        "min_rst_count_per_window": 3,
        "max_handshake_failure_count": 2,
    })


def _capture_fixture(tmp_path):
    pcap, manifest_path = write_complete_attack_fixture(tmp_path / "fixture")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base = datetime.fromisoformat(manifest["started_at_utc"].replace("Z", "+00:00"))
    metadata = {
        "interface": "eth1",
        "source_ip": "192.168.10.20",
        "target_ip": "192.168.10.10",
        "start_utc": (base - timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
        "end_utc": (base + timedelta(seconds=2)).isoformat().replace("+00:00", "Z"),
        "capture_exit_status": 0,
        "generator_exit_status": 0,
        "duration_limit_seconds": 120,
        "packet_limit": 5000,
        "snaplen": 96,
        "packet_count": 48,
        "drop_statistics": {
            "packets_captured": 48,
            "packets_received_by_filter": 48,
            "packets_dropped_by_kernel": 0,
        },
    }
    metadata_path = tmp_path / "capture-metadata.json"
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    verification = verify_attack_evidence(pcap, manifest_path, capture_metadata_path=metadata_path)
    assert verification["status"] == "PASS"
    config = __import__("pathlib").Path(__file__).parents[1] / "configs" / "hybrid_normal_calibration.json"
    results = config.with_name("hybrid_normal_calibration_results.json")
    return pcap, manifest_path, manifest, metadata, verification, config, results


def _set_first_packet_fragment_field(pcap_path, fragment_field):
    raw = bytearray(pcap_path.read_bytes())
    frame_start = 24 + 16
    field_offset = frame_start + 14 + 6
    struct.pack_into("!H", raw, field_offset, fragment_field)
    pcap_path.write_bytes(raw)


def _produce(tmp_path, monkeypatch):
    private = Ed25519PrivateKey.generate()
    _set_trust(monkeypatch, private)
    pcap, manifest_path, manifest, metadata, verification, config, results = _capture_fixture(tmp_path)
    rows = produce_hybrid_records(
        pcap_path=pcap,
        manifest_path=manifest_path,
        capture_metadata=metadata,
        verification_report=verification,
        calibration_config_path=config,
        calibration_results_path=results,
        private_key=private,
    )
    return private, rows, manifest, metadata


def test_producer_derives_signed_capture_telemetry_from_verified_pcap(tmp_path, monkeypatch):
    _, rows, manifest, metadata = _produce(tmp_path, monkeypatch)

    assert len(rows) == 24
    assert [row["envelope"]["sequence"] for row in rows] == list(range(1, 25))
    assert len({row["envelope"]["telemetry_event_id"] for row in rows}) == 24
    assert {row["envelope"]["capture_run_id"] for row in rows} == {manifest["run_id"]}
    assert all(row["envelope"]["five_tuple"] == row["five_tuple"] for row in rows)
    assert {row["envelope"]["timestamp_provenance"]["first_timestamp"] for row in rows} == {metadata["start_utc"]}
    assert {row["envelope"]["timestamp_provenance"]["last_timestamp"] for row in rows} == {metadata["end_utc"]}
    payload = rows[0]["envelope"]["payload"]
    assert payload["rst_evidence"]["max_rst_count_per_window"] == 24
    assert payload["port_evidence"]["max_window_distinct_ports"] == 24
    assert payload["handshake_evidence"] == {
        "initial_syn_packets": 24,
        "flows_with_confirmed_handshake": 0,
        "flows_with_bidirectional_payload": 0,
    }
    result = evaluate_hybrid(
        ml_consensus=True,
        rst_evidence=payload["rst_evidence"],
        port_evidence=payload["port_evidence"],
        handshake_evidence=payload["handshake_evidence"],
        thresholds=payload["thresholds"],
    )
    assert result["classification"] == "reconnaissance_consistent"
    assert result["requires_manual_review"] is True
    assert result["approved"] is result["deployable"] is result["deployed"] is False


def test_producer_binds_each_envelope_to_its_exact_pcap_flow_times(tmp_path, monkeypatch):
    private = Ed25519PrivateKey.generate()
    _set_trust(monkeypatch, private)
    pcap, manifest_path, manifest, metadata, verification, config, results = _capture_fixture(tmp_path)
    rows = produce_hybrid_records(
        pcap_path=pcap, manifest_path=manifest_path, capture_metadata=metadata,
        verification_report=verification, calibration_config_path=config,
        calibration_results_path=results, private_key=private,
    )
    packets, _ = _parse_capture(pcap)

    for row in rows:
        five = row["five_tuple"]
        flow_packets = [
            packet for packet in packets
            if (packet["src_ip"], packet["src_port"], packet["dest_ip"], packet["dest_port"])
            == (five["src_ip"], five["src_port"], five["dest_ip"], five["dest_port"])
            or (packet["dest_ip"], packet["dest_port"], packet["src_ip"], packet["src_port"])
            == (five["src_ip"], five["src_port"], five["dest_ip"], five["dest_port"])
        ]
        provenance = row["envelope"]["timestamp_provenance"]
        assert provenance["flow_first_timestamp"] == min(p["timestamp"] for p in flow_packets).isoformat().replace("+00:00", "Z")
        assert provenance["flow_last_timestamp"] == max(p["timestamp"] for p in flow_packets).isoformat().replace("+00:00", "Z")


@pytest.mark.parametrize("fragment_field", [0x2000, 0x0001])
def test_hybrid_producer_rejects_fragmented_capture_before_deriving_handshakes(
    tmp_path, monkeypatch, fragment_field,
):
    private = Ed25519PrivateKey.generate()
    _set_trust(monkeypatch, private)
    pcap, manifest_path, _manifest, metadata, _verification, config, results = _capture_fixture(tmp_path)
    _set_first_packet_fragment_field(pcap, fragment_field)
    metadata_path = tmp_path / "capture-metadata.json"
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    fragmented_verification = verify_attack_evidence(
        pcap, manifest_path, capture_metadata_path=metadata_path,
    )

    with pytest.raises(ValueError):
        produce_hybrid_records(
            pcap_path=pcap,
            manifest_path=manifest_path,
            capture_metadata=metadata,
            verification_report=fragmented_verification,
            calibration_config_path=config,
            calibration_results_path=results,
            private_key=private,
        )


@pytest.mark.parametrize("fragment_field", [0x2000, 0x0001])
def test_hybrid_parser_rejects_all_ipv4_fragments(tmp_path, fragment_field):
    pcap, _manifest_path = write_complete_attack_fixture(tmp_path / "fixture")
    _set_first_packet_fragment_field(pcap, fragment_field)

    with pytest.raises(ValueError, match="fragment"):
        _parse_capture(pcap)


def test_hybrid_parser_allows_ipv4_dont_fragment_flag(tmp_path):
    pcap, _manifest_path = write_complete_attack_fixture(tmp_path / "fixture")
    _set_first_packet_fragment_field(pcap, 0x4000)

    packets, _snaplen = _parse_capture(pcap)
    metrics, _flows = derive_packet_metrics(packets)

    assert len(packets) == 48
    assert metrics["initial_syn_packets"] == 24


def test_eve_attachment_requires_exact_capture_tuple_and_valid_signature(tmp_path, monkeypatch):
    _, rows, manifest, _ = _produce(tmp_path, monkeypatch)
    events = []
    for row in rows:
        five = row["five_tuple"]
        timestamp = row["envelope"]["timestamp_provenance"]["flow_last_timestamp"]
        events.append({
            "event_type": "flow", "timestamp": timestamp,
            "src_ip": five["src_ip"], "src_port": five["src_port"],
            "dest_ip": five["dest_ip"], "dest_port": five["dest_port"],
            "proto": five["proto"], "flow_id": str(five["dest_port"]),
            "flow": {
                "start": row["envelope"]["timestamp_provenance"]["flow_first_timestamp"],
                "end": timestamp,
            },
        })

    derived = attach_hybrid_to_eve(events, rows, expected_run_id=manifest["run_id"])

    assert len(derived) == 24
    assert [event["netids"]["hybrid"]["sequence"] for event in derived] == list(range(1, 25))
    assert all(event["flow_id"] for event in derived)
    assert all(event["netids"]["hybrid"]["capture_run_id"] == manifest["run_id"] for event in derived)


def test_eve_attachment_correlates_flow_end_when_suricata_emits_event_later(tmp_path, monkeypatch):
    _, rows, manifest, _ = _produce(tmp_path, monkeypatch)
    events = []
    for row in rows:
        five = row["five_tuple"]
        provenance = row["envelope"]["timestamp_provenance"]
        start = datetime.fromisoformat(provenance["flow_first_timestamp"].replace("Z", "+00:00")) - timedelta(milliseconds=60)
        end = datetime.fromisoformat(provenance["flow_last_timestamp"].replace("Z", "+00:00")) - timedelta(milliseconds=60)
        emitted = (end + timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
        events.append({
            "event_type": "flow", "timestamp": emitted,
            "src_ip": five["src_ip"], "src_port": five["src_port"],
            "dest_ip": five["dest_ip"], "dest_port": five["dest_port"],
            "proto": five["proto"], "flow_id": str(five["dest_port"]),
            "flow": {"start": start.isoformat().replace("+00:00", "Z"), "end": end.isoformat().replace("+00:00", "Z")},
        })

    derived = attach_hybrid_to_eve(events, rows, expected_run_id=manifest["run_id"])

    assert len(derived) == 24
    assert all(
        datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        > datetime.fromisoformat(event["flow"]["end"].replace("Z", "+00:00"))
        for event in derived
    )
    assert [event["netids"]["hybrid"]["sequence"] for event in derived] == list(range(1, 25))


def test_eve_attachment_rejects_flow_clock_skew_over_100ms(tmp_path, monkeypatch):
    _, rows, manifest, _ = _produce(tmp_path, monkeypatch)
    events = []
    for row in rows:
        five = row["five_tuple"]
        provenance = row["envelope"]["timestamp_provenance"]
        start = datetime.fromisoformat(provenance["flow_first_timestamp"].replace("Z", "+00:00")) - timedelta(milliseconds=101)
        end = datetime.fromisoformat(provenance["flow_last_timestamp"].replace("Z", "+00:00")) - timedelta(milliseconds=101)
        emitted = (end + timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
        events.append({
            "event_type": "flow", "timestamp": emitted,
            "src_ip": five["src_ip"], "src_port": five["src_port"],
            "dest_ip": five["dest_ip"], "dest_port": five["dest_port"],
            "proto": five["proto"], "flow_id": str(five["dest_port"]),
            "flow": {"start": start.isoformat().replace("+00:00", "Z"), "end": end.isoformat().replace("+00:00", "Z")},
        })

    with pytest.raises(ValueError, match="do not match signed PCAP flow timestamps"):
        attach_hybrid_to_eve(events, rows, expected_run_id=manifest["run_id"])


def test_eve_attachment_rejects_flow_interval_outside_capture_range(tmp_path, monkeypatch):
    _, rows, manifest, _ = _produce(tmp_path, monkeypatch)
    row = rows[0]
    five = row["five_tuple"]
    provenance = row["envelope"]["timestamp_provenance"]
    inside = provenance["flow_first_timestamp"]
    outside = (
        datetime.fromisoformat(provenance["flow_last_timestamp"].replace("Z", "+00:00"))
        + timedelta(seconds=1)
    ).isoformat().replace("+00:00", "Z")
    events = [{
        "event_type": "flow", "timestamp": outside,
        "src_ip": five["src_ip"], "src_port": five["src_port"],
        "dest_ip": five["dest_ip"], "dest_port": five["dest_port"],
        "proto": five["proto"], "flow_id": str(five["dest_port"]),
        "flow": {"start": inside, "end": outside},
    }]

    with pytest.raises(ValueError, match="do not match signed PCAP flow timestamps"):
        attach_hybrid_to_eve(events, [row], expected_run_id=manifest["run_id"])


def test_eve_attachment_rejects_event_timestamp_before_flow_end(tmp_path, monkeypatch):
    _, rows, manifest, _ = _produce(tmp_path, monkeypatch)
    row = rows[0]
    five = row["five_tuple"]
    provenance = row["envelope"]["timestamp_provenance"]
    start = provenance["flow_first_timestamp"]
    end = provenance["flow_last_timestamp"]
    events = [{
        "event_type": "flow", "timestamp": start,
        "src_ip": five["src_ip"], "src_port": five["src_port"],
        "dest_ip": five["dest_ip"], "dest_port": five["dest_port"],
        "proto": five["proto"], "flow_id": str(five["dest_port"]),
        "flow": {"start": start, "end": end},
    }]

    with pytest.raises(ValueError, match="timestamp precedes flow end"):
        attach_hybrid_to_eve(events, [row], expected_run_id=manifest["run_id"])


def test_eve_attachment_rejects_non_numeric_flow_id(tmp_path, monkeypatch):
    _, rows, manifest, _ = _produce(tmp_path, monkeypatch)
    row = rows[0]
    five = row["five_tuple"]
    timestamp = row["envelope"]["timestamp_provenance"]["flow_first_timestamp"]
    events = [{
        "event_type": "flow", "timestamp": timestamp,
        "src_ip": five["src_ip"], "src_port": five["src_port"],
        "dest_ip": five["dest_ip"], "dest_port": five["dest_port"],
        "proto": five["proto"], "flow_id": "not-a-flow-id",
        "flow": {"start": timestamp, "end": timestamp},
    }]

    with pytest.raises(ValueError, match="flow_id is invalid"):
        attach_hybrid_to_eve(events, [row], expected_run_id=manifest["run_id"])


def test_eve_attachment_rejects_remapped_tuple_even_when_tuple_set_matches(tmp_path, monkeypatch):
    _, rows, manifest, _ = _produce(tmp_path, monkeypatch)
    rows[0]["five_tuple"], rows[1]["five_tuple"] = rows[1]["five_tuple"], rows[0]["five_tuple"]
    events = []
    for row in rows:
        five = row["five_tuple"]
        timestamp = row["envelope"]["timestamp_provenance"]["flow_last_timestamp"]
        events.append({
            "event_type": "flow", "timestamp": timestamp,
            "src_ip": five["src_ip"], "src_port": five["src_port"],
            "dest_ip": five["dest_ip"], "dest_port": five["dest_port"],
            "proto": five["proto"], "flow_id": str(five["dest_port"]),
            "flow": {
                "start": timestamp,
                "end": row["envelope"]["timestamp_provenance"]["flow_last_timestamp"],
            },
        })

    with pytest.raises(ValueError, match="does not match the signed flow tuple"):
        attach_hybrid_to_eve(events, rows, expected_run_id=manifest["run_id"])


def test_eve_attachment_verifies_sequences_independent_of_eve_arrival_order(tmp_path, monkeypatch):
    _, rows, manifest, _ = _produce(tmp_path, monkeypatch)
    events = []
    for row in reversed(rows):
        five = row["five_tuple"]
        timestamp = row["envelope"]["timestamp_provenance"]["flow_last_timestamp"]
        events.append({
            "event_type": "flow", "timestamp": timestamp,
            "src_ip": five["src_ip"], "src_port": five["src_port"],
            "dest_ip": five["dest_ip"], "dest_port": five["dest_port"],
            "proto": five["proto"], "flow_id": str(five["dest_port"]),
            "flow": {
                "start": row["envelope"]["timestamp_provenance"]["flow_first_timestamp"],
                "end": timestamp,
            },
        })

    derived = attach_hybrid_to_eve(events, rows, expected_run_id=manifest["run_id"])

    assert [event["netids"]["hybrid"]["sequence"] for event in derived] == list(range(1, 25))


def test_producer_rejects_capture_metadata_that_disagrees_with_verified_report(tmp_path, monkeypatch):
    private = Ed25519PrivateKey.generate()
    _set_trust(monkeypatch, private)
    pcap, manifest_path, _manifest, metadata, verification, config, results = _capture_fixture(tmp_path)
    metadata["packet_count"] += 1

    with pytest.raises(ValueError, match="metadata differs"):
        produce_hybrid_records(
            pcap_path=pcap,
            manifest_path=manifest_path,
            capture_metadata=metadata,
            verification_report=verification,
            calibration_config_path=config,
            calibration_results_path=results,
            private_key=private,
        )


def _handshake_packets(*, syn_ack_number, syn_ack_after_rst=False):
    base = datetime(2026, 12, 1, tzinfo=timezone.utc)
    syns = []
    resets = []
    for offset, port in enumerate(sorted(range(18100, 18124))):
        client_port = 40000 + offset
        syn_sequence = 1000 + offset
        syns.append({
            "timestamp": base, "src_ip": "192.168.10.20", "src_port": client_port,
            "dest_ip": "192.168.10.10", "dest_port": port,
            "flags": 0x02, "seq": syn_sequence, "ack": 0, "payload_length": 0,
        })
        resets.append({
            "timestamp": base + timedelta(milliseconds=10), "src_ip": "192.168.10.10", "src_port": port,
            "dest_ip": "192.168.10.20", "dest_port": client_port,
            "flags": 0x14, "seq": 0, "ack": syn_sequence + 1, "payload_length": 0,
        })
    first_syn = syns[0]
    port = first_syn["dest_port"]
    client_port = first_syn["src_port"]
    handshake = [
        {
            "timestamp": base + timedelta(milliseconds=1), "src_ip": "192.168.10.10", "src_port": port,
            "dest_ip": "192.168.10.20", "dest_port": client_port,
            "flags": 0x12, "seq": 5000, "ack": syn_ack_number, "payload_length": 0,
        },
        {
            "timestamp": base + timedelta(milliseconds=2), "src_ip": "192.168.10.20", "src_port": client_port,
            "dest_ip": "192.168.10.10", "dest_port": port,
            "flags": 0x10, "seq": first_syn["seq"] + 1, "ack": 5001, "payload_length": 0,
        },
        {
            "timestamp": base + timedelta(milliseconds=3), "src_ip": "192.168.10.20", "src_port": client_port,
            "dest_ip": "192.168.10.10", "dest_port": port,
            "flags": 0x18, "seq": first_syn["seq"] + 1, "ack": 5001, "payload_length": 10,
        },
        {
            "timestamp": base + timedelta(milliseconds=4), "src_ip": "192.168.10.10", "src_port": port,
            "dest_ip": "192.168.10.20", "dest_port": client_port,
            "flags": 0x18, "seq": 5001, "ack": first_syn["seq"] + 11, "payload_length": 10,
        },
    ]
    if syn_ack_after_rst:
        for reset in resets:
            reset["timestamp"] = base + timedelta(milliseconds=1)
        handshake[0]["timestamp"] = base + timedelta(milliseconds=1)
        packets = syns + resets + handshake
    else:
        packets = syns + handshake + resets
    return packets


def test_handshake_counts_require_ordered_tcp_sequence_acknowledgements():
    complete = _handshake_packets(syn_ack_number=1001)
    incorrect_ack = _handshake_packets(syn_ack_number=1000)
    reset_precedes_handshake = _handshake_packets(syn_ack_number=1001, syn_ack_after_rst=True)
    payload_after_reset = _handshake_packets(syn_ack_number=1001)
    rst_syn_ack = _handshake_packets(syn_ack_number=1001)
    next(packet for packet in rst_syn_ack if packet["flags"] == 0x12)["flags"] |= 0x04
    next(packet for packet in rst_syn_ack if packet["flags"] == 0x14)["flags"] = 0x10
    fin_final_ack = _handshake_packets(syn_ack_number=1001)
    next(packet for packet in fin_final_ack if packet["flags"] == 0x10)["flags"] |= 0x01
    payload_packets = [packet for packet in payload_after_reset if packet["flags"] & 0x08]
    payload_after_reset = [packet for packet in payload_after_reset if not packet["flags"] & 0x08] + payload_packets

    complete_metrics, _ = derive_packet_metrics(complete)
    incorrect_metrics, _ = derive_packet_metrics(incorrect_ack)
    reordered_metrics, _ = derive_packet_metrics(reset_precedes_handshake)
    after_reset_metrics, _ = derive_packet_metrics(payload_after_reset)
    rst_syn_ack_metrics, _ = derive_packet_metrics(rst_syn_ack)
    fin_final_ack_metrics, _ = derive_packet_metrics(fin_final_ack)

    assert complete_metrics["flows_with_confirmed_handshake"] == 1
    assert complete_metrics["flows_with_bidirectional_payload"] == 1
    assert incorrect_metrics["flows_with_confirmed_handshake"] == 0
    assert reordered_metrics["flows_with_confirmed_handshake"] == 0
    assert after_reset_metrics["flows_with_bidirectional_payload"] == 0
    assert rst_syn_ack_metrics["flows_with_confirmed_handshake"] == 0
    assert fin_final_ack_metrics["flows_with_confirmed_handshake"] == 0


def test_eve_attachment_rejects_missing_capture_flow(tmp_path, monkeypatch):
    _, rows, manifest, _ = _produce(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="exactly one EVE flow"):
        attach_hybrid_to_eve([], rows, expected_run_id=manifest["run_id"])

import json

import pytest

from netids.hybrid_provenance import load_calibration_provenance
from netids.lab_runtime import sha256


def _manifest(path, *, label="NORMAL", metadata=None):
    return {
        "schema_version": "hybrid_normal_calibration_v1",
        "feature_definition": "TCP SYN destination-port sliding diversity",
        "window_seconds": 60,
        "references": [{
            "path": "reference.pcap",
            "sha256": sha256(path),
            "ground_truth_label": label,
            "ground_truth_source": "owner_capture_log",
            "source_ipv4": "192.168.10.20",
            "destination_ipv4": "192.168.10.10",
            "capture_metadata": metadata,
        }],
        "threshold_provenance": {
            "method": "max_complete_normal_reference_plus_one",
            "final_holdout_used": False,
        },
    }


def test_calibration_provenance_requires_authentic_complete_metadata(tmp_path):
    pcap = tmp_path / "reference.pcap"
    pcap.write_bytes(b"pcap")
    manifest = tmp_path / "calibration.json"
    manifest.write_text(
        json.dumps(_manifest(pcap, metadata={
            "packet_records_complete": True,
            "snaplen_truncated": False,
            "capture_drops": False,
        })),
        encoding="utf-8",
    )

    result = load_calibration_provenance(manifest, tmp_path)
    assert result["references"][0]["ground_truth_label"] == "NORMAL"


@pytest.mark.parametrize("metadata", [None, {}, {
    "packet_records_complete": True,
    "snaplen_truncated": False,
}])
def test_unknown_capture_metadata_rejects_calibration(tmp_path, metadata):
    pcap = tmp_path / "reference.pcap"
    pcap.write_bytes(b"pcap")
    manifest = tmp_path / "calibration.json"
    manifest.write_text(
        json.dumps(_manifest(pcap, metadata=metadata)),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="capture metadata"):
        load_calibration_provenance(manifest, tmp_path)


def test_checksum_mismatch_rejects_calibration(tmp_path):
    pcap = tmp_path / "reference.pcap"
    pcap.write_bytes(b"pcap")
    manifest = tmp_path / "calibration.json"
    data = _manifest(pcap, metadata={
        "packet_records_complete": True,
        "snaplen_truncated": False,
        "capture_drops": False,
    })
    data["references"][0]["sha256"] = "0" * 64
    manifest.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="SHA256"):
        load_calibration_provenance(manifest, tmp_path)


def test_ambiguous_label_rejects_calibration(tmp_path):
    pcap = tmp_path / "reference.pcap"
    pcap.write_bytes(b"pcap")
    manifest = tmp_path / "calibration.json"
    manifest.write_text(json.dumps(_manifest(
        pcap,
        label="UNKNOWN",
        metadata={
            "packet_records_complete": True,
            "snaplen_truncated": False,
            "capture_drops": False,
        },
    )), encoding="utf-8")
    with pytest.raises(ValueError, match="ground-truth"):
        load_calibration_provenance(manifest, tmp_path)


import base64
from datetime import datetime
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from netids import hybrid_provenance


def _signed_envelope(monkeypatch, *, private=None, event_id="capture-a-event-1", sequence=1):
    private = private or Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = hybrid_provenance.public_key_sha256(public)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_PUBLIC_KEY_PEM", public)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_SHA256", fingerprint)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_IDENTITY", "producer-a")
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_THRESHOLDS", {
        "min_unique_destination_ports": 1,
        "min_rst_count_per_window": 1,
        "max_handshake_failure_count": 1,
    }, raising=False)
    value = {"schema_version": "hybrid_telemetry_v1", "producer_identity": "producer-a", "capture_run_id": "capture-a", "telemetry_event_id": event_id, "sequence": sequence, "source_pcap_sha256": "a" * 64, "five_tuple": {"proto": "TCP", "src_ip": "192.168.10.20", "src_port": 40000, "dest_ip": "192.168.10.10", "dest_port": 18100}, "timestamp_provenance": {"first_timestamp": "2026-11-13T09:00:00+00:00", "last_timestamp": "2026-11-13T11:00:00+00:00"}, "producer_key_sha256": fingerprint, "payload": {"rst_evidence": {"capture_integrity": {"capture_complete": True}, "max_rst_count_per_window": 1}, "port_evidence": {"max_window_distinct_ports": 1}, "handshake_evidence": {"initial_syn_packets": 1, "flows_with_confirmed_handshake": 0, "flows_with_bidirectional_payload": 0}, "thresholds": {"min_unique_destination_ports": 1, "min_rst_count_per_window": 1, "max_handshake_failure_count": 1}}}
    value["signature"] = base64.b64encode(private.sign(hybrid_provenance.canonical_payload(value))).decode()
    return value


def _verify_demo(envelope, **kwargs):
    return hybrid_provenance.verify_envelope(
        envelope, trust_profile="showcase_demo", **kwargs,
    )


def test_signed_hybrid_envelope_is_verified(monkeypatch):
    value = _signed_envelope(monkeypatch)
    payload = _verify_demo(value, expected_run_id="capture-a", event_time=datetime.fromisoformat("2026-11-13T10:00:00+00:00"), seen_capture_ids=set())
    assert set(payload) == {"rst_evidence", "port_evidence", "handshake_evidence", "thresholds"}


def test_lab_demo_producer_key_is_pinned_in_reviewed_source():
    assert hybrid_provenance.PINNED_HYBRID_PRODUCER_PUBLIC_KEY_PEM is None
    assert hybrid_provenance.SHOWCASE_DEMO_HYBRID_PRODUCER_PUBLIC_KEY_PEM is not None
    assert hybrid_provenance.SHOWCASE_DEMO_HYBRID_PRODUCER_SHA256 == (
        "21817a17e8cddb2e1466993b08a600124da7ee2605738493bdfe3ebbd2cbeb8c"
    )
    assert hybrid_provenance.public_key_sha256(
        hybrid_provenance.SHOWCASE_DEMO_HYBRID_PRODUCER_PUBLIC_KEY_PEM
    ) == hybrid_provenance.SHOWCASE_DEMO_HYBRID_PRODUCER_SHA256
    assert hybrid_provenance.SHOWCASE_DEMO_HYBRID_PRODUCER_IDENTITY == (
        "LAB_DEMO_ONLY_VM2_HYBRID_PRODUCER_20261201"
    )
    assert hybrid_provenance.SHOWCASE_DEMO_HYBRID_THRESHOLDS == {
        "min_unique_destination_ports": 4,
        "min_rst_count_per_window": 3,
        "max_handshake_failure_count": 2,
    }
    assert hybrid_provenance.SHOWCASE_DEMO_HYBRID_CALIBRATION_RESULT_SHA256 == (
        "16f3fdddf96ceab8e70c1fc5b4dcb62036ac7fbdee507701e5245d9dcc20a068"
    )
    assert hybrid_provenance.SHOWCASE_DEMO_HYBRID_CALIBRATION_CONFIG_SHA256 == (
        "814e17006c5cfee433477128e9d29abf7e403e28948d78a968c46c800b67e060"
    )


def test_wrong_capture_identity_is_rejected(monkeypatch):
    value = _signed_envelope(monkeypatch)
    with pytest.raises(ValueError, match="capture/run identity"):
        _verify_demo(
            value,
            expected_run_id="capture-other",
            event_time=datetime.fromisoformat("2026-11-13T10:00:00+00:00"),
            seen_capture_ids=set(),
        )


def test_hybrid_envelope_requires_exact_in_scope_five_tuple(monkeypatch):
    value = _signed_envelope(monkeypatch)
    value["five_tuple"]["dest_port"] = 80

    with pytest.raises(ValueError, match="five-tuple"):
        _verify_demo(
            value,
            expected_run_id="capture-a",
            event_time=datetime.fromisoformat("2026-11-13T10:00:00+00:00"),
            seen_capture_ids=set(),
        )


def test_event_timestamp_outside_signed_capture_range_is_rejected(monkeypatch):
    value = _signed_envelope(monkeypatch)
    with pytest.raises(ValueError, match="outside the signed capture range"):
        _verify_demo(
            value,
            expected_run_id="capture-a",
            event_time=datetime.fromisoformat("2026-11-13T08:59:59+00:00"),
            seen_capture_ids=set(),
        )


def test_signed_thresholds_must_match_pinned_calibration(monkeypatch):
    private = Ed25519PrivateKey.generate()
    value = _signed_envelope(monkeypatch, private=private)
    value["payload"]["thresholds"]["min_unique_destination_ports"] = 2
    value.pop("signature")
    value["signature"] = base64.b64encode(
        private.sign(hybrid_provenance.canonical_payload(value))
    ).decode()

    with pytest.raises(ValueError, match="pinned calibration"):
        _verify_demo(
            value,
            expected_run_id="capture-a",
            event_time=datetime.fromisoformat("2026-11-13T10:00:00+00:00"),
            seen_capture_ids=set(),
        )


@pytest.mark.parametrize("mutation", [
    lambda value: value["payload"].update(rst_evidence={"tampered": True}),
    lambda value: value.update(producer_key_sha256="b" * 64),
    lambda value: value.update(producer_identity="spoofed-producer"),
    lambda value: value.update(signature=base64.b64encode(b"bad").decode()),
    lambda value: value.update(source_pcap_sha256="b" * 64),
    lambda value: value.update(timestamp_provenance={}),
    lambda value: value.update(payload={"rst_evidence": {}}),
])
def test_modified_or_incomplete_hybrid_envelope_is_rejected(monkeypatch, mutation):
    value = _signed_envelope(monkeypatch)
    mutation(value)
    with pytest.raises(ValueError):
        _verify_demo(value, expected_run_id="capture-a", event_time=datetime.fromisoformat("2026-11-13T10:00:00+00:00"), seen_capture_ids=set())


def test_hybrid_replay_and_missing_trust_anchor_are_rejected(monkeypatch):
    value = _signed_envelope(monkeypatch)
    seen = set()
    event_time = datetime.fromisoformat("2026-11-13T10:00:00+00:00")
    _verify_demo(value, expected_run_id="capture-a", event_time=event_time, seen_capture_ids=seen)
    with pytest.raises(ValueError, match="replay"):
        _verify_demo(value, expected_run_id="capture-a", event_time=event_time, seen_capture_ids=seen)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_PUBLIC_KEY_PEM", None)
    with pytest.raises(ValueError, match="trust anchor"):
        _verify_demo(value, expected_run_id="capture-a", event_time=event_time, seen_capture_ids=set())


def test_multiple_events_from_one_capture_and_sequence_policy(monkeypatch):
    private = Ed25519PrivateKey.generate()
    first = _signed_envelope(monkeypatch, private=private, event_id="event-1", sequence=1)
    second = _signed_envelope(monkeypatch, private=private, event_id="event-2", sequence=2)
    state, sequences = set(), {}
    event_time = datetime.fromisoformat("2026-11-13T10:00:00+00:00")
    _verify_demo(first, expected_run_id="capture-a", event_time=event_time, seen_capture_ids=state, last_sequences=sequences)
    _verify_demo(second, expected_run_id="capture-a", event_time=event_time, seen_capture_ids=state, last_sequences=sequences)
    with pytest.raises(ValueError, match="replay"):
        _verify_demo(second, expected_run_id="capture-a", event_time=event_time, seen_capture_ids=state, last_sequences=sequences)
    third = _signed_envelope(monkeypatch, private=private, event_id="event-3", sequence=2)
    with pytest.raises(ValueError, match="out of order"):
        _verify_demo(third, expected_run_id="capture-a", event_time=event_time, seen_capture_ids=state, last_sequences=sequences)


@pytest.mark.parametrize("sequence", [True, False, -1, "2", 2.0, None])
def test_hybrid_sequence_requires_strict_nonnegative_integer(monkeypatch, sequence):
    value = _signed_envelope(monkeypatch, sequence=sequence)
    with pytest.raises(ValueError, match="sequence"):
        _verify_demo(
            value,
            expected_run_id="capture-a",
            event_time=datetime.fromisoformat("2026-11-13T10:00:00+00:00"),
            seen_capture_ids=set(),
        )

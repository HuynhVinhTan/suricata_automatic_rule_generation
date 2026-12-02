import base64
import hashlib
import json
import os
import sqlite3
import threading
import time
import tracemalloc
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netids.eve_worker import (
    FlowModelAdapter,
    JsonlEveReader,
    StreamingInferenceWorker,
    backup_sqlite_ledger,
    restore_sqlite_ledger,
    verify_sqlite_backup,
)
from netids import eve_worker
from netids import hybrid_provenance


def flow_event(flow_id=1, *, timestamp="2026-11-13T10:00:00+00:00"):
    return {
        "timestamp": timestamp,
        "event_type": "flow",
        "flow_id": flow_id,
        "src_ip": "192.168.10.20",
        "src_port": 40000 + (int(flow_id) % 20000),
        "dest_ip": "192.168.10.10",
        "dest_port": 18100 + (int(flow_id) % 24),
        "proto": "TCP",
        "flow": {
            "pkts_toserver": 4,
            "pkts_toclient": 3,
            "bytes_toserver": 400,
            "bytes_toclient": 300,
            "start": timestamp,
            "end": "2026-11-13T10:00:01+00:00",
        },
    }


def real_model_adapter(threshold=0.5):
    model = RandomForestClassifier(n_estimators=4, random_state=7)
    X = np.array([[1, 0, 0, 0], [1, 1, 1, 1], [0, 2, 2, 2], [0, 3, 3, 3]])
    model.fit(pd.DataFrame(X, columns=[
        "protocol_tcp", "duration_log", "packets_log", "bytes_log"
    ]), [0, 0, 1, 1])
    metadata = {
        "artifact_version": 1,
        "schema_version": "flow_features_v0.1",
        "feature_columns": [
            "protocol_tcp", "duration_log", "packets_log", "bytes_log"
        ],
        "model_sha256": "a" * 64,
        "model_name": "random_forest",
        "status": "test_only",
        "decision_threshold": threshold,
        "threshold_provenance": {"decision_threshold": threshold, "contract": "test_only"},
    }
    return FlowModelAdapter(model, metadata, allow_test_model=True)


def test_model_decision_threshold_is_validated_and_used():
    assert real_model_adapter().decision_threshold == 0.5
    assert real_model_adapter(0.9).decision_threshold == 0.9
    with pytest.raises(ValueError, match="threshold"):
        real_model_adapter(float("nan"))
    adapter = real_model_adapter()
    missing = dict(adapter.metadata)
    missing.pop("decision_threshold")
    with pytest.raises(ValueError, match="threshold"):
        FlowModelAdapter(adapter.model, missing, allow_test_model=True)
    mismatch = dict(adapter.metadata)
    mismatch["threshold_provenance"] = {"decision_threshold": 0.9}
    with pytest.raises(ValueError, match="mismatch"):
        FlowModelAdapter(adapter.model, mismatch, allow_test_model=True)


@pytest.mark.parametrize("value", [True, False, "0.5", float("nan"), float("inf")])
def test_test_only_nested_threshold_rejects_non_strict_values(value):
    adapter = real_model_adapter(0.5)
    metadata = dict(adapter.metadata)
    metadata["threshold_provenance"] = {"decision_threshold": value, "contract": "test_only"}
    with pytest.raises(ValueError, match="threshold"):
        FlowModelAdapter(adapter.model, metadata, allow_test_model=True)


@pytest.mark.parametrize("field,value", [
    ("calibration_method", ""),
    ("calibration_version", ""),
    ("calibration_manifest_sha256", "not-a-sha256"),
    ("calibration_manifest_sha256", True),
])
def test_verified_threshold_provenance_requires_nonempty_typed_fields(field, value):
    adapter = real_model_adapter(0.9)
    metadata = dict(adapter.metadata)
    metadata.update({
        "status": "verified",
        "source_dataset": "authorized-test-fixture",
        "preprocessing": "flow_features_v0.1",
        "threshold_provenance": {
            "decision_threshold": 0.9,
            "calibration_method": "isotonic",
            "calibration_version": "v1",
            "calibration_manifest_sha256": "a" * 64,
            "status": "verified",
        },
    })
    metadata["threshold_provenance"][field] = value
    with pytest.raises(ValueError, match="provenance"):
        FlowModelAdapter(adapter.model, metadata)


def test_verified_threshold_provenance_accepts_nondefault_threshold():
    adapter = real_model_adapter(0.9)
    metadata = dict(adapter.metadata)
    metadata.update({
        "status": "verified",
        "source_dataset": "authorized-test-fixture",
        "preprocessing": "flow_features_v0.1",
        "threshold_provenance": {
            "decision_threshold": 0.9,
            "calibration_method": "isotonic",
            "calibration_version": "v1",
            "calibration_manifest_sha256": "a" * 64,
            "status": "verified",
        },
    })
    assert FlowModelAdapter(adapter.model, metadata).decision_threshold == 0.9


def signed_hybrid(event, run_id, monkeypatch):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = hybrid_provenance.public_key_sha256(public)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_PUBLIC_KEY_PEM", public)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_SHA256", fingerprint)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_IDENTITY", "test-producer")
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_THRESHOLDS", {
        "min_unique_destination_ports": 13,
        "min_rst_count_per_window": 1,
        "max_handshake_failure_count": 0,
    })
    payload = {
        "rst_evidence": {"capture_integrity": {"capture_complete": True}, "max_rst_count_per_window": 24},
        "port_evidence": {"max_window_distinct_ports": 24},
        "handshake_evidence": {"initial_syn_packets": 24, "flows_with_confirmed_handshake": 0, "flows_with_bidirectional_payload": 0},
        "thresholds": {"min_unique_destination_ports": 13, "min_rst_count_per_window": 1, "max_handshake_failure_count": 0},
    }
    envelope = {
        "schema_version": "hybrid_telemetry_v1", "producer_identity": "test-producer",
        "capture_run_id": run_id, "telemetry_event_id": f"{run_id}-event-1", "sequence": 1,
        "source_pcap_sha256": "b" * 64,
        "five_tuple": {"proto": event["proto"], "src_ip": event["src_ip"], "src_port": event["src_port"], "dest_ip": event["dest_ip"], "dest_port": event["dest_port"]},
        "timestamp_provenance": {"first_timestamp": "2026-11-13T09:00:00+00:00", "last_timestamp": "2026-11-13T11:00:00+00:00"},
        "producer_key_sha256": fingerprint, "payload": payload,
    }
    envelope["signature"] = base64.b64encode(private.sign(hybrid_provenance.canonical_payload(envelope))).decode()
    event["netids"] = {"hybrid": envelope}


def test_production_model_metadata_requires_verified_provenance(tmp_path):
    model = RandomForestClassifier(n_estimators=4, random_state=7)
    X = np.array([[1, 0, 0, 0], [1, 1, 1, 1], [0, 2, 2, 2], [0, 3, 3, 3]])
    model.fit(pd.DataFrame(X, columns=["protocol_tcp", "duration_log", "packets_log", "bytes_log"]), [0, 0, 1, 1])
    metadata = {"schema_version": "flow_features_v0.1", "feature_columns": ["protocol_tcp", "duration_log", "packets_log", "bytes_log"], "model_sha256": "a" * 64}
    with pytest.raises(ValueError, match="verified production"):
        FlowModelAdapter(model, metadata)


def test_reader_keeps_partial_lines_and_deduplicates(tmp_path):
    path = tmp_path / "eve.json"
    event = flow_event()
    encoded = json.dumps(event)
    path.write_text(encoded[:40], encoding="utf-8")
    reader = JsonlEveReader(path)

    assert reader.read_available() == []
    with path.open("a", encoding="utf-8") as stream:
        stream.write(encoded[40:] + "\n" + encoded + "\n")

    records = reader.read_available()
    assert len(records) == 1
    assert records[0]["flow_id"] == 1
    reader.acknowledge(records[0])


def test_reader_recovers_from_rotation(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text(json.dumps(flow_event(1)) + "\n", encoding="utf-8")
    reader = JsonlEveReader(path)
    records = reader.read_available()
    assert [item["flow_id"] for item in records] == [1]
    reader.acknowledge(records[0])

    rotated = tmp_path / "eve.json.1"
    path.replace(rotated)
    path.write_text(json.dumps(flow_event(2)) + "\n", encoding="utf-8")
    records = reader.read_available()
    assert [item["flow_id"] for item in records] == [2]


def test_rotation_between_read_and_ack_preserves_new_inode_cursor(tmp_path):
    path = tmp_path / "eve.json"
    old_event = flow_event(101)
    new_event = flow_event(202)
    path.write_text(json.dumps(old_event) + "\n", encoding="utf-8")
    output = tmp_path / "out.jsonl"
    ledger = tmp_path / "events.sqlite3"
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output,
        ledger_path=ledger, run_id="rotation-race",
    )
    pending = worker.reader.read_available()
    assert [event["flow_id"] for event in pending] == [101]
    worker._process(pending[0])
    old_identity = worker.reader._pending[0].source_identity
    path.replace(tmp_path / "eve.json.1")
    path.write_text(json.dumps(new_event) + "\n", encoding="utf-8")
    worker._acknowledge(pending[0])

    restarted = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output,
        ledger_path=ledger, run_id="rotation-race",
    )
    assert restarted.reader.offset == 0
    result = restarted.run_once()
    assert result.processed_events == 1
    records = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 2
    assert len({record["detection_id"] for record in records}) == 2
    with sqlite3.connect(ledger) as connection:
        row = connection.execute("SELECT device, inode, committed_offset FROM source_cursor WHERE source_path = ?", (str(path),)).fetchone()
    assert row[0:2] != (str(os.stat(path).st_dev), str(old_identity[1]))
    assert row[2] == path.stat().st_size


def test_reader_rejects_malformed_json_without_stopping(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text("not-json\n" + json.dumps(flow_event(3)) + "\n", encoding="utf-8")
    reader = JsonlEveReader(path)

    records = reader.read_available()
    assert [item["flow_id"] for item in records] == [3]
    reader.acknowledge(records[0])
    assert reader.stats.malformed_lines == 1


def test_reader_discards_unterminated_oversized_line_without_retaining_memory(tmp_path):
    path = tmp_path / "eve.json"
    path.write_bytes(b"x" * 128)
    reader = JsonlEveReader(path, max_chunk_bytes=128, max_line_bytes=512)
    for _ in range(20):
        with path.open("ab") as stream:
            stream.write(b"x" * 128)
        reader.read_available()
        assert len(reader._partial) <= reader.max_line_bytes
    event = flow_event(77)
    with path.open("ab") as stream:
        stream.write(b"\n" + json.dumps(event).encode() + b"\n")
    output = tmp_path / "out.jsonl"
    worker = StreamingInferenceWorker(reader=reader, model=real_model_adapter(), output_path=output, run_id="oversized")
    result = worker.run_once()
    assert result.processed_events == 1
    assert json.loads(output.read_text(encoding="utf-8"))["provenance"]["event_sha256"]
    assert reader.stats.malformed_lines == 1


def test_hybrid_modified_payload_and_replay_are_unavailable(tmp_path, monkeypatch):
    event = flow_event(90)
    signed_hybrid(event, "replay-1", monkeypatch)
    event["netids"]["hybrid"]["payload"]["rst_evidence"]["max_rst_count_per_window"] = 999
    path = tmp_path / "eve.json"
    path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    output = tmp_path / "out.jsonl"
    worker = StreamingInferenceWorker(reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output, run_id="replay-1", hybrid_trust_profile="showcase_demo")
    worker.run_once()
    record = json.loads(output.read_text(encoding="utf-8"))
    assert record["hybrid"]["deployable"] is False


def test_worker_runs_real_flow_model_and_emits_fail_closed_hybrid(tmp_path):
    path = tmp_path / "eve.json"
    output = tmp_path / "anomalies.jsonl"
    path.write_text(json.dumps(flow_event()) + "\n", encoding="utf-8")
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path),
        model=real_model_adapter(),
        output_path=output,
        run_id="stream-test",
        window_seconds=10,
    )

    result = worker.run_once()
    assert result.processed_events == 1
    record = json.loads(output.read_text(encoding="utf-8").splitlines()[0])
    assert record["feature_schema_version"] == "flow_features_v0.1"
    assert record["provenance"]["run_id"] == "stream-test"
    assert record["hybrid"]["classification"] == "unavailable_missing_packet_telemetry"
    assert record["review_state"] == "REVIEW_ONLY"


def test_worker_keeps_order_when_ignoring_non_flow_after_empty_eve_line(tmp_path):
    path = tmp_path / "eve.json"
    flow_before = flow_event(301)
    flow_after = flow_event(302)
    stats_event = {"event_type": "stats", "timestamp": "2026-11-13T10:00:02+00:00"}
    path.write_text(
        json.dumps(flow_before) + "\n\n" + json.dumps(stats_event) + "\n"
        + json.dumps(flow_after) + "\n",
        encoding="utf-8",
    )
    output = tmp_path / "anomalies.jsonl"
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(),
        output_path=output, run_id="mixed-eve-stream",
    )

    result = worker.run_once()

    assert result.processed_events == 2
    assert result.rejected_events == 1
    records = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert [record["provenance"]["event_sha256"] for record in records] == [
        hashlib.sha256(json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        for event in (flow_before, flow_after)
    ]


def test_worker_processes_all_valid_events_with_bounded_synchronous_backpressure(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text(
        "".join(json.dumps(flow_event(i)) + "\n" for i in range(3)),
        encoding="utf-8",
    )
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path),
        model=real_model_adapter(),
        output_path=tmp_path / "out.jsonl",
        run_id="bounded",
        max_records_per_cycle=1,
    )
    results = [worker.run_once() for _ in range(3)]
    assert sum(item.processed_events for item in results) == 3
    assert sum(item.rejected_events for item in results) == 0
    assert len((tmp_path / "out.jsonl").read_text(encoding="utf-8").splitlines()) == 3


def test_reader_reads_large_file_in_bounded_chunks(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text("".join(json.dumps(flow_event(i)) + "\n" for i in range(20)), encoding="utf-8")
    reader = JsonlEveReader(path, max_chunk_bytes=128)

    batches = []
    while reader.offset < path.stat().st_size or reader._partial:
        batch = reader.read_available()
        if not batch and reader.offset >= path.stat().st_size:
            break
        if batch:
            batches.append(batch)
            for event in batch:
                reader.acknowledge(event)

    assert sum(len(batch) for batch in batches) == 20
    assert len(batches) > 1


def test_partial_line_is_counted_once_across_polls(tmp_path):
    path = tmp_path / "eve.json"
    event = json.dumps(flow_event())
    path.write_text(event[:20], encoding="utf-8")
    reader = JsonlEveReader(path)
    reader.read_available()
    reader.read_available()
    assert reader.stats.incomplete_lines == 1
    with path.open("a", encoding="utf-8") as stream:
        stream.write(event[20:] + "\n")
    assert len(reader.read_available()) == 1
    assert reader.stats.incomplete_lines == 1


def test_window_state_expires_and_is_capped(tmp_path):
    path = tmp_path / "eve.json"
    events = [flow_event(i, timestamp=f"2026-11-13T10:00:{i:02d}+00:00") for i in range(6)]
    for event in events:
        event["flow"]["end"] = event["timestamp"]
    path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(), output_path=tmp_path / "out.jsonl",
        run_id="windows", window_seconds=1, window_retention_seconds=1, max_active_windows=2,
    )
    result = worker.run_once()
    assert result.processed_events == 6
    assert result.evicted_windows >= 4
    assert worker.active_window_count <= 2


def test_worker_connects_authorized_packet_telemetry_to_hybrid_decision(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    event = flow_event()
    signed_hybrid(event, "hybrid-telemetry", monkeypatch)
    path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    output = tmp_path / "out.jsonl"
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path),
        model=real_model_adapter(),
        output_path=output,
        run_id="hybrid-telemetry",
        hybrid_trust_profile="showcase_demo",
    )

    worker.run_once()
    record = json.loads(output.read_text(encoding="utf-8").splitlines()[0])
    assert record["hybrid"]["classification"] != "unavailable_missing_packet_telemetry"


def test_worker_rejects_hybrid_envelope_remapped_to_another_eve_tuple(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    event = flow_event()
    signed_hybrid(event, "hybrid-telemetry", monkeypatch)
    event["src_ip"] = "192.0.2.10"
    path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    output = tmp_path / "out.jsonl"
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(),
        output_path=output, run_id="hybrid-telemetry",
        hybrid_trust_profile="showcase_demo",
    )

    worker.run_once()
    record = json.loads(output.read_text(encoding="utf-8").splitlines()[0])
    assert record["hybrid"]["classification"] == "unavailable_invalid_telemetry_provenance"


def test_worker_production_profile_rejects_showcase_demo_trust_anchor(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    event = flow_event()
    signed_hybrid(event, "hybrid-telemetry", monkeypatch)
    path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    output = tmp_path / "out.jsonl"
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(),
        output_path=output, run_id="hybrid-telemetry",
    )

    worker.run_once()
    record = json.loads(output.read_text(encoding="utf-8").splitlines()[0])
    assert record["hybrid"]["classification"] == "unavailable_invalid_telemetry_provenance"


def test_worker_rejects_unverified_hybrid_telemetry(tmp_path):
    event = flow_event()
    event["netids"] = {"hybrid": {
        "rst_evidence": {}, "port_evidence": {}, "handshake_evidence": {}, "thresholds": {},
    }}
    path = tmp_path / "eve.json"
    path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    output = tmp_path / "out.jsonl"
    worker = StreamingInferenceWorker(reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output, run_id="bad-hybrid")
    worker.run_once()
    record = json.loads(output.read_text(encoding="utf-8").splitlines()[0])
    assert record["hybrid"]["classification"] == "unavailable_invalid_telemetry_provenance"
    assert record["hybrid"]["deployable"] is False


def test_worker_shutdown_is_graceful(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text("", encoding="utf-8")
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path),
        model=real_model_adapter(),
        output_path=tmp_path / "out.jsonl",
        run_id="shutdown",
    )
    thread = threading.Thread(target=worker.run_forever, kwargs={"poll_interval": 0.001})
    thread.start()
    time.sleep(0.01)
    worker.request_shutdown()
    thread.join(timeout=1)
    assert not thread.is_alive()


def test_shutdown_leaves_unprocessed_records_for_restart_without_duplicates(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    path.write_text("".join(json.dumps(flow_event(i)) + "\n" for i in range(12)), encoding="utf-8")
    output = tmp_path / "out.jsonl"
    worker = StreamingInferenceWorker(reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output, run_id="restart", max_records_per_cycle=12)
    original = worker.model.infer
    def slow(event):
        time.sleep(0.01)
        return original(event)
    monkeypatch.setattr(worker.model, "infer", slow)
    thread = threading.Thread(target=worker.run_forever, kwargs={"poll_interval": 0.001})
    thread.start()
    time.sleep(0.035)
    worker.request_shutdown()
    thread.join(timeout=1)
    assert not thread.is_alive()

    restarted = StreamingInferenceWorker(reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output, run_id="restart", max_records_per_cycle=12)
    while restarted.reader.offset < path.stat().st_size:
        restarted.run_once()
    records = output.read_text(encoding="utf-8").splitlines()
    assert len(records) == 12
    assert len({json.loads(line)["detection_id"] for line in records}) == 12


def test_worker_restart_rejects_duplicate_hybrid_telemetry(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    first = flow_event(1)
    signed_hybrid(first, "capture-restart", monkeypatch)
    path.write_text(json.dumps(first) + "\n", encoding="utf-8")
    output = tmp_path / "out.jsonl"
    ledger = tmp_path / "events.sqlite3"
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output,
        ledger_path=ledger, run_id="capture-restart", hybrid_trust_profile="showcase_demo",
    )
    worker.run_once()

    duplicate = flow_event(2)
    duplicate["netids"] = json.loads(json.dumps(first["netids"]))
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(duplicate) + "\n")
    restarted = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output,
        ledger_path=ledger, run_id="capture-restart", hybrid_trust_profile="showcase_demo",
    )
    restarted.run_once()
    records = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 2
    assert records[-1]["hybrid"]["classification"] == "unavailable_invalid_telemetry_provenance"


def test_processing_time_budget_preserves_records_for_next_cycle(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    path.write_text("".join(json.dumps(flow_event(i)) + "\n" for i in range(6)), encoding="utf-8")
    worker = StreamingInferenceWorker(reader=JsonlEveReader(path), model=real_model_adapter(), output_path=tmp_path / "out.jsonl", run_id="budget", processing_time_budget_seconds=0.025)
    original = worker.model.infer
    def slow(event):
        time.sleep(0.01)
        return original(event)
    monkeypatch.setattr(worker.model, "infer", slow)
    first = worker.run_once()
    assert first.processed_events < 6
    while worker.reader.offset < path.stat().st_size:
        worker.run_once()
    assert len((tmp_path / "out.jsonl").read_text(encoding="utf-8").splitlines()) == 6


def test_sqlite_ledger_bounds_output_projection_and_memory(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text("".join(json.dumps(flow_event(i)) + "\n" for i in range(2000)), encoding="utf-8")
    output = tmp_path / "out.jsonl"
    ledger = tmp_path / "events.sqlite3"
    worker = StreamingInferenceWorker(reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output, ledger_path=ledger, output_max_records=3, run_id="retained", max_records_per_cycle=4)
    while worker.reader.offset < path.stat().st_size:
        worker.run_once()
    assert 0 < len(output.read_text(encoding="utf-8").splitlines()) <= 3
    assert worker.projection_rebuilds == 1
    assert worker.projection_writes == 2000
    assert worker.projection_rotations > 0
    with sqlite3.connect(ledger) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2000
    restarted = StreamingInferenceWorker(reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output, ledger_path=ledger, output_max_records=3, run_id="retained")
    restarted.run_once()
    assert len(output.read_text(encoding="utf-8").splitlines()) == 3


def test_hybrid_replay_index_and_signed_stress_survive_restart(tmp_path, monkeypatch):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = hybrid_provenance.public_key_sha256(public)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_PUBLIC_KEY_PEM", public)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_SHA256", fingerprint)
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_PRODUCER_IDENTITY", "stress-producer")
    monkeypatch.setattr(hybrid_provenance, "SHOWCASE_DEMO_HYBRID_THRESHOLDS", {
        "min_unique_destination_ports": 1,
        "min_rst_count_per_window": 1,
        "max_handshake_failure_count": 1,
    })

    def make_event(flow_id, telemetry_event_id, sequence):
        event = flow_event(flow_id)
        envelope = {
            "schema_version": "hybrid_telemetry_v1", "producer_identity": "stress-producer",
            "capture_run_id": "stress-capture", "telemetry_event_id": telemetry_event_id,
            "sequence": sequence, "source_pcap_sha256": "c" * 64,
            "five_tuple": {"proto": event["proto"], "src_ip": event["src_ip"], "src_port": event["src_port"], "dest_ip": event["dest_ip"], "dest_port": event["dest_port"]},
            "timestamp_provenance": {"first_timestamp": "2026-11-13T09:00:00+00:00", "last_timestamp": "2026-11-13T11:00:00+00:00"},
            "producer_key_sha256": fingerprint,
            "payload": {
                "rst_evidence": {"capture_integrity": {"capture_complete": True}, "max_rst_count_per_window": 1},
                "port_evidence": {"max_window_distinct_ports": 1},
                "handshake_evidence": {"initial_syn_packets": 1, "flows_with_confirmed_handshake": 0, "flows_with_bidirectional_payload": 0},
                "thresholds": {"min_unique_destination_ports": 1, "min_rst_count_per_window": 1, "max_handshake_failure_count": 1},
            },
        }
        envelope["signature"] = base64.b64encode(private.sign(hybrid_provenance.canonical_payload(envelope))).decode()
        event["netids"] = {"hybrid": envelope}
        return event

    count = 256
    path = tmp_path / "eve.json"
    path.write_text("".join(json.dumps(make_event(i, f"stress-{i}", i)) + "\n" for i in range(1, count + 1)), encoding="utf-8")
    output = tmp_path / "out.jsonl"
    ledger = tmp_path / "events.sqlite3"
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output,
        ledger_path=ledger, run_id="stress-capture", max_records_per_cycle=count,
        hybrid_trust_profile="showcase_demo",
    )
    tracemalloc.start()
    started = time.perf_counter()
    result = worker.run_once()
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert result.processed_events == count
    assert len(worker.reader._pending) <= worker.max_records_per_cycle
    assert worker.ledger_query_count > count
    assert path.stat().st_size > 0 and ledger.stat().st_size > 0 and peak_bytes < 64 * 1024 * 1024
    assert time.perf_counter() - started < 30
    with sqlite3.connect(ledger) as connection:
        assert connection.execute("SELECT COUNT(*) FROM hybrid_replay").fetchone()[0] == count
        plan = connection.execute("EXPLAIN QUERY PLAN SELECT MAX(sequence) FROM hybrid_replay WHERE capture_run_id = ?", ("stress-capture",)).fetchall()
        assert any("idx_hybrid_replay_capture_sequence" in row[-1] for row in plan)

    duplicate = make_event(10_001, "stress-1", count + 1)
    old = make_event(10_002, "stress-old", 1)
    next_event = make_event(10_003, "stress-next", count + 1)
    with path.open("a", encoding="utf-8") as stream:
        stream.write("".join(json.dumps(event) + "\n" for event in (duplicate, old, next_event)))
    restarted = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(), output_path=output,
        ledger_path=ledger, run_id="stress-capture", max_records_per_cycle=3,
        hybrid_trust_profile="showcase_demo",
    )
    follow_up = restarted.run_once()
    assert follow_up.processed_events == 3
    records = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert sum(record["hybrid"]["classification"] == "unavailable_invalid_telemetry_provenance" for record in records[-3:]) == 2
    assert records[-1]["hybrid"]["telemetry_event_id"] == "stress-next"


def test_ledger_preflight_requires_free_space_before_startup(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    path.write_text(json.dumps(flow_event()) + "\n", encoding="utf-8")
    monkeypatch.setattr(
        "netids.eve_worker.shutil.disk_usage",
        lambda _: type("Usage", (), {"free": 99})(),
    )
    with pytest.raises(OSError, match="ledger free-space preflight"):
        StreamingInferenceWorker(
            reader=JsonlEveReader(path),
            model=real_model_adapter(),
            output_path=tmp_path / "out.jsonl",
            ledger_path=tmp_path / "ledger.sqlite3",
            run_id="space-preflight",
            min_free_space_bytes=100,
            alert_free_space_bytes=200,
        )


def test_ledger_low_space_stops_before_processing_next_cycle(tmp_path, monkeypatch):
    path = tmp_path / "eve.json"
    path.write_text("".join(json.dumps(flow_event(i)) + "\n" for i in range(2)), encoding="utf-8")
    usage = {"free": 10_000_000}
    monkeypatch.setattr("netids.eve_worker.shutil.disk_usage", lambda _: type("Usage", (), usage)())
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path),
        model=real_model_adapter(),
        output_path=tmp_path / "out.jsonl",
        ledger_path=tmp_path / "ledger.sqlite3",
        run_id="space-stop",
        min_free_space_bytes=100,
        alert_free_space_bytes=200,
    )
    assert worker.run_once().processed_events == 2
    usage["free"] = 99
    result = worker.run_once()
    assert result.processed_events == 0
    assert result.stopped_for_low_space is True
    assert worker.low_space_alerts == 1


def test_sqlite_backup_is_hash_verified_and_restores_authoritative_rows(tmp_path):
    source = tmp_path / "ledger.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    restored = tmp_path / "restored.sqlite3"
    path = tmp_path / "eve.json"
    path.write_text(json.dumps(flow_event()) + "\n", encoding="utf-8")
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(),
        output_path=tmp_path / "out.jsonl", ledger_path=source, run_id="backup",
    )
    assert worker.run_once().processed_events == 1
    evidence = backup_sqlite_ledger(source, backup)
    assert evidence["backup_sha256"] == verify_sqlite_backup(backup, evidence["backup_sha256"])
    connection = sqlite3.connect(source)
    try:
        connection.execute("DELETE FROM events")
        connection.commit()
    finally:
        connection.close()
    restore_sqlite_ledger(backup, restored, expected_backup_sha256=evidence["backup_sha256"])
    with sqlite3.connect(restored) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_restore_new_destination_preserves_event_and_hybrid_replay_ledgers(tmp_path, monkeypatch):
    source = tmp_path / "source.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    destination = tmp_path / "recovered" / "ledger.sqlite3"
    path = tmp_path / "eve.json"
    event = flow_event()
    signed_hybrid(event, "restore-run", monkeypatch)
    path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(),
        output_path=tmp_path / "out.jsonl", ledger_path=source, run_id="restore-run",
        hybrid_trust_profile="showcase_demo",
    )
    assert worker.run_once().processed_events == 1
    evidence = backup_sqlite_ledger(source, backup)
    restore_sqlite_ledger(backup, destination, expected_backup_sha256=evidence["backup_sha256"])
    with sqlite3.connect(destination) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM hybrid_replay").fetchone()[0] == 1
        assert {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")} >= {
            "events", "hybrid_replay", "source_cursor"
        }


def test_restore_refuses_existing_destination_without_modifying_it(tmp_path):
    backup = tmp_path / "backup.sqlite3"
    destination = tmp_path / "ledger.sqlite3"
    destination.write_bytes(b"authoritative")
    backup.write_bytes(b"not-a-database")
    with pytest.raises(FileExistsError, match="destination ledger already exists"):
        restore_sqlite_ledger(backup, destination, expected_backup_sha256="0" * 64)
    assert destination.read_bytes() == b"authoritative"


def test_restore_rejects_wrong_expected_backup_hash(tmp_path):
    source = tmp_path / "source.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    destination = tmp_path / "recovered.sqlite3"
    path = tmp_path / "eve.json"
    path.write_text(json.dumps(flow_event()) + "\n", encoding="utf-8")
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(),
        output_path=tmp_path / "out.jsonl", ledger_path=source, run_id="wrong-hash",
    )
    worker.run_once()
    backup_sqlite_ledger(source, backup)
    with pytest.raises(ValueError, match="backup SHA256 mismatch"):
        restore_sqlite_ledger(backup, destination, expected_backup_sha256="0" * 64)
    assert not destination.exists()


def test_restore_rejects_corrupt_backup_and_cleans_temporary_files(tmp_path):
    backup = tmp_path / "backup.sqlite3"
    destination = tmp_path / "recovered.sqlite3"
    backup.write_bytes(b"corrupt sqlite")
    digest = hashlib.sha256(backup.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="SQLite backup"):
        restore_sqlite_ledger(backup, destination, expected_backup_sha256=digest)
    assert not destination.exists()
    assert not list(tmp_path.glob("recovered.sqlite3.restore-*"))


def test_restore_cleans_temporary_file_when_publish_is_interrupted(tmp_path, monkeypatch):
    source = tmp_path / "source.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    destination = tmp_path / "recovered.sqlite3"
    path = tmp_path / "eve.json"
    path.write_text(json.dumps(flow_event()) + "\n", encoding="utf-8")
    worker = StreamingInferenceWorker(
        reader=JsonlEveReader(path), model=real_model_adapter(),
        output_path=tmp_path / "out.jsonl", ledger_path=source, run_id="interrupted-restore",
    )
    worker.run_once()
    evidence = backup_sqlite_ledger(source, backup)
    monkeypatch.setattr(eve_worker.os, "link", lambda *_args: (_ for _ in ()).throw(OSError("interrupted publish")))
    with pytest.raises(OSError, match="interrupted publish"):
        restore_sqlite_ledger(backup, destination, expected_backup_sha256=evidence["backup_sha256"])
    assert not destination.exists()
    assert not list(tmp_path.glob("recovered.sqlite3.restore-*"))

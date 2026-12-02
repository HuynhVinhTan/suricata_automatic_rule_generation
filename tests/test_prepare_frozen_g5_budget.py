import hashlib
import json
import struct
from pathlib import Path

import pytest

from netids.g5_runtime_budget import verify_execution_budget_manifest
from netids.isolated_suricata_runtime import IsolatedSuricataRuntime
from scripts import prepare_frozen_g5_budget as budget_cli


CASES = (("N1", "NORMAL"), ("A1", "ATTACK"), ("N2", "NORMAL"), ("A2", "ATTACK"), ("N3", "NORMAL"), ("A3", "ATTACK"))


def _pcap(path):
    data = (
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack("<IIII", 1, 0, 1, 1) + b"x"
    )
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def _inputs(tmp_path, monkeypatch):
    monkeypatch.setattr("netids.isolated_suricata_runtime.validate_unix_socket_path", lambda path: path)
    monkeypatch.setattr(budget_cli, "verify_frozen_candidate", lambda *_args: {})
    monkeypatch.setattr(budget_cli, "verify_frozen_replay_attestation", lambda *_args: True)
    root = tmp_path / "isolated-root"
    root.mkdir()
    config = root / "isolated.yaml"
    config.write_text(
        "af-packet:\n  - interface: lo\n"
        "outputs:\n  - eve-log:\n      enabled: true\n      filename: eve.json\n      types: [alert]\n"
        "stats:\n  interval: 8\n", encoding="utf-8",
    )
    replay_plan = []
    specs = []
    for case, label in CASES:
        path = tmp_path / f"{case}.pcap"
        replay_plan.append({"case": case, "label": label, "pcap_sha256": _pcap(path)})
        specs.append(f"{case}={path}")
    candidate = {"candidate_id": "c" * 64, "baseline_comparison": None}
    replay = {"probe_plan": replay_plan}
    values = dict(
        candidate=candidate, replay=replay, replay_public_pem=b"public",
        isolated_yaml=config, isolated_root=root,
        attempt_id="attempt-budget-cli", probe_specs=specs,
    )
    return values, root, config


def test_budget_preparation_binds_six_real_pcaps_and_is_read_only(tmp_path, monkeypatch):
    values, root, config = _inputs(tmp_path, monkeypatch)
    original_config = config.read_bytes()

    manifest = budget_cli.prepare_budget_manifest(**values)

    assert verify_execution_budget_manifest(manifest)
    assert manifest["schema_version"] == "g5_frozen_execution_budget_v4"
    assert manifest["authorization_requirements"]["signing_to_execution_reserve_seconds"] == 10
    assert manifest["dependency_inventory"] == []
    assert [item["case"] for item in manifest["probes"]] == [case for case, _ in CASES]
    assert all(item["packet_count"] == 1 for item in manifest["probes"])
    assert all(len(item["pcap_sha256"]) == 64 for item in manifest["probes"])
    assert manifest["stats_interval_seconds"] == 8
    assert config.read_bytes() == original_config
    assert not (root / "attempts" / "attempt-budget-cli").exists()
    assert list(root.iterdir()) == [config]


def test_budget_preparation_binds_all_nested_configuration_dependencies(tmp_path, monkeypatch):
    values, root, config = _inputs(tmp_path, monkeypatch)
    classification = root / "classification.config"
    nested = root / "nested.yaml"
    reference = root / "reference.config"
    extra_rules = root / "rules" / "legacy.rules"
    extra_rules.parent.mkdir()
    classification.write_text("config classification: test\n", encoding="utf-8")
    reference.write_text("config reference: test\n", encoding="utf-8")
    extra_rules.write_text("alert tcp any any -> any any (sid:1; rev:1;)\n", encoding="utf-8")
    nested.write_text(
        "reference-config-file: reference.config\n"
        "default-rule-path: rules\n"
        "rule-files: [legacy.rules]\n",
        encoding="utf-8",
    )
    config.write_text(
        "af-packet:\n  - interface: lo\n"
        "classification-file: classification.config\n"
        "include: nested.yaml\n"
        "outputs:\n  - eve-log:\n      enabled: true\n      filename: eve.json\n      types: [alert]\n",
        encoding="utf-8",
    )

    manifest = budget_cli.prepare_budget_manifest(**values)

    expected = [classification, nested, reference, extra_rules]
    assert manifest["dependency_inventory"] == [
        {"path": str(path.resolve()), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        for path in expected
    ]
    assert verify_execution_budget_manifest(
        manifest, require_dependency_binding=True,
        expected_dependency_inventory=manifest["dependency_inventory"],
    )
    assert not (root / "attempts" / values["attempt_id"]).exists()


def test_budget_preparation_rejects_hash_mismatch_without_writes(tmp_path, monkeypatch):
    values, root, _config = _inputs(tmp_path, monkeypatch)
    path = Path(values["probe_specs"][0].split("=", 1)[1])
    path.write_bytes(path.read_bytes() + b"tampered")

    with pytest.raises(ValueError, match="PCAP SHA256"):
        budget_cli.prepare_budget_manifest(**values)
    assert not (root / "attempts").exists()


def test_packet_count_is_calculated_from_the_hash_verified_bytes(tmp_path):
    path = tmp_path / "one.pcap"
    actual_hash = _pcap(path)

    assert IsolatedSuricataRuntime._pcap_packet_count(
        path, expected_sha256=actual_hash,
    ) == 1
    with pytest.raises(ValueError, match="hash mismatch while counting"):
        IsolatedSuricataRuntime._pcap_packet_count(path, expected_sha256="0" * 64)


def test_budget_cli_writes_exclusively_and_refuses_overwrite(tmp_path, monkeypatch):
    root = tmp_path / "isolated-root"
    root.mkdir()
    input_dir = tmp_path / "inputs"
    input_dir.mkdir()
    candidate_path = input_dir / "candidate.json"
    replay_path = input_dir / "replay.json"
    public_path = input_dir / "replay.pub"
    config_path = input_dir / "isolated.yaml"
    output_path = input_dir / "budget.json"
    candidate_path.write_text("{}", encoding="utf-8")
    replay_path.write_text("{}", encoding="utf-8")
    public_path.write_bytes(b"public")
    config_path.write_text("{}", encoding="utf-8")
    manifest = {
        "schema_version": "g5_frozen_execution_budget_v2",
        "complete_execution_budget_seconds": 123.0,
        "outer_authorization_budget_seconds": 243.0,
        "safety_margin_seconds": 120.0,
    }
    monkeypatch.setattr(budget_cli, "prepare_budget_manifest", lambda *_args, **_kwargs: manifest)
    argv = [
        "--candidate", str(candidate_path), "--replay-attestation", str(replay_path),
        "--replay-public", str(public_path), "--isolated-yaml", str(config_path),
        "--isolated-root", str(root), "--attempt-id", "attempt-cli",
        "--output", str(output_path),
    ]
    for case, _label in CASES:
        argv.extend(["--probe", f"{case}=unused"])

    assert budget_cli.main(argv) == 0
    with pytest.raises(SystemExit):
        budget_cli.main(argv)
    assert json.loads(output_path.read_text(encoding="utf-8")) == manifest
    assert not (root / "attempts").exists()

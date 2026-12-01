from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


def test_latest_prompt_completion_preserves_complete_budget_and_margin():
    from netids.g5_runtime_budget import latest_runtime_prompt_completion

    approved = datetime(2026, 12, 1, 14, 50, 2, 686126, tzinfo=timezone.utc)
    expires = approved + timedelta(seconds=900)

    latest = latest_runtime_prompt_completion(
        approved_at=approved,
        expires_at=expires,
        complete_execution_budget_seconds=717.9466667,
    )

    assert latest.isoformat() == "2026-12-01T14:51:04.739459+00:00"


def test_preflight_timing_readiness_reserves_transfer_and_interactive_prompt():
    from scripts.preflight_frozen_rst_once import calculate_timing_readiness

    approved = datetime(2026, 12, 1, tzinfo=timezone.utc)
    budget = {
        "complete_execution_budget_seconds": 717.9466667,
        "outer_authorization_budget_seconds": 837.9466667,
        "authorization_requirements": {
            "authorization_ttl_seconds": 900,
            "after_runtime_key_prompt_seconds": 837.9466667,
            "signing_to_execution_reserve_seconds": 10,
        },
    }
    timing = calculate_timing_readiness(budget, approved_at=approved)
    assert timing["prompt_completion_headroom_after_signing_seconds"] == pytest.approx(62.0533333)
    assert timing["prompt_entry_headroom_after_transfer_seconds"] == pytest.approx(52.0533333)
    assert timing["ready"] is True

    budget["authorization_requirements"]["signing_to_execution_reserve_seconds"] = 60
    timing = calculate_timing_readiness(budget, approved_at=approved)
    assert timing["prompt_entry_headroom_after_transfer_seconds"] == pytest.approx(2.0533333)
    assert timing["ready"] is False


def test_runtime_prompt_completion_before_deadline_passes():
    from netids.g5_runtime_budget import enforce_runtime_prompt_delay

    approved = datetime(2026, 12, 1, tzinfo=timezone.utc)
    expires = approved + timedelta(seconds=900)
    remaining = enforce_runtime_prompt_delay(
        approved_at=approved,
        prompt_completed_at=approved + timedelta(seconds=60),
        expires_at=expires,
        complete_execution_budget_seconds=717.9466667,
    )
    assert remaining == pytest.approx(840)


def test_preflight_failure_record_is_redacted_and_never_claims_attempt(tmp_path):
    from scripts.operate_frozen_rst_once import _preflight_failure_record

    approved = datetime(2026, 12, 1, tzinfo=timezone.utc)
    record = _preflight_failure_record(
        phase="runtime_keypair_verification",
        exc=ValueError("passphrase=do-not-log private-key=secret-value"),
        authorization={"expires_at": (approved + timedelta(seconds=600)).isoformat()},
        now=approved + timedelta(seconds=10),
    )

    assert record["failure_phase"] == "runtime_keypair_verification"
    assert record["remaining_authorization_seconds"] == pytest.approx(590)
    assert "do-not-log" not in str(record)
    assert "secret-value" not in str(record)
    assert record["attempt_created"] is False
    assert record["suricata_started"] is False


def test_execute_preflight_rejection_records_failure_outside_attempt_root(monkeypatch, tmp_path):
    from scripts import operate_frozen_rst_once

    isolated_root = tmp_path / "isolated"
    isolated_root.mkdir()
    failure_path = tmp_path / "diagnostics" / "preflight.json"
    monkeypatch.setattr(operate_frozen_rst_once, "is_verified_vm1_host", lambda: False)

    with pytest.raises(operate_frozen_rst_once.OperationError):
        operate_frozen_rst_once.execute_frozen_once(
            candidate_file=tmp_path / "candidate.json",
            replay_file=tmp_path / "replay.json",
            owner_file=tmp_path / "owner.json",
            replay_public_file=tmp_path / "replay.pub",
            owner_public_file=tmp_path / "owner.pub",
            runtime_public_file=tmp_path / "runtime.pub",
            production_yaml=tmp_path / "production.yaml",
            production_rules=tmp_path / "production.rules",
            isolated_yaml=tmp_path / "isolated.yaml",
            isolated_root=isolated_root,
            attempt_id="g5r6b2",
            probe_specs=[],
            audit_path=isolated_root / "audit" / "owner-once.jsonl",
            failure_path=isolated_root / "attempts" / "g5r6b2" / "failure.json",
            preflight_failure_path=failure_path,
            runtime_private_pem=b"unused",
            runtime_private_password=b"unused",
        )

    assert failure_path.is_file()
    assert not (isolated_root / "attempts" / "g5r6b2").exists()


def test_g5r4_launcher_keeps_tty_and_captures_without_pipeline():
    launcher = Path("scripts/windows/Invoke-G5R4-OneShot.ps1").read_text(encoding="utf-8")
    operator = Path("scripts/operate_frozen_rst_once.py").read_text(encoding="utf-8")

    assert "Start-Transcript" in launcher
    assert "-tt" in launcher
    assert "REMOTE_OPERATOR_EXIT_CODE=" in launcher
    assert "RUNTIME_KEY_PROMPT_START_UTC=" in operator
    assert "RUNTIME_KEY_PROMPT_COMPLETE_UTC=" in operator
    assert "Start-Sleep" not in launcher
    assert "| Out-Null" not in launcher
    assert "| Tee-Object" not in launcher
    assert launcher.count("& $ssh ") == 1
    assert "REMOTE_STDOUT_VERIFIED" in launcher
    assert "REMOTE_STDERR_VERIFIED" in launcher
    assert "TRANSCRIPT_VERIFIED" in launcher
    assert "getpass.getpass" in operator


def test_cli_preflight_rejection_writes_external_record_without_namespace(tmp_path):
    from scripts import operate_frozen_rst_once

    isolated = tmp_path / "isolated"
    isolated.mkdir()
    budget_file = tmp_path / "budget.json"
    budget_file.write_text("{invalid", encoding="utf-8")
    preflight_failure = tmp_path / "diagnostics" / "g5r6b2.json"
    args = []
    paths = {
        "candidate": tmp_path / "candidate.json",
        "replay": tmp_path / "replay.json",
        "owner-authorization": tmp_path / "owner.json",
        "replay-public": tmp_path / "replay.pub",
        "owner-public": tmp_path / "owner.pub",
        "runtime-public": tmp_path / "runtime.pub",
        "production-yaml": tmp_path / "production.yaml",
        "production-rules": tmp_path / "production.rules",
        "isolated-yaml": tmp_path / "isolated.yaml",
        "isolated-root": isolated,
        "audit-path": isolated / "audit" / "owner-once.jsonl",
        "runtime-private": tmp_path / "runtime.pem",
        "evidence-output": isolated / "attempts" / "g5r6b2" / "evidence.json",
        "failure-output": isolated / "attempts" / "g5r6b2" / "failure.json",
        "preflight-failure-output": preflight_failure,
        "budget-manifest": budget_file,
    }
    for name, value in paths.items():
        args.extend((f"--{name}", str(value)))
    args.extend(("--attempt-id", "g5r6b2", "--probe", "N1=/tmp/n1.pcap"))

    assert operate_frozen_rst_once.main(args) == 2
    assert preflight_failure.is_file()
    record = preflight_failure.read_text(encoding="utf-8")
    assert '"attempt_created": false' in record
    assert '"suricata_started": false' in record
    assert not (isolated / "attempts" / "g5r6b2").exists()


def test_read_only_preflight_has_no_authorization_or_runtime_mutations():
    source = Path("scripts/preflight_frozen_rst_once.py").read_text(encoding="utf-8")
    assert "verify_frozen_candidate" in source
    assert "verify_frozen_replay_attestation" in source
    assert "verify_execution_budget_manifest" in source
    assert "production_snapshot" in source
    assert "private_key_matches_public" in source
    assert "prepare_attempt(" not in source
    assert "subprocess.Popen" not in source
    assert "sign_record(" not in source

"""Synthetic Suricata 8.0.3 response fixtures for G5R4 ruleset regressions.

These are hand-authored protocol fixtures, not captured native responses.
"""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netids import isolated_suricata_runtime as runtime_module
from netids.isolated_suricata_runtime import IsolatedRuntimeError, IsolatedSuricataRuntime


def test_ruleset_count_mismatch_preserves_suricata_stats_in_diagnostics():
    runtime = object.__new__(IsolatedSuricataRuntime)
    stats = [{"id": 0, "rules_loaded": 0, "rules_failed": 0, "rules_skipped": 0}]
    diagnostics = []
    runtime._command = lambda command: stats
    runtime._record_diagnostic = lambda phase, **details: diagnostics.append((phase, details))

    assert runtime._rules_loaded(1) is False

    assert diagnostics == [(
        "ruleset_verification",
        {
            "status": "failed",
            "error": "active ruleset count mismatch",
            "expected_rules_loaded": 1,
            "observed_ruleset_stats": stats,
        },
    )]


@pytest.mark.parametrize("message", [
    None,
    "success",
    [{"id": 0, "rules_loaded": 1, "rules_failed": 0}],
    [{"id": 0, "rules_loaded": 2, "rules_failed": 0, "rules_skipped": 0}],
    [{"id": 0, "rules_loaded": True, "rules_failed": 0, "rules_skipped": 0}],
    [{"id": 0, "rules_loaded": -1, "rules_failed": 0, "rules_skipped": 0}],
    [{"id": 0, "rules_loaded": 1, "rules_failed": False, "rules_skipped": 0}],
])
def test_ruleset_stats_unexpected_shapes_and_counts_fail_closed(message):
    runtime = object.__new__(IsolatedSuricataRuntime)
    diagnostics = []
    runtime._command = lambda command: message
    runtime._record_diagnostic = lambda phase, **details: diagnostics.append((phase, details))

    assert runtime._rules_loaded(1) is False
    assert diagnostics and diagnostics[0][1]["status"] == "failed"


def test_suricata_socket_permission_error_is_preserved(monkeypatch, tmp_path):
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.suricatasc = "suricatasc"
    runtime.socket_path = tmp_path / "socket"
    runtime.attempt_root = tmp_path
    runtime.deadline_monotonic = None
    runtime._check_deadline = lambda: None
    diagnostics = []
    runtime._record_diagnostic = lambda phase, **details: diagnostics.append((phase, details))

    def permission_denied(*args, **kwargs):
        raise IsolatedRuntimeError("Isolated command returned a nonzero status (1); stderr='Permission denied'")

    monkeypatch.setattr(runtime_module, "_run", permission_denied)
    with pytest.raises(IsolatedRuntimeError, match="Permission denied"):
        runtime._command("ruleset-stats")

    assert diagnostics[0][0] == "socket"
    assert "Permission denied" in diagnostics[0][1]["error"]


def test_malformed_suricata_socket_response_fails_closed_with_diagnostic(monkeypatch, tmp_path):
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.suricatasc = "suricatasc"
    runtime.socket_path = tmp_path / "socket"
    runtime.attempt_root = tmp_path
    runtime.deadline_monotonic = None
    runtime._check_deadline = lambda: None
    diagnostics = []
    runtime._record_diagnostic = lambda phase, **details: diagnostics.append((phase, details))
    monkeypatch.setattr(runtime_module, "_run", lambda *args, **kwargs: SimpleNamespace(stdout="not-json"))

    with pytest.raises(IsolatedRuntimeError, match="invalid JSON"):
        runtime._command("ruleset-stats")

    assert diagnostics[0][1]["error"] == "Suricata socket returned invalid JSON"


def _runtime_harness(tmp_path, monkeypatch, candidate_bytes, *, fail_first_reload=False):
    """Run production activate/verify/rollback methods against a synthetic socket."""
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.sid = 9103005
    runtime.rule_sha256 = hashlib.sha256(candidate_bytes).hexdigest()
    runtime.active_rules = tmp_path / "rules" / "active.rules"
    runtime.active_rules.parent.mkdir()
    runtime.socket_path = tmp_path / "runtime" / "suricata.sock"
    runtime.attempt_root = tmp_path
    runtime.suricatasc = "suricatasc"
    runtime.deadline_monotonic = None
    runtime.latency_trace = None
    runtime.probe_plan = ()
    runtime.attack_pcap = Path("attack.pcap")
    runtime.normal_pcap = Path("normal.pcap")
    runtime.negative_pcaps = ()
    runtime.process = None
    runtime._activated = False
    runtime._old_rules = None
    runtime._acl_paths = None
    runtime._acl_transaction = None
    runtime._output_collectors = []
    runtime.probe_results = []
    runtime.rollback_attempted = False
    runtime.rollback_verified = False
    runtime.post_rollback_verified = False
    runtime._check_deadline = lambda: None
    diagnostics = []
    runtime._record_diagnostic = lambda phase, **details: diagnostics.append((phase, details))
    state = {"loaded": 0, "reloads": 0, "stopped": False}

    def start():
        runtime._old_rules = b"# empty isolated baseline\n"
        runtime._replace_active_rules(runtime._old_rules)
        runtime.process = SimpleNamespace(poll=lambda: 1 if state["stopped"] else None)

    runtime._start = start
    runtime._pcap_probe = lambda _path, **_kwargs: True

    def fake_run(argv, **_kwargs):
        command = argv[2]
        if command == "ruleset-reload-rules":
            state["reloads"] += 1
            if fail_first_reload and state["reloads"] == 1:
                return SimpleNamespace(returncode=1, stdout="", stderr="synthetic reload failure")
            state["loaded"] = int(runtime.active_rules.read_bytes() == candidate_bytes)
            return SimpleNamespace(returncode=0, stdout=json.dumps({"message": "done", "return": "OK"}), stderr="")
        if command == "ruleset-stats":
            message = [{
                "id": 0, "rules_loaded": state["loaded"],
                "rules_failed": 0, "rules_skipped": 0,
            }]
            return SimpleNamespace(returncode=0, stdout=json.dumps({"message": message, "return": "OK"}), stderr="")
        raise AssertionError(f"unexpected synthetic suricatasc command: {command}")

    monkeypatch.setattr(runtime_module, "_run", fake_run)

    def shutdown():
        state["stopped"] = True
        return True

    runtime.shutdown = shutdown
    source = tmp_path / "candidate.rules"
    source.write_bytes(candidate_bytes)
    return runtime, source, state, diagnostics


def test_candidate_rules_load_and_rollback_through_suricatasc_contract(tmp_path, monkeypatch):
    candidate = b'alert tcp any any -> any any (msg:"synthetic candidate"; sid:9103005; rev:1;)\n'
    runtime, source, state, _ = _runtime_harness(tmp_path, monkeypatch, candidate)

    assert runtime._activate_impl(source, 9103005, hashlib.sha256(candidate).hexdigest()) is True
    assert runtime.active_rules.read_bytes() == candidate
    assert runtime._verify_active_impl(9103005, hashlib.sha256(candidate).hexdigest()) is True
    assert runtime._rollback_impl(source, 9103005, hashlib.sha256(candidate).hexdigest()) is True
    assert state["loaded"] == 0
    assert runtime._verify_rollback_impl(9103005, hashlib.sha256(candidate).hexdigest()) is True
    assert runtime.active_rules.read_bytes() == b"# empty isolated baseline\n"
    assert runtime.post_rollback_verified is True


def test_reload_failure_keeps_failure_evidence_and_empty_rollback_verifies(tmp_path, monkeypatch):
    candidate = b'alert tcp any any -> any any (msg:"synthetic candidate"; sid:9103005; rev:1;)\n'
    runtime, source, state, diagnostics = _runtime_harness(
        tmp_path, monkeypatch, candidate, fail_first_reload=True,
    )

    assert runtime._activate_impl(source, 9103005, hashlib.sha256(candidate).hexdigest()) is False
    assert any(phase == "reload" and detail.get("status") == "failed" for phase, detail in diagnostics)
    assert runtime._rollback_impl(source, 9103005, hashlib.sha256(candidate).hexdigest()) is True
    assert state["loaded"] == 0
    assert runtime._verify_rollback_impl(9103005, hashlib.sha256(candidate).hexdigest()) is True

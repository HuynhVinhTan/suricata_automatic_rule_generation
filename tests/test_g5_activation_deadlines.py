import hashlib
import os
import subprocess
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from netids import isolated_suricata_runtime as runtime_module
from netids.isolated_suricata_runtime import IsolatedRuntimeError, IsolatedSuricataRuntime
from scripts.operate_frozen_rst_once import OperationError, _deadline_from_authorization


def test_operator_cli_help_runs_from_documented_script_path():
    repository = Path(__file__).resolve().parents[1]
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(repository / "src")

    result = subprocess.run(
        [sys.executable, "scripts/operate_frozen_rst_once.py", "--help"],
        cwd=repository, env=environment, capture_output=True, text=True, check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "--owner-authorization" in result.stdout


def test_outer_attempt_deadline_maps_signed_expiry_once_to_monotonic_time():
    started_at = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
    authorization = {
        "approved_at": started_at.isoformat(),
        "expires_at": (started_at + timedelta(seconds=90)).isoformat(),
    }

    deadline, expires_at, remaining = _deadline_from_authorization(
        authorization, started_at=started_at, started_monotonic=1000.0,
    )

    assert deadline == 1090.0
    assert expires_at == authorization["expires_at"]
    assert remaining == 90.0


def test_active_plan_reserves_baseline_ceiling_for_each_remaining_probe():
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.probe_plan = [{"case": "N1"}, {"case": "A1"}, {"case": "N2"}]
    calls = []
    runtime._probe_budget_seconds = lambda probe: (
        calls.append((probe["case"], True)) or 20.0
    )

    assert runtime._activation_plan_seconds(start_index=1) == 40.0
    assert calls == [("A1", True), ("N2", True)]


def test_expired_authorization_cannot_create_a_monotonic_deadline():
    started_at = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
    authorization = {
        "approved_at": started_at.isoformat(),
        "expires_at": (started_at - timedelta(seconds=1)).isoformat(),
    }

    with pytest.raises(OperationError, match="expired"):
        _deadline_from_authorization(
            authorization, started_at=started_at, started_monotonic=1000.0,
        )


def test_outer_monotonic_deadline_stops_attempt_after_authorization_expires(monkeypatch):
    started_at = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
    authorization = {
        "approved_at": started_at.isoformat(),
        "expires_at": (started_at + timedelta(seconds=30)).isoformat(),
    }
    deadline, _, _ = _deadline_from_authorization(
        authorization, started_at=started_at, started_monotonic=500.0,
    )
    monkeypatch.setattr("scripts.operate_frozen_rst_once.time.monotonic", lambda: deadline)

    with pytest.raises(OperationError, match="authorization expired"):
        from scripts.operate_frozen_rst_once import _check_outer_deadline

        _check_outer_deadline(deadline)


def test_outer_deadline_rejects_authorization_lifetime_over_fifteen_minutes():
    started_at = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
    authorization = {
        "approved_at": started_at.isoformat(),
        "expires_at": (started_at + timedelta(seconds=901)).isoformat(),
    }

    with pytest.raises(OperationError, match="900-second"):
        _deadline_from_authorization(
            authorization, started_at=started_at, started_monotonic=1000.0,
        )


def test_activation_clock_uses_monotonic_deadline_separate_from_outer_deadline(monkeypatch):
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = 2000.0
    runtime.signed_activation_budget_seconds = 300.0
    runtime.activation_window_started_monotonic = None
    runtime.activation_window_deadline_monotonic = None
    runtime.activation_window_ended_monotonic = None
    runtime.activation_window_ended_at = None
    runtime.activation_window_elapsed_seconds = None
    runtime.activation_window_within_limit = None
    diagnostics = []
    runtime._record_diagnostic = lambda *args, **kwargs: diagnostics.append((args, kwargs))
    monkeypatch.setattr("netids.isolated_suricata_runtime.time.monotonic", lambda: 1000.0)

    runtime._begin_activation_window()

    assert runtime.activation_window_started_monotonic == 1000.0
    assert runtime.activation_window_deadline_monotonic == 1300.0
    assert runtime.deadline_monotonic == 2000.0


def test_wall_clock_jump_does_not_extend_activation_deadline(monkeypatch):
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = 2000.0
    runtime.signed_activation_budget_seconds = 300.0
    runtime.activation_window_started_monotonic = None
    runtime.activation_window_deadline_monotonic = None
    runtime.activation_window_ended_monotonic = None
    runtime.activation_window_ended_at = None
    runtime.activation_window_elapsed_seconds = None
    runtime.activation_window_within_limit = None
    runtime._record_diagnostic = lambda *args, **kwargs: None
    monotonic = {"value": 1000.0}
    wall = {"value": datetime(2026, 11, 30, tzinfo=timezone.utc)}
    monkeypatch.setattr("netids.isolated_suricata_runtime.time.monotonic", lambda: monotonic["value"])
    monkeypatch.setattr(
        "netids.isolated_suricata_runtime.datetime",
        type("Clock", (), {"now": staticmethod(lambda _tz: wall["value"])}),
    )

    runtime._begin_activation_window()
    wall["value"] += timedelta(days=10)
    monotonic["value"] = 1300.0

    with pytest.raises(IsolatedRuntimeError, match="activation window"):
        runtime._check_activation_deadline()


def test_activation_deadline_no_longer_applies_after_verified_rollback(monkeypatch):
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = 2000.0
    runtime.activation_window_deadline_monotonic = 1300.0
    runtime.activation_window_ended_monotonic = 1200.0
    monkeypatch.setattr(runtime_module.time, "monotonic", lambda: 1500.0)

    runtime._check_activation_deadline()


def _one_packet_pcap(path):
    content = (
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack("<IIII", 1, 0, 1, 1) + b"x"
    )
    path.write_bytes(content)
    return hashlib.sha256(content).hexdigest()


def test_60_second_syntax_validation_uses_phase_and_outer_deadlines_without_activation(
    monkeypatch, tmp_path,
):
    pcap = tmp_path / "attack.pcap"
    digest = _one_packet_pcap(pcap)
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.attack_pcap = pcap
    runtime.attack_sha256 = digest
    runtime.attempt_root = tmp_path
    (tmp_path / "runtime").mkdir()
    runtime._check_deadline = lambda: None
    runtime.deadline_monotonic = 1000.0
    runtime.activation_window_started_monotonic = None
    runtime._validation_rule_arguments = lambda temporary: ["suricata", "-T", str(temporary)]
    clock = {"value": 10.0}
    monkeypatch.setattr(runtime_module.time, "monotonic", lambda: clock["value"])

    def validate(*_args, **_kwargs):
        assert _kwargs["timeout"] == 60.0
        assert _kwargs["deadline_monotonic"] == 70.0
        clock["value"] += 60.0
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(runtime_module, "_run", validate)
    assert runtime._validate_impl('alert tcp any any -> any any (sid:9103005; rev:1;)') is True

    assert clock["value"] == 70.0
    assert runtime.activation_window_started_monotonic is None


def test_near_activation_deadline_stops_before_starting_probe_and_preserves_rollback_reserve(
    monkeypatch, tmp_path,
):
    pcap = tmp_path / "probe.pcap"
    digest = _one_packet_pcap(pcap)
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = None
    runtime._configured_stats_interval = lambda: 8.0
    runtime.activation_window_deadline_monotonic = 127.0
    runtime.rollback_reserve_seconds = 5.0
    runtime.probe_results = []
    runtime._check_deadline = lambda: None
    runtime._record_diagnostic = lambda *args, **kwargs: None
    runtime.probe_plan = ({
        "case": "N1", "label": "NORMAL", "scenario": "normal", "path": pcap,
        "pcap_sha256": digest, "expected_alert": False,
    },)
    calls = []
    runtime._pcap_probe = lambda *args, **kwargs: calls.append(kwargs["case"]) or True
    monkeypatch.setattr(runtime_module.time, "monotonic", lambda: 100.0)

    assert runtime._run_probe_plan("active", stop_on_failure=True) is False

    assert calls == []
    assert runtime.probe_results[0]["outcome"] == "NOT_RUN"
    assert "reserved for mandatory rollback" in runtime.probe_results[0]["failure_reason"]


def test_successful_active_probe_consumes_activation_monotonic_time(monkeypatch, tmp_path):
    pcap = tmp_path / "probe.pcap"
    digest = _one_packet_pcap(pcap)
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = None
    runtime._configured_stats_interval = lambda: 8.0
    runtime.activation_window_started_monotonic = 100.0
    runtime.activation_window_deadline_monotonic = 400.0
    runtime.activation_window_ended_monotonic = None
    runtime.rollback_reserve_seconds = 5.0
    runtime.probe_results = []
    runtime._check_deadline = lambda: None
    runtime._record_diagnostic = lambda *args, **kwargs: None
    runtime.probe_plan = ({
        "case": "N1", "label": "NORMAL", "scenario": "normal", "path": pcap,
        "pcap_sha256": digest, "expected_alert": False,
    },)
    clock = {"value": 100.0}
    monkeypatch.setattr(runtime_module.time, "monotonic", lambda: clock["value"])

    def probe(*_args, **_kwargs):
        clock["value"] += 15.01
        return True

    runtime._pcap_probe = probe
    assert runtime._run_probe_plan("active", stop_on_failure=True) is True

    assert runtime.activation_elapsed_seconds == pytest.approx(15.01)


def test_insufficient_measured_rollback_reserve_fails_before_activation(monkeypatch, tmp_path):
    pcap = tmp_path / "probe.pcap"
    digest = _one_packet_pcap(pcap)
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = 1000.0
    runtime._configured_stats_interval = lambda: 8.0
    runtime.rollback_reserve_seconds = 290.0
    runtime.rollback_reload_samples = ()
    runtime.require_rollback_calibration = False
    runtime.activation_window_started_monotonic = None
    runtime.probe_plan = ({
        "case": "N1", "label": "NORMAL", "scenario": "normal", "path": pcap,
        "pcap_sha256": digest, "expected_alert": False,
    },)
    runtime._record_diagnostic = lambda *args, **kwargs: None
    monkeypatch.setattr(runtime_module.time, "monotonic", lambda: 100.0)

    with pytest.raises(IsolatedRuntimeError, match="rollback budget|insufficient activation"):
        runtime._ensure_activation_budget()

    assert runtime.activation_window_started_monotonic is None


def test_candidate_reload_budget_uses_socket_command_timeout_ceiling(monkeypatch, tmp_path):
    pcap = tmp_path / "probe.pcap"
    digest = _one_packet_pcap(pcap)
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = 1000.0
    runtime._configured_stats_interval = lambda: 8.0
    runtime.signed_activation_budget_seconds = 300.0
    runtime.rollback_reserve_seconds = 5.0
    runtime.rollback_reload_samples = (0.2, 0.3, 0.4)
    runtime.require_rollback_calibration = False
    runtime.activation_window_started_monotonic = None
    runtime.probe_plan = ({
        "case": "N1", "label": "NORMAL", "scenario": "normal", "path": pcap,
        "pcap_sha256": digest, "expected_alert": False,
    },)
    diagnostics = []
    runtime._record_diagnostic = lambda phase, **details: diagnostics.append((phase, details))
    monkeypatch.setattr(runtime_module.time, "monotonic", lambda: 100.0)

    runtime._ensure_activation_budget()

    phase, details = diagnostics[-1]
    assert phase == "activation_budget"
    assert details["candidate_reload_and_verify_allowance_seconds"] == (
        2 * runtime_module.SOCKET_CANDIDATE_COMMAND_TIMEOUT_SECONDS
    )
    assert details["candidate_reload_budget_source"] == "two_socket_command_timeout_ceilings"


def test_rollback_reserve_uses_native_reload_and_two_verification_samples(monkeypatch):
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = None
    runtime._check_deadline = lambda: None
    runtime._command = lambda command, **kwargs: (command, kwargs)
    runtime._rules_loaded = lambda exact, **kwargs: exact == 0
    diagnostics = []
    runtime._record_diagnostic = lambda phase, **details: diagnostics.append((phase, details))
    samples = iter((0.0, 1.0, 1.1, 1.2, 2.0, 2.2, 2.3, 3.0, 3.3, 3.4))
    monkeypatch.setattr(runtime_module.time, "monotonic", lambda: next(samples))

    runtime._calibrate_rollback_reserve()

    assert runtime.rollback_reload_samples == pytest.approx((0.1, 0.2, 0.3))
    assert runtime.rollback_reserve_seconds == 5.0
    phase, details = diagnostics[-1]
    assert phase == "rollback_timing_calibration"
    assert details["sample_count"] == 3
    assert details["min_seconds"] == pytest.approx(0.1)
    assert details["median_seconds"] == pytest.approx(0.2)
    assert details["max_seconds"] == pytest.approx(0.3)


def test_activation_overrun_is_recorded_as_failure_after_empty_rollback(monkeypatch):
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = 2000.0
    runtime.activation_window_started_monotonic = 1000.0
    runtime.activation_window_deadline_monotonic = 1300.0
    runtime.activation_window_ended_monotonic = None
    runtime.activation_window_within_limit = None
    runtime._record_diagnostic = lambda *args, **kwargs: None
    runtime._check_deadline = lambda: None
    monkeypatch.setattr(runtime_module.time, "monotonic", lambda: 1301.0)

    assert runtime._end_activation_window() is False
    assert runtime.activation_window_elapsed_seconds == 301.0
    assert runtime.activation_window_within_limit is False


def test_child_termination_wait_is_bounded_by_outer_authorization_deadline(monkeypatch):
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = 10.25
    monkeypatch.setattr(runtime_module.time, "monotonic", lambda: 10.0)

    class Child:
        def __init__(self):
            self.calls = []
            self.stopped = False

        def poll(self):
            return 0 if self.stopped else None

        def terminate(self):
            self.calls.append("terminate")

        def wait(self, *, timeout):
            self.calls.append(timeout)
            self.stopped = True
            return 0

    runtime.process = Child()

    assert runtime._terminate_child() is True
    assert runtime.process.calls[0] == "terminate"
    assert runtime.process.calls[1] == pytest.approx(0.25)


def test_shutdown_worst_case_is_one_combined_35_second_phase(monkeypatch, tmp_path):
    runtime = object.__new__(IsolatedSuricataRuntime)
    runtime.deadline_monotonic = 1000.0
    class Child:
        def __init__(self):
            self.calls = []
            self.stopped = False

        def poll(self):
            return 0 if self.stopped else None

        def wait(self, *, timeout):
            self.calls.append(("wait", timeout))
            if sum(item[0] == "wait" for item in self.calls) < 3:
                raise runtime_module.subprocess.TimeoutExpired("suricata", timeout)
            self.stopped = True

        def terminate(self):
            self.calls.append(("terminate", None))

        def kill(self):
            self.calls.append(("kill", None))

    runtime.process = Child()
    runtime.pidfile = tmp_path / "suricata.pid"
    runtime.socket_path = tmp_path / "suricata.socket"
    runtime.active_rules = tmp_path / "active.rules"
    runtime._record_diagnostic = lambda *args, **kwargs: None
    runtime._close_process_output = lambda: {"stdout": "", "stderr": ""}
    runtime._command = lambda command, **kwargs: calls.append((command, kwargs))
    calls = []
    monkeypatch.setattr(runtime_module.time, "monotonic", lambda: 100.0)

    assert runtime.shutdown() is False

    assert calls[0][0] == "shutdown"
    assert calls[0][1]["timeout_seconds"] == 5.0
    assert calls[0][1]["phase_deadline"] == 135.0
    assert runtime.process.calls == [
        ("wait", 20.0), ("terminate", None), ("wait", 5.0),
        ("kill", None), ("wait", 5.0),
    ]

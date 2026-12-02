"""VM1-only, loopback-only Suricata 8.0.3 isolated runtime adapter.

This adapter has no SSH or production service control. It owns exactly one
subprocess launched with --af-packet=lo, a unique UNIX socket and an isolated
-S exclusive rules file. It refuses to report ACTIVE without a real EVE SID
alert after tcpreplay on lo and refuses to report rollback without replaying
the same PCAP with zero candidate SID alerts.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import socket
import statistics
import struct
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from netids.lifecycle_ed25519 import sha256_file
from netids.g5_runtime_budget import (
    ACL_SUBPROCESS_TIMEOUT_SECONDS, SHUTDOWN_PHASE_SECONDS,
    SYNTAX_VALIDATION_SECONDS, calculate_replay_timeout,
)
from netids.privilege_separation import (
    AttemptAccessPaths, PrivilegeSeparationError, SERVICE_GID, SERVICE_GROUP,
    SERVICE_UID, SERVICE_USER, apply_attempt_acls,
    atomic_replace_with_acl, confine_configuration_references,
    lookup_service_account, read_process_identity, referenced_configuration_files,
    plan_acl_operations, prepare_runtime_output_files, remove_attempt_acls,
    require_root_operator_if_supported, runtime_output_paths,
    verify_attempt_socket_path,
)
from netids.trusted_replay import SID, RULE_SHA, _config_safe

PROBE_OBSERVATION_SECONDS = 15.0
PROBE_BASELINE_SECONDS = 15.0
PROBE_FLOW_TIMEOUT_SECONDS = 5
PROBE_REPLAY_PACKETS_PER_SECOND = 150.0
ACTIVATION_WINDOW_SECONDS = 300.0
SOCKET_STARTUP_COMMAND_TIMEOUT_SECONDS = 2.0
SOCKET_CALIBRATION_COMMAND_TIMEOUT_SECONDS = 2.0
SOCKET_CANDIDATE_COMMAND_TIMEOUT_SECONDS = 5.0
SOCKET_ROLLBACK_COMMAND_TIMEOUT_SECONDS = 5.0
SOCKET_SHUTDOWN_COMMAND_TIMEOUT_SECONDS = 5.0
CALIBRATION_TOTAL_SECONDS = 18.0
ROLLBACK_PHASE_BUDGET_SECONDS = 15.0
ROLLBACK_CALIBRATION_SAMPLES = 3
ROLLBACK_RESERVE_FACTOR = 3.0
ROLLBACK_RESERVE_FLOOR_SECONDS = 5.0

# Logical approval identity remains "suricata-vm1"; the lab VM's
# observed actual OS hostname is "tanhv", with ens33 = 192.168.10.10/24.
# Require BOTH invariants, rather than weakening the VM1-only guard.
VM1_HOST = "suricata-vm1"
VM1_OS_HOSTNAME = "tanhv"
VM1_INTERFACE = "ens33"
VM1_INTERFACE_CIDR = "192.168.10.10/24"
ROOT = Path("/home/tanhv/suricata-rule-review/isolated-lifecycle-9103003")
DIAGNOSTIC_MAX_BYTES = 64 * 1024
DIAGNOSTIC_FIELD_MAX_BYTES = 4096
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----",
    re.DOTALL,
)
_SECRET_FIELD = re.compile(
    r"(?i)(password|passphrase|private[_ -]?key|secret|token|credential)(\s*[:=]\s*)\S+",
)
_ATTEMPT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SURICATA_YAML_HEADER = "%YAML 1.1\n---\n"
LINUX_UNIX_SOCKET_PATH_MAX_BYTES = 107


def validate_attempt_id(attempt_id: str) -> str:
    if not isinstance(attempt_id, str) or not _ATTEMPT_ID.fullmatch(attempt_id):
        raise ValueError("Invalid attempt-specific evidence identifier")
    return attempt_id


def validate_unix_socket_path(path: Path) -> Path:
    encoded = os.fsencode(os.fspath(path))
    if len(encoded) > LINUX_UNIX_SOCKET_PATH_MAX_BYTES:
        raise ValueError(
            "UNIX socket pathname exceeds Linux limit "
            f"({len(encoded)} > {LINUX_UNIX_SOCKET_PATH_MAX_BYTES} bytes)"
        )
    return Path(path)


def validate_isolated_configuration(
    configuration: dict, *, active_rules: Path, socket_path: Path,
) -> None:
    if not isinstance(configuration, dict):
        raise ValueError("Isolated Suricata configuration is not an object")
    unix_command = configuration.get("unix-command")
    if not isinstance(unix_command, dict) or unix_command.get("enabled") is not True:
        raise ValueError("Isolated UNIX socket is not enabled in configuration")
    configured_socket = Path(str(unix_command.get("filename", "")))
    validate_unix_socket_path(configured_socket)
    validate_unix_socket_path(socket_path)
    if configured_socket.resolve() != socket_path.resolve():
        raise ValueError("Isolated UNIX socket path is not attempt-specific")

    rule_files = configuration.get("rule-files")
    if not isinstance(rule_files, list) or len(rule_files) != 1 or not isinstance(rule_files[0], str):
        raise ValueError("Isolated configuration must reference exactly one ruleset")
    default_rule_path = configuration.get("default-rule-path", ".")
    configured_rules = Path(rule_files[0])
    if not configured_rules.is_absolute():
        configured_rules = Path(default_rule_path) / configured_rules
    if configured_rules.resolve() != active_rules.resolve():
        raise ValueError("Isolated configuration references a non-isolated ruleset")

    captures = configuration.get("af-packet", [])
    if not isinstance(captures, list) or not captures or any(
        not isinstance(entry, dict) or entry.get("interface") != "lo" for entry in captures
    ):
        raise ValueError("Isolated configuration must capture loopback only")


def generate_effective_suricata_configuration(
    template: Path | dict, *, active_rules: Path, socket_path: Path,
) -> str:
    if isinstance(template, dict):
        configuration = copy.deepcopy(template)
    else:
        try:
            configuration = yaml.safe_load(Path(template).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            raise ValueError("Invalid isolated Suricata configuration template") from exc
    if not isinstance(configuration, dict):
        raise ValueError("Isolated Suricata configuration template is not an object")
    if configuration.get("unix-command") is not None and not isinstance(
        configuration.get("unix-command"), dict
    ):
        raise ValueError("Isolated UNIX command configuration is invalid")
    configuration["default-rule-path"] = str(Path(active_rules).parent)
    configuration["rule-files"] = ["active.rules"]
    unix_command = dict(configuration.get("unix-command") or {})
    unix_command["enabled"] = True
    unix_command["filename"] = str(validate_unix_socket_path(socket_path))
    configuration["unix-command"] = unix_command
    outputs = configuration.get("outputs")
    if not isinstance(outputs, list):
        raise ValueError("Isolated configuration must enable EVE flow and stats output")
    eve_logs = [
        output.get("eve-log") for output in outputs
        if isinstance(output, dict) and isinstance(output.get("eve-log"), dict)
    ]
    if len(eve_logs) != 1 or eve_logs[0].get("enabled") is not True:
        raise ValueError("Isolated configuration must enable exactly one EVE logger")
    event_types = eve_logs[0].setdefault("types", [])
    if not isinstance(event_types, list):
        raise ValueError("Isolated EVE event types are invalid")
    configured_types = {
        event_type
        for item in event_types
        for event_type in (
            [item] if isinstance(item, str)
            else list(item) if isinstance(item, dict)
            else []
        )
    }
    for event_type in ("alert", "flow", "stats"):
        if event_type not in configured_types:
            event_types.append(event_type)

    stats = configuration.setdefault("stats", {})
    if not isinstance(stats, dict):
        raise ValueError("Isolated stats configuration is invalid")
    # Suricata 8.0.3 emits statistics every 8 seconds by default. Make that
    # cadence explicit in the generated config so observer freshness can be
    # based on the actual runtime setting rather than an implicit assumption.
    stats.setdefault("interval", 8)

    flow_timeouts = configuration.setdefault("flow-timeouts", {})
    if not isinstance(flow_timeouts, dict):
        raise ValueError("Isolated flow timeout configuration is invalid")
    tcp_timeouts = flow_timeouts.setdefault("tcp", {})
    if not isinstance(tcp_timeouts, dict):
        raise ValueError("Isolated TCP flow timeout configuration is invalid")
    for state in ("new", "established", "closed"):
        tcp_timeouts[state] = PROBE_FLOW_TIMEOUT_SECONDS
        tcp_timeouts[f"emergency-{state}"] = PROBE_FLOW_TIMEOUT_SECONDS
    validate_isolated_configuration(
        configuration, active_rules=Path(active_rules), socket_path=Path(socket_path),
    )
    return SURICATA_YAML_HEADER + yaml.safe_dump(configuration, sort_keys=False) + "\n"


def plan_effective_runtime_configuration(
    template_path: Path, *, root: Path, attempt_id: str,
) -> dict:
    """Derive future effective YAML identity and ACL operations without writes."""
    attempt_root, socket_path = validate_attempt_namespace(Path(root), attempt_id)
    template_path = Path(template_path)
    if template_path.is_symlink() or not template_path.is_file():
        raise IsolatedRuntimeError("isolated configuration template is missing or unsafe")
    _config_safe(template_path, Path(root))
    try:
        template = yaml.safe_load(template_path.read_text(encoding="utf-8"))
        dependency_inventory = _configuration_dependency_inventory(
            template, template_path, allowed_root=Path(root),
        )
        confined, references, materialized_dependencies = confine_configuration_references(
            template, template_path, attempt_root=attempt_root,
            allowed_root=Path(root), materialize=False, return_dependencies=True,
            return_materialized_inventory=True,
        )
        planned_source_dependencies = sorted(
            (
                {"path": item["source_path"], "sha256": item["source_sha256"]}
                for item in materialized_dependencies
            ),
            key=lambda entry: entry["path"],
        )
        if planned_source_dependencies != dependency_inventory:
            raise IsolatedRuntimeError("Configuration dependencies changed during pure runtime planning")
        active_rules = attempt_root / "rules" / "active.rules"
        logdir = attempt_root / "logs"
        effective_text = generate_effective_suricata_configuration(
            confined, active_rules=active_rules, socket_path=socket_path,
        )
        effective = yaml.safe_load(effective_text)
        if dependency_inventory != _configuration_dependency_inventory(
            template, template_path, allowed_root=Path(root),
        ):
            raise IsolatedRuntimeError("Configuration dependencies changed during pure runtime planning")
        stats = effective.get("stats") if isinstance(effective, dict) else None
        interval = stats.get("interval") if isinstance(stats, dict) else None
        if type(interval) not in (int, float) or not math.isfinite(interval) or interval <= 0:
            raise IsolatedRuntimeError("effective stats.interval is missing or invalid")
        outputs = runtime_output_paths(effective, logdir)
        paths = AttemptAccessPaths(
            attempt_root=attempt_root, runtime_dir=socket_path.parent,
            rules_dir=active_rules.parent, active_rules=active_rules,
            logs_dir=logdir, effective_config=attempt_root / "suricata.yaml",
            referenced_files=references, runtime_output_files=outputs,
        )
        acl_plan = plan_acl_operations(paths, active_rules_replacements=2)
    except (OSError, UnicodeError, TypeError, ValueError, yaml.YAMLError, PrivilegeSeparationError) as exc:
        raise IsolatedRuntimeError("Pure effective runtime planning failed") from exc
    return {
        "attempt_root": attempt_root,
        "socket_path": socket_path,
        "effective_config_text": effective_text,
        "effective_config_sha256": hashlib.sha256(effective_text.encode("utf-8")).hexdigest(),
        "stats_interval_seconds": float(interval),
        "referenced_files": tuple(references),
        "dependency_inventory": dependency_inventory,
        "materialized_dependency_inventory": materialized_dependencies,
        "runtime_output_files": tuple(outputs),
        "acl_operation_plan": acl_plan,
    }


def _configuration_dependency_inventory(
    configuration: dict, config_path: Path, *, allowed_root: Path,
) -> list[dict[str, str]]:
    inventory = [
        {"path": str(path.resolve()), "sha256": sha256_file(path)}
        for path in referenced_configuration_files(
            configuration, config_path, allowed_root=allowed_root,
        )
    ]
    return sorted(inventory, key=lambda entry: entry["path"])


def _verify_materialized_dependencies(
    inventory: list[dict[str, str]], *, config_source: Path,
    allowed_root: Path, attempt_root: Path,
) -> None:
    try:
        configuration = yaml.safe_load(Path(config_source).read_text(encoding="utf-8"))
        source_inventory = sorted(
            (
                {"path": item["source_path"], "sha256": item["source_sha256"]}
                for item in inventory
            ),
            key=lambda entry: entry["path"],
        )
        if _configuration_dependency_inventory(
            configuration, config_source, allowed_root=allowed_root,
        ) != source_inventory:
            raise IsolatedRuntimeError("Configuration dependency changed during materialization")
        attempt = Path(attempt_root).resolve()
        for item in inventory:
            copied = Path(item["materialized_path"])
            if (
                copied.is_symlink() or not copied.is_file()
                or not copied.resolve().is_relative_to(attempt)
                or sha256_file(copied) != item["materialized_sha256"]
            ):
                raise IsolatedRuntimeError("Materialized dependency content changed")
    except (OSError, UnicodeError, TypeError, ValueError, yaml.YAMLError) as exc:
        raise IsolatedRuntimeError("Could not verify materialized configuration dependencies") from exc


def validate_attempt_namespace(root: Path, attempt_id: str) -> tuple[Path, Path]:
    """Validate future namespace and socket before lifecycle or authorization use."""
    attempt_id = validate_attempt_id(attempt_id)
    root = Path(root)
    attempt_root = root / "attempts" / attempt_id
    socket_path = attempt_root / "runtime" / "lab-suricata.socket"
    validate_unix_socket_path(socket_path)
    resolved_root = root.resolve()
    if not root.is_dir() or root.is_symlink():
        raise ValueError("Exact isolated runtime root is missing/unsafe")
    attempts = root / "attempts"
    if attempts.is_symlink():
        raise ValueError("Attempt evidence directory is symlinked")
    if attempt_root.exists() or attempt_root.is_symlink():
        raise ValueError("Attempt evidence namespace already exists; refuse reuse")
    if not attempt_root.resolve().is_relative_to(resolved_root):
        raise ValueError("Attempt evidence namespace escapes isolated root")
    return attempt_root, socket_path


def _redact_diagnostic(value: object) -> str:
    """Keep native diagnostics useful without retaining credential material."""
    text = str(value)
    text = _PRIVATE_KEY.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _SECRET_FIELD.sub(r"\1\2[REDACTED]", text)
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) > DIAGNOSTIC_FIELD_MAX_BYTES:
        text = encoded[:DIAGNOSTIC_FIELD_MAX_BYTES].decode("utf-8", errors="ignore")
        text += "…[TRUNCATED]"
    return text


class _BoundedProcessOutput:
    """Drain a child pipe continuously while retaining only a bounded tail."""

    def __init__(self, stream):
        self._stream = stream
        self._buffer = bytearray()
        self._truncated = False
        self._lock = threading.Lock()
        self._thread = None
        if stream is not None:
            self._thread = threading.Thread(target=self._drain, daemon=True)
            self._thread.start()

    def _drain(self):
        try:
            while True:
                chunk = self._stream.read(4096)
                if not chunk:
                    return
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8", errors="replace")
                with self._lock:
                    available = DIAGNOSTIC_FIELD_MAX_BYTES - len(self._buffer)
                    if available > 0:
                        self._buffer.extend(chunk[:available])
                    if len(chunk) > available:
                        self._truncated = True
        except (OSError, ValueError):
            return

    def text(self) -> str:
        with self._lock:
            value = bytes(self._buffer).decode("utf-8", errors="replace")
            if self._truncated:
                value += "…[TRUNCATED]"
            return _redact_diagnostic(value)

    def close(self):
        if self._thread is not None:
            self._thread.join(timeout=1)


def is_verified_vm1_host() -> bool:
    """Read-only host and exact ens33 IPv4 check; false on any uncertainty."""
    if socket.gethostname() != VM1_OS_HOSTNAME:
        return False
    try:
        check = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", VM1_INTERFACE],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if check.returncode != 0:
        return False
    expected = re.escape(VM1_INTERFACE_CIDR)
    return re.search(r"\binet\s+" + expected + r"(?=\s|$)", check.stdout) is not None


class IsolatedRuntimeError(RuntimeError):
    pass


def _run(
    argv: list[str], *, timeout: int = 60, deadline_monotonic=None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess:
    if deadline_monotonic is not None:
        remaining = deadline_monotonic - time.monotonic()
        if remaining <= 0:
            raise IsolatedRuntimeError("Isolated runtime deadline exceeded")
        timeout = min(timeout, max(1, int(remaining)))
    try:
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, check=False, cwd=cwd,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        output = ""
        if isinstance(exc, subprocess.TimeoutExpired):
            output = _redact_diagnostic(
                f" stdout={getattr(exc, 'stdout', '')!r} stderr={getattr(exc, 'stderr', '')!r}"
            )
        raise IsolatedRuntimeError(f"Isolated command failed or timed out{output}") from exc
    if result.returncode:
        details = _redact_diagnostic(
            f" stdout={result.stdout!r} stderr={result.stderr!r}"
        )
        raise IsolatedRuntimeError(
            f"Isolated command returned a nonzero status ({result.returncode});{details}"
        )
    return result


def _atomic(path: Path, data: bytes) -> None:
    fd, name = tempfile.mkstemp(prefix=".isolated-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


class IsolatedSuricataRuntime:
    """Trusted runtime only if called by the owner-authorized VM1 CLI."""

    def __init__(
        self, *, config: Path, attack_pcap: Path, attack_sha256: str,
        normal_pcap: Path, normal_sha256: str, suricata="/usr/bin/suricata",
        suricatasc="/usr/bin/suricatasc", tcpreplay="/usr/bin/tcpreplay",
        candidate_sid: int = SID, candidate_rule_sha256: str = RULE_SHA,
        root: Path = ROOT, attempt_id: str | None = None,
        negative_pcaps=(), negative_sha256s=(), probe_plan=(),
        deadline_monotonic=None, latency_trace=None,
        require_rollback_calibration=False,
        expected_acl_operation_plan=None,
        admitted_plan=None, defer_preflight=False,
        signed_activation_budget_seconds=None,
    ):
        self.root = Path(root)
        self.config_source = Path(config)
        try:
            self.attempt_id = validate_attempt_id(attempt_id) if attempt_id is not None else None
        except ValueError as exc:
            raise IsolatedRuntimeError(str(exc)) from exc
        self.attempt_root = (
            self.root / "attempts" / self.attempt_id
            if self.attempt_id is not None else self.root
        )
        self.sid = candidate_sid
        self.rule_sha256 = candidate_rule_sha256
        self.config = (
            self.attempt_root / "suricata.yaml"
            if self.attempt_id is not None else self.config_source
        )
        self.attack_pcap = Path(attack_pcap)
        self.normal_pcap = Path(normal_pcap)
        self.attack_sha256 = attack_sha256
        self.normal_sha256 = normal_sha256
        self.negative_pcaps = tuple(Path(path) for path in negative_pcaps)
        self.negative_sha256s = tuple(negative_sha256s)
        self.probe_plan = tuple(dict(probe) for probe in probe_plan)
        self.deadline_monotonic = deadline_monotonic
        self.latency_trace = latency_trace
        self.require_rollback_calibration = bool(require_rollback_calibration)
        self.expected_acl_operation_plan = expected_acl_operation_plan
        self.admitted_plan = admitted_plan
        self.signed_activation_budget_seconds = signed_activation_budget_seconds
        self.rollback_reload_samples = ()
        self.rollback_reserve_seconds = None
        self.activation_window_started_monotonic = None
        self.activation_window_deadline_monotonic = None
        self.activation_window_started_at = None
        self.activation_window_ended_monotonic = None
        self.activation_window_ended_at = None
        self.activation_window_elapsed_seconds = None
        self.activation_window_within_limit = None
        self.suricata = str(suricata)
        self.suricatasc = str(suricatasc)
        self.tcpreplay = str(tcpreplay)
        self.service_user = SERVICE_USER
        self.service_group = SERVICE_GROUP
        self.expected_uid = SERVICE_UID
        self.expected_gid = SERVICE_GID
        self.service_account = None
        self._acl_paths = None
        self._acl_transaction = None
        self._referenced_files = ()
        self.socket_path = self.attempt_root / "runtime" / "lab-suricata.socket"
        self.pidfile = self.attempt_root / "runtime" / "lab-suricata.pid"
        self.active_rules = self.attempt_root / "rules" / "active.rules"
        self.logdir = self.attempt_root / "logs"
        self.validation_logdir = self.attempt_root / "validation-logs"
        self.diagnostic_path = self.attempt_root / "logs" / "runtime-diagnostics.jsonl"
        try:
            validate_unix_socket_path(self.socket_path)
        except ValueError as exc:
            raise IsolatedRuntimeError(str(exc)) from exc
        self.process = None
        self._output_collectors = []
        self._old_rules = None
        self._activated = False
        self.activation_attempted = False
        self.rollback_attempted = False
        self.rollback_verified = False
        self.post_rollback_verified = False
        self.failure_phase = None
        self.primary_failure_phase = None
        self.primary_failure_reason = None
        self._last_attack_eve = ""
        self.probe_results = []
        self._last_probe_stats = None
        self._preflight_complete = False
        if not defer_preflight:
            self._preflight()
            self._preflight_complete = True

    def prepare_attempt(self) -> None:
        """Stage B: materialize the already admitted, exclusive attempt."""
        if self._preflight_complete:
            raise IsolatedRuntimeError("runtime attempt was already prepared")
        self._preflight()
        self._preflight_complete = True

    def _check_deadline(self):
        if self.deadline_monotonic is not None and time.monotonic() >= self.deadline_monotonic:
            raise IsolatedRuntimeError("Isolated runtime deadline exceeded")

    @property
    def activation_elapsed_seconds(self) -> float | None:
        started = getattr(self, "activation_window_started_monotonic", None)
        if started is None:
            return None
        ended = getattr(self, "activation_window_ended_monotonic", None)
        return max(0.0, (ended if ended is not None else time.monotonic()) - started)

    def _check_activation_deadline(self):
        self._check_deadline()
        deadline = getattr(self, "activation_window_deadline_monotonic", None)
        ended = getattr(self, "activation_window_ended_monotonic", None)
        if deadline is not None and ended is None and time.monotonic() >= deadline:
            raise IsolatedRuntimeError("Candidate activation window deadline exceeded")

    def _begin_activation_window(self):
        if getattr(self, "activation_window_started_monotonic", None) is not None:
            raise IsolatedRuntimeError("Candidate activation window already started")
        self._check_deadline()
        started = time.monotonic()
        self.activation_window_started_monotonic = started
        signed_budget = self.signed_activation_budget_seconds
        if type(signed_budget) not in (int, float) or not math.isfinite(signed_budget) or not 0 < signed_budget <= ACTIVATION_WINDOW_SECONDS:
            raise IsolatedRuntimeError("signed active-phase budget is missing or invalid")
        self.activation_window_deadline_monotonic = started + signed_budget
        self.activation_window_started_at = datetime.now(timezone.utc).isoformat()
        self._record_diagnostic(
            "activation_window", status="started",
            max_activation_seconds=signed_budget,
            activation_window_started_at=self.activation_window_started_at,
        )

    def _end_activation_window(self):
        if getattr(self, "activation_window_started_monotonic", None) is None:
            return False
        if getattr(self, "activation_window_ended_monotonic", None) is not None:
            return bool(self.activation_window_within_limit)
        ended = time.monotonic()
        self.activation_window_ended_monotonic = ended
        self.activation_window_ended_at = datetime.now(timezone.utc).isoformat()
        self.activation_window_elapsed_seconds = max(
            0.0, ended - self.activation_window_started_monotonic,
        )
        self.activation_window_within_limit = bool(
            self.activation_window_elapsed_seconds <= ACTIVATION_WINDOW_SECONDS
            and ended <= self.activation_window_deadline_monotonic
            and (
                self.deadline_monotonic is None or ended <= self.deadline_monotonic
            )
        )
        self._record_diagnostic(
            "activation_window",
            status="verified" if self.activation_window_within_limit else "failed",
            activation_elapsed_seconds=self.activation_window_elapsed_seconds,
            activation_window_ended_at=self.activation_window_ended_at,
        )
        return self.activation_window_within_limit

    def _measure_bool(self, name: str, component: str, operation) -> bool:
        if self.latency_trace is None:
            return operation()
        with self.latency_trace.stage(name, component=component):
            result = operation()
        if result is False:
            self.latency_trace.stages[-1].update({
                "status": "error",
                "error_type": "operation_returned_false",
            })
        return result

    def _preflight(self) -> None:
        if not is_verified_vm1_host():
            raise IsolatedRuntimeError("Wrong host or ens33 address; isolated VM1 only")
        try:
            require_root_operator_if_supported()
            self.service_account = lookup_service_account(
                self.service_user, self.service_group,
            )
        except PrivilegeSeparationError as exc:
            raise IsolatedRuntimeError(str(exc)) from exc
        if not self.root.is_dir() or self.root.is_symlink():
            raise IsolatedRuntimeError("Exact isolated runtime root is missing/unsafe")
        if self.attempt_id is None:
            raise IsolatedRuntimeError("Attempt-specific evidence identifier is required")
        if not Path("/sys/class/net/lo").exists():
            raise IsolatedRuntimeError("Loopback interface is unavailable")
        self._prepare_attempt_namespace()
        _config_safe(self.config, self.root)
        self._validate_isolated_configuration()
        if len(self.negative_pcaps) != len(self.negative_sha256s):
            raise IsolatedRuntimeError("Negative-control PCAP/hash counts differ")
        pinned_pcaps = [
            (self.attack_pcap, self.attack_sha256),
            (self.normal_pcap, self.normal_sha256),
            *zip(self.negative_pcaps, self.negative_sha256s),
        ]
        for probe in self.probe_plan:
            if not isinstance(probe.get("case"), str) or probe.get("label") not in ("ATTACK", "NORMAL"):
                raise IsolatedRuntimeError("Invalid signed probe plan")
            pinned_pcaps.append((Path(probe["path"]), probe.get("pcap_sha256")))
        for file, expected in pinned_pcaps:
            if file.is_symlink() or not file.is_file() or sha256_file(file) != expected:
                raise IsolatedRuntimeError("Pinned replay PCAP is missing or changed")
        for executable in (self.suricata, self.suricatasc, self.tcpreplay):
            if not Path(executable).is_file():
                raise IsolatedRuntimeError("Required preinstalled tool not available")
        version = _run([self.suricata, "-V"], timeout=20, deadline_monotonic=self.deadline_monotonic).stdout
        if "8.0.3" not in version:
            raise IsolatedRuntimeError("Suricata 8.0.3 is required")
        if self.socket_path.exists() or self.pidfile.exists():
            raise IsolatedRuntimeError("Isolated socket or PID exists; refuse shared runtime")
        for directory in (
            self.socket_path.parent, self.active_rules.parent, self.logdir,
            self.validation_logdir,
        ):
            if directory.is_symlink():
                raise IsolatedRuntimeError("Symlink directory in isolated runtime")
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.active_rules.exists():
            raise IsolatedRuntimeError("Unexpected existing isolated ruleset; refuse overwrite")
        try:
            configuration = yaml.safe_load(self.config.read_text(encoding="utf-8"))
            self._referenced_files = referenced_configuration_files(
                configuration, self.config, allowed_root=self.attempt_root,
            )
            runtime_output_files = runtime_output_paths(configuration, self.logdir)
            self._acl_paths = AttemptAccessPaths(
                attempt_root=self.attempt_root, runtime_dir=self.socket_path.parent,
                rules_dir=self.active_rules.parent, active_rules=self.active_rules,
                logs_dir=self.logdir, effective_config=self.config,
                referenced_files=self._referenced_files,
                runtime_output_files=runtime_output_files,
            )
            actual_acl_plan = plan_acl_operations(self._acl_paths, active_rules_replacements=2)
            if self.require_rollback_calibration and not isinstance(self.expected_acl_operation_plan, dict):
                raise PrivilegeSeparationError("signed exact ACL operation plan is required")
            if self.expected_acl_operation_plan is not None and actual_acl_plan != self.expected_acl_operation_plan:
                raise PrivilegeSeparationError("effective runtime ACL operation plan differs from signed budget")
            runtime_output_files = prepare_runtime_output_files(configuration, self.logdir)
            if runtime_output_files != self._acl_paths.runtime_output_files:
                raise PrivilegeSeparationError("runtime output plan changed before ACL application")
            self._acl_transaction = apply_attempt_acls(
                self._acl_paths, username=self.service_user,
                deadline_monotonic=self.deadline_monotonic,
            )
        except (OSError, UnicodeError, yaml.YAMLError, PrivilegeSeparationError) as exc:
            raise IsolatedRuntimeError("Attempt ACL preparation failed closed") from exc

    def _prepare_attempt_namespace(self) -> None:
        """Create one exclusive runtime evidence namespace without touching prior attempts."""
        if self.attempt_id is None:
            raise IsolatedRuntimeError("Attempt-specific evidence identifier is required")
        try:
            validate_attempt_namespace(self.root, self.attempt_id)
        except ValueError as exc:
            raise IsolatedRuntimeError(str(exc)) from exc
        if self.config_source.is_symlink() or not self.config_source.is_file():
            raise IsolatedRuntimeError("Isolated configuration template is missing or unsafe")
        _config_safe(self.config_source, self.root)

        admitted_plan = getattr(self, "admitted_plan", None)
        expected_dependencies = None
        if admitted_plan is not None:
            if not isinstance(admitted_plan, dict) or not isinstance(
                admitted_plan.get("dependency_inventory"), list
            ) or not isinstance(admitted_plan.get("materialized_dependency_inventory"), (list, tuple)):
                raise IsolatedRuntimeError("Dependency-bound runtime admission is required")
            expected_dependencies = admitted_plan["dependency_inventory"]
            try:
                template = yaml.safe_load(self.config_source.read_text(encoding="utf-8"))
                current_dependencies = _configuration_dependency_inventory(
                    template, self.config_source, allowed_root=self.root,
                )
            except (OSError, UnicodeError, TypeError, ValueError, yaml.YAMLError) as exc:
                raise IsolatedRuntimeError("Could not verify configuration dependencies before materialization") from exc
            if current_dependencies != expected_dependencies:
                raise IsolatedRuntimeError("Configuration dependency changed after admission")

        attempts = self.root / "attempts"
        attempts.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.attempt_root.exists() or self.attempt_root.is_symlink():
            raise IsolatedRuntimeError("Attempt evidence namespace already exists; refuse reuse")
        self.attempt_root.mkdir(mode=0o700)
        for directory in (
            self.socket_path.parent, self.active_rules.parent, self.logdir,
            self.validation_logdir,
        ):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)

        try:
            template = yaml.safe_load(self.config_source.read_text(encoding="utf-8"))
            confined, _references, materialized_dependencies = confine_configuration_references(
                template, self.config_source, attempt_root=self.attempt_root,
                allowed_root=self.root, return_dependencies=True,
                return_materialized_inventory=True,
            )
            if expected_dependencies is not None:
                _verify_materialized_dependencies(
                    materialized_dependencies, config_source=self.config_source,
                    allowed_root=self.root, attempt_root=self.attempt_root,
                )
                if materialized_dependencies != admitted_plan["materialized_dependency_inventory"]:
                    raise IsolatedRuntimeError("Materialized dependency plan changed after admission")
            effective = generate_effective_suricata_configuration(
                confined, active_rules=self.active_rules, socket_path=self.socket_path,
            )
            effective_hash = hashlib.sha256(effective.encode("utf-8")).hexdigest()
            admitted_plan = getattr(self, "admitted_plan", None)
            if admitted_plan is not None and effective_hash != admitted_plan.get("effective_config_sha256"):
                raise IsolatedRuntimeError("materialized effective configuration differs from pure admission plan")
            _atomic(self.config, effective.encode("utf-8"))
        except (OSError, UnicodeError, TypeError, ValueError, yaml.YAMLError, PrivilegeSeparationError) as exc:
            raise IsolatedRuntimeError("Could not create effective attempt configuration") from exc

    def _validate_isolated_configuration(self) -> None:
        try:
            configuration = yaml.safe_load(self.config.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            raise IsolatedRuntimeError("Invalid isolated Suricata configuration") from exc
        try:
            validate_isolated_configuration(
                configuration, active_rules=self.active_rules,
                socket_path=self.socket_path,
            )
        except ValueError as exc:
            raise IsolatedRuntimeError(str(exc)) from exc

    def _record_diagnostic(self, phase: str, **details) -> None:
        """Append bounded, redacted structured diagnostics; never mask the failure."""
        if details.get("status") == "failed":
            if getattr(self, "failure_phase", None) is None:
                self.failure_phase = phase
            if getattr(self, "primary_failure_phase", None) is None:
                self.primary_failure_phase = phase
                self.primary_failure_reason = str(details.get("error", "unknown failure"))
        try:
            self.diagnostic_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if self.diagnostic_path.exists() and self.diagnostic_path.stat().st_size >= DIAGNOSTIC_MAX_BYTES:
                return
            record = {
                "timestamp": time.time(),
                "phase": phase,
                **{key: _redact_diagnostic(value) if not isinstance(value, (bool, int, float)) else value
                   for key, value in details.items()},
            }
            line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
            remaining = DIAGNOSTIC_MAX_BYTES - self.diagnostic_path.stat().st_size if self.diagnostic_path.exists() else DIAGNOSTIC_MAX_BYTES
            if len(line.encode("utf-8")) > remaining:
                return
            with self.diagnostic_path.open("a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
        except (OSError, UnicodeError, TypeError, ValueError):
            return

    def _process_output(self) -> dict:
        collectors = getattr(self, "_output_collectors", [])
        return {
            "stdout": collectors[0].text() if len(collectors) > 0 else "",
            "stderr": collectors[1].text() if len(collectors) > 1 else "",
        }

    def _close_process_output(self) -> dict:
        collectors = getattr(self, "_output_collectors", [])
        for collector in collectors:
            collector.close()
        return self._process_output()

    def _daemon_arguments(self) -> list[str]:
        """Build live arguments without selecting Suricata's UNIX_SOCKET run mode."""
        return [
            self.suricata, "-c", str(self.config), "-l", str(self.logdir), "--af-packet=lo",
            "--pidfile", str(self.pidfile), "--init-errors-fatal", "-k", "none",
            f"--user={getattr(self, 'service_user', SERVICE_USER)}",
            f"--group={getattr(self, 'service_group', SERVICE_GROUP)}",
        ]

    def _replace_active_rules(self, data: bytes) -> None:
        if getattr(self, "_acl_paths", None) is None:
            _atomic(self.active_rules, data)
            return
        atomic_replace_with_acl(
            self.active_rules, data, username=self.service_user,
            transaction=getattr(self, "_acl_transaction", None),
            deadline_monotonic=self.deadline_monotonic,
        )

    def _terminate_child(self, *, phase_deadline=None) -> bool:
        process = self.process
        if process is None or process.poll() is not None:
            return True
        now = time.monotonic()
        termination_deadline = now + 10.0
        for deadline in (phase_deadline, getattr(self, "deadline_monotonic", None)):
            if deadline is not None:
                termination_deadline = min(termination_deadline, deadline)
        wait_timeout = max(0.0, min(5.0, termination_deadline - now))
        try:
            process.terminate()
            if wait_timeout <= 0:
                process.kill()
                return process.poll() is not None
            process.wait(timeout=wait_timeout)
        except (OSError, subprocess.TimeoutExpired):
            try:
                process.kill()
                wait_timeout = max(0.0, min(5.0, termination_deadline - time.monotonic()))
                if wait_timeout <= 0:
                    return process.poll() is not None
                process.wait(timeout=wait_timeout)
            except (OSError, subprocess.TimeoutExpired):
                return False
        return process.poll() is not None

    def _wait_for_privilege_drop(self, timeout: float = 15.0):
        """Wait for Suricata's documented post-initialization privilege drop."""
        if self.process is None:
            raise IsolatedRuntimeError("Suricata child is not started")
        deadline = time.monotonic() + max(0.0, timeout)
        last_error = None
        last_identity = None

        def identity_details(identity=None, error=None):
            details = {"pid": self.process.pid}
            if identity is not None:
                details.update({
                    "state": identity.state,
                    "uid_fields": identity.uid_fields,
                    "gid_fields": identity.gid_fields,
                    "supplementary_groups": identity.groups,
                    "cap_eff": identity.cap_eff,
                })
            if error is not None:
                details["identity_parser_error"] = str(error)
                observed = getattr(error, "observed_fields", {})
                if observed:
                    details.update(observed)
            return details

        while True:
            exit_status = self.process.poll()
            if exit_status is not None:
                self._record_diagnostic(
                    "startup", status="failed", error="daemon exited before privilege drop",
                    exit_status=exit_status, **identity_details(last_identity, last_error),
                )
                raise IsolatedRuntimeError("Suricata child exited before privilege drop")
            try:
                identity = read_process_identity(self.process.pid)
            except PrivilegeSeparationError as exc:
                identity = None
                last_error = exc
            if identity is not None:
                last_identity = identity
                if identity.is_expected(self.expected_uid, self.expected_gid):
                    self._record_diagnostic(
                        "startup", status="identity-verified", **identity_details(identity),
                    )
                    return identity
                if not identity.all_root:
                    detail = "unexpected non-root process identity"
                    self._record_diagnostic(
                        "startup", status="failed", error=detail,
                        **identity_details(identity),
                    )
                    if not self._terminate_child():
                        self._record_diagnostic(
                            "cleanup", status="failed",
                            error="identity-mismatch child termination unverified",
                        )
                    raise IsolatedRuntimeError(
                        f"Suricata child identity verification failed: {detail}"
                    )
            if time.monotonic() >= deadline:
                detail = str(last_error or "Suricata process remained privileged")
                details = identity_details(last_identity, last_error)
                details.update({
                    "error": "privilege drop timeout",
                    "first_causal_error": detail,
                    "exit_status": self.process.poll(),
                })
                self._record_diagnostic(
                    "startup", status="failed", **details,
                )
                if not self._terminate_child():
                    self._record_diagnostic(
                        "cleanup", status="failed",
                        error="privilege-drop timeout child termination unverified",
                    )
                raise IsolatedRuntimeError(
                    "Suricata privilege drop timeout; child identity was not accepted"
                )
            time.sleep(0.25)

    def _validation_rule_arguments(self, temporary: Path) -> list[str]:
        return [
            self.suricata, "-T", "--init-errors-fatal", "-c", str(self.config),
            "-S", str(temporary), "-l", str(self.validation_logdir),
        ]

    def _command(
        self, command: str, *, enforce_activation=True, timeout_seconds=None,
        phase_deadline=None,
    ) -> object:
        if enforce_activation:
            self._check_activation_deadline()
        else:
            self._check_deadline()
        command_deadline = self.deadline_monotonic
        activation_deadline = getattr(self, "activation_window_deadline_monotonic", None)
        if (
            enforce_activation and activation_deadline is not None
            and getattr(self, "activation_window_ended_monotonic", None) is None
        ):
            command_deadline = (
                activation_deadline if command_deadline is None
                else min(command_deadline, activation_deadline)
            )
        if timeout_seconds is None:
            timeout_seconds = SOCKET_STARTUP_COMMAND_TIMEOUT_SECONDS
        if type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise IsolatedRuntimeError("invalid Suricata socket command deadline")
        command_deadline = command_deadline if phase_deadline is None else min(
            command_deadline, phase_deadline
        ) if command_deadline is not None else phase_deadline
        try:
            result = _run([
                self.suricatasc, "-c", command, str(self.socket_path)
            ], timeout=float(timeout_seconds),
                deadline_monotonic=command_deadline, cwd=self.attempt_root)
        except IsolatedRuntimeError as exc:
            self._record_diagnostic("socket", status="failed", command=command, error=str(exc))
            raise
        try:
            return self._parse_socket_response(result.stdout)
        except IsolatedRuntimeError as exc:
            self._record_diagnostic(
                "socket", status="failed", command=command, error=str(exc),
                stdout=result.stdout,
            )
            raise

    @staticmethod
    def _parse_socket_response(stdout: str) -> object:
        try:
            output = json.loads(stdout)
        except (TypeError, ValueError) as exc:
            raise IsolatedRuntimeError("Suricata socket returned invalid JSON") from exc
        if not isinstance(output, dict) or output.get("return") != "OK" or "message" not in output:
            raise IsolatedRuntimeError("Suricata UNIX command failed or returned an incomplete response")
        return output["message"]

    def _rules_loaded(
        self, exact: int, *, enforce_activation=True, timeout_seconds=None,
        phase_deadline=None,
    ) -> bool:
        """Require authoritative runtime counts, not merely a rule file on disk."""
        command_args = {}
        if timeout_seconds is not None:
            command_args["timeout_seconds"] = timeout_seconds
        if phase_deadline is not None:
            command_args["phase_deadline"] = phase_deadline
        if enforce_activation:
            stats = self._command("ruleset-stats", **command_args)
        else:
            stats = self._command("ruleset-stats", enforce_activation=False, **command_args)
        valid_stats = (
            isinstance(stats, list)
            and len(stats) == 1
            and isinstance(stats[0], dict)
            and all(
                type(stats[0].get(key)) is int and stats[0][key] >= 0
                for key in ("rules_loaded", "rules_failed", "rules_skipped")
            )
        )
        if valid_stats:
            observed = stats[0]
            if observed["rules_loaded"] == exact and not observed["rules_failed"] and not observed["rules_skipped"]:
                return True
            error = (
                "active ruleset count mismatch"
                if observed["rules_loaded"] != exact
                else "active ruleset has failed or skipped rules"
            )
        else:
            error = "invalid ruleset stats response"
        self._record_diagnostic(
            "ruleset_verification", status="failed", error=error,
            expected_rules_loaded=exact, observed_ruleset_stats=stats,
        )
        return False

    def _start(self) -> None:
        self._check_deadline()
        if self.process is not None:
            raise IsolatedRuntimeError("Isolated daemon already owned")
        self._old_rules = b"# no active candidate rules in this isolated test\n"
        self._replace_active_rules(self._old_rules)
        arguments = self._daemon_arguments()
        self._record_diagnostic("startup", status="started", arguments=arguments)
        try:
            self.process = subprocess.Popen(
                arguments, cwd=self.attempt_root, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
            )
            self._output_collectors = [
                _BoundedProcessOutput(getattr(self.process, "stdout", None)),
                _BoundedProcessOutput(getattr(self.process, "stderr", None)),
            ]
        except (OSError, ValueError) as exc:
            self._record_diagnostic("startup", status="failed", error=str(exc))
            raise IsolatedRuntimeError("Suricata startup initialization failed") from exc
        if self.process.poll() is not None:
            output = self._close_process_output()
            self._record_diagnostic(
                "startup", status="failed", exit_status=self.process.poll(), **output,
            )
            raise IsolatedRuntimeError("Suricata startup failed: daemon exited during initialization")
        identity_timeout = 15.0
        if getattr(self, "deadline_monotonic", None) is not None:
            identity_timeout = min(
                identity_timeout,
                max(0.0, self.deadline_monotonic - time.monotonic()),
            )
        try:
            self._wait_for_privilege_drop(timeout=identity_timeout)
        except IsolatedRuntimeError as exc:
            output = self._close_process_output()
            self._record_diagnostic(
                "startup", status="failed", error=str(exc),
                exit_status=self.process.poll(), **output,
            )
            raise
        last_error = None
        socket_deadline = time.monotonic() + 10.0
        if getattr(self, "deadline_monotonic", None) is not None:
            socket_deadline = min(socket_deadline, self.deadline_monotonic)
        while time.monotonic() < socket_deadline:
            self._check_deadline()
            if self.process.poll() is not None:
                output = self._close_process_output()
                self._record_diagnostic(
                    "startup", status="failed", exit_status=self.process.poll(), **output,
                )
                raise IsolatedRuntimeError("Suricata startup failed: daemon exited during initialization")
            if self.socket_path.exists():
                try:
                    verify_attempt_socket_path(self.socket_path, self.attempt_root)
                    version = self._command(
                        "version", timeout_seconds=SOCKET_STARTUP_COMMAND_TIMEOUT_SECONDS,
                        phase_deadline=socket_deadline,
                    )
                    if "8.0.3" in str(version):
                        mode = self._command(
                            "capture-mode", timeout_seconds=SOCKET_STARTUP_COMMAND_TIMEOUT_SECONDS,
                            phase_deadline=socket_deadline,
                        )
                        if "AF_PACKET" not in str(mode):
                            raise IsolatedRuntimeError("Wrong isolated capture mode")
                        if not self._rules_loaded(
                            0, timeout_seconds=SOCKET_STARTUP_COMMAND_TIMEOUT_SECONDS,
                            phase_deadline=socket_deadline,
                        ):
                            raise IsolatedRuntimeError("Isolated baseline is not an empty ruleset")
                        self._record_diagnostic("startup", status="ready", capture_mode=str(mode))
                        return
                except IsolatedRuntimeError as exc:
                    last_error = exc
            time.sleep(0.25)
        output = self._process_output()
        self._record_diagnostic(
            "startup", status="failed", error=str(last_error or "socket was not ready"), **output,
        )
        if not self._terminate_child():
            self._record_diagnostic(
                "cleanup", status="failed",
                error="socket-readiness timeout child termination unverified",
            )
        raise IsolatedRuntimeError(
            f"Isolated UNIX socket was not ready: {last_error or 'startup timeout'}"
        )

    def _pcap_probe(self, file: Path, *, expect_alert: bool, case=None, label=None, scenario=None, phase="active") -> bool:
        stage_name = f"probe_{phase}_{case or file.stem}"
        return self._measure_bool(
            stage_name, "runtime", lambda: self._pcap_probe_impl(
                file, expect_alert=expect_alert, case=case, label=label,
                scenario=scenario, phase=phase,
            ),
        )

    @staticmethod
    def _eve_timestamp(record):
        value = record.get("timestamp")
        if not isinstance(value, str):
            raise ValueError("EVE timestamp is missing")
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("EVE timestamp has no timezone")
        return parsed.astimezone(timezone.utc)

    @staticmethod
    def _eve_records(path: Path, offset: int):
        """Read only newline-terminated JSONL records, retaining a partial tail."""
        if not path.is_file():
            return [], offset, offset
        with path.open("rb") as stream:
            stream.seek(offset)
            data = stream.read()
        records = []
        consumed = 0
        for line in data.splitlines(keepends=True):
            if not line.endswith(b"\n"):
                break
            consumed += len(line)
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except (UnicodeError, ValueError) as exc:
                raise ValueError("malformed complete EVE JSON record") from exc
            if not isinstance(record, dict):
                raise ValueError("EVE record is not an object")
            records.append((record, offset + consumed))
        return records, offset + consumed, offset + len(data)

    @classmethod
    def _stats_counters(cls, record):
        if record.get("event_type") != "stats":
            return None
        stats = record.get("stats")
        if not isinstance(stats, dict):
            raise ValueError("stats event body is missing")
        counters = {}
        for name, section in (("capture.kernel_packets", "capture"), ("decoder.pkts", "decoder")):
            value = stats.get(section, {}).get(name.split(".", 1)[1]) if isinstance(stats.get(section), dict) else None
            if type(value) is not int or value < 0:
                raise ValueError(f"stats counter {name} is missing or invalid")
            counters[name] = value
        return counters

    def _configured_stats_interval(self) -> float:
        """Read the effective YAML stats cadence used to bound EVE freshness."""
        try:
            configuration = yaml.safe_load(Path(self.config).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            raise ValueError("effective Suricata configuration is unavailable for stats freshness") from exc
        stats = configuration.get("stats") if isinstance(configuration, dict) else None
        interval = stats.get("interval") if isinstance(stats, dict) else None
        if type(interval) not in (int, float) or not math.isfinite(interval) or interval <= 0:
            raise ValueError("effective Suricata stats.interval must be a finite positive number")
        return float(interval)

    @staticmethod
    def _pcap_flow_set(path: Path):
        """Return canonical bidirectional IPv4 TCP/UDP flows from a classic PCAP."""
        digest = sha256_file(path)
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest or len(raw) < 24:
            raise ValueError("probe PCAP changed or is truncated")
        magic = raw[:4]
        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">" if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d") else None
        if endian is None:
            raise ValueError("unsupported probe PCAP format")
        linktype = struct.unpack_from(endian + "I", raw, 20)[0]
        if linktype != 1:
            raise ValueError("probe PCAP link type is not Ethernet")
        flows, pos = set(), 24
        while pos < len(raw):
            if len(raw) - pos < 16:
                raise ValueError("truncated probe PCAP packet header")
            _, _, caplen, wirelen = struct.unpack_from(endian + "IIII", raw, pos)
            pos += 16
            if caplen > wirelen or pos + caplen > len(raw):
                raise ValueError("truncated probe PCAP packet")
            frame = raw[pos:pos + caplen]
            pos += caplen
            if len(frame) < 14:
                raise ValueError("truncated Ethernet frame in probe PCAP")
            if struct.unpack_from("!H", frame, 12)[0] != 0x0800:
                raise ValueError("probe PCAP contains an unsupported Ethernet protocol")
            ip = frame[14:]
            if len(ip) < 20 or ip[0] >> 4 != 4:
                raise ValueError("probe PCAP contains a truncated or unsupported IP packet")
            ihl = (ip[0] & 15) * 4
            if ihl < 20 or len(ip) < ihl:
                raise ValueError("malformed IPv4 packet in probe PCAP")
            total_len = struct.unpack_from("!H", ip, 2)[0]
            if total_len < ihl or total_len > len(ip):
                raise ValueError("truncated IPv4 payload in probe PCAP")
            proto = ip[9]
            if proto not in (6, 17):
                raise ValueError("probe PCAP contains an unsupported transport protocol")
            if struct.unpack_from("!H", ip, 6)[0] & 0x3fff:
                raise ValueError("fragmented probe packet cannot be correlated")
            if len(ip) < ihl + 4:
                raise ValueError("truncated transport header in probe PCAP")
            src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
            sport, dport = struct.unpack_from("!HH", ip, ihl)
            ends = sorted(((src, sport), (dst, dport)))
            flows.add((proto, ends[0][0], ends[0][1], ends[1][0], ends[1][1]))
        if not flows:
            raise ValueError("probe PCAP has no correlatable TCP/UDP flows")
        return digest, flows

    @staticmethod
    def _pcap_packet_count(path: Path, *, expected_sha256: str | None = None) -> int:
        raw = Path(path).read_bytes()
        if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ValueError("activation budget PCAP hash mismatch while counting packets")
        magic = raw[:4]
        endian = (
            "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
            else ">" if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d")
            else None
        )
        if endian is None or len(raw) < 24:
            raise ValueError("activation budget requires a complete classic PCAP")
        count, pos = 0, 24
        while pos < len(raw):
            if len(raw) - pos < 16:
                raise ValueError("activation budget found a truncated PCAP packet header")
            _, _, caplen, wirelen = struct.unpack_from(endian + "IIII", raw, pos)
            pos += 16
            if caplen > wirelen or pos + caplen > len(raw):
                raise ValueError("activation budget found a truncated PCAP packet")
            pos += caplen
            count += 1
        if count < 1:
            raise ValueError("activation budget PCAP has no packets")
        return count

    def _probe_budget_seconds(self, probe) -> float:
        path = Path(probe["path"])
        expected_hash = probe.get("pcap_sha256")
        if not isinstance(expected_hash, str) or sha256_file(path) != expected_hash:
            raise IsolatedRuntimeError("activation budget PCAP hash mismatch")
        replay_seconds = calculate_replay_timeout(
            self._pcap_packet_count(path, expected_sha256=expected_hash),
        )
        baseline_seconds = min(PROBE_BASELINE_SECONDS, self._configured_stats_interval())
        return baseline_seconds + PROBE_OBSERVATION_SECONDS + replay_seconds

    def _calibrate_rollback_reserve(self):
        samples = []
        calibration_deadline = time.monotonic() + CALIBRATION_TOTAL_SECONDS
        if self.deadline_monotonic is not None:
            calibration_deadline = min(calibration_deadline, self.deadline_monotonic)
        for _ in range(ROLLBACK_CALIBRATION_SAMPLES):
            self._check_deadline()
            started = time.monotonic()
            self._command(
                "ruleset-reload-rules", enforce_activation=False,
                timeout_seconds=SOCKET_CALIBRATION_COMMAND_TIMEOUT_SECONDS,
                phase_deadline=calibration_deadline,
            )
            if not self._rules_loaded(
                0, enforce_activation=False,
                timeout_seconds=SOCKET_CALIBRATION_COMMAND_TIMEOUT_SECONDS,
                phase_deadline=calibration_deadline,
            ):
                raise IsolatedRuntimeError("empty ruleset reload calibration did not verify")
            if not self._rules_loaded(
                0, enforce_activation=False,
                timeout_seconds=SOCKET_CALIBRATION_COMMAND_TIMEOUT_SECONDS,
                phase_deadline=calibration_deadline,
            ):
                raise IsolatedRuntimeError("empty ruleset verification calibration did not verify")
            samples.append(max(0.0, time.monotonic() - started))
            if time.monotonic() > calibration_deadline:
                raise IsolatedRuntimeError("rollback calibration exceeded its 18-second deadline")
        self.rollback_reload_samples = tuple(samples)
        maximum = max(samples)
        self.rollback_reserve_seconds = max(
            ROLLBACK_RESERVE_FLOOR_SECONDS,
            maximum * ROLLBACK_RESERVE_FACTOR,
        )
        self._record_diagnostic(
            "rollback_timing_calibration", status="measured",
            sample_count=len(samples), min_seconds=min(samples),
            median_seconds=statistics.median(samples), max_seconds=maximum,
            reserve_seconds=self.rollback_reserve_seconds,
            reserve_factor=ROLLBACK_RESERVE_FACTOR,
            reserve_floor_seconds=ROLLBACK_RESERVE_FLOOR_SECONDS,
        )

    def _activation_plan_seconds(self, start_index=0) -> float:
        if not self.probe_plan:
            return 0.0
        return sum(
            self._probe_budget_seconds(probe)
            for probe in self.probe_plan[start_index:]
        )

    def _ensure_activation_budget(self, *, calibrate=True):
        if self.require_rollback_calibration and calibrate:
            self._calibrate_rollback_reserve()
        reserve = self.rollback_reserve_seconds if calibrate else ROLLBACK_PHASE_BUDGET_SECONDS
        if type(reserve) not in (int, float) or not math.isfinite(reserve) or reserve <= 0:
            raise IsolatedRuntimeError("rollback reserve is unavailable")
        if reserve > ROLLBACK_PHASE_BUDGET_SECONDS:
            raise IsolatedRuntimeError("measured rollback reserve exceeds the signed rollback budget")
        reload_allowance = 2 * SOCKET_CANDIDATE_COMMAND_TIMEOUT_SECONDS
        acl_plan = getattr(self, "expected_acl_operation_plan", None) or {}
        active_acl_seconds = (
            acl_plan.get("active_rules_replacement_operations", 0)
            * ACL_SUBPROCESS_TIMEOUT_SECONDS
        )
        required = reload_allowance + self._activation_plan_seconds() + active_acl_seconds + reserve
        signed_available = self.signed_activation_budget_seconds
        if type(signed_available) not in (int, float) or not math.isfinite(signed_available):
            raise IsolatedRuntimeError("signed active-phase budget is unavailable")
        available = min(ACTIVATION_WINDOW_SECONDS, signed_available)
        if self.deadline_monotonic is not None:
            available = min(available, self.deadline_monotonic - time.monotonic())
        self._record_diagnostic(
            "activation_budget", status="measured",
            required_seconds=required, available_seconds=max(0.0, available),
            active_probe_count=len(self.probe_plan),
            candidate_reload_and_verify_allowance_seconds=reload_allowance,
            candidate_reload_budget_source="two_socket_command_timeout_ceilings",
            active_rules_acl_replacement_budget_seconds=active_acl_seconds,
            signed_activation_budget_seconds=signed_available,
            rollback_reserve_seconds=reserve,
        )
        if required > available:
            raise IsolatedRuntimeError(
                "insufficient activation or authorization time for active probes and rollback reserve"
            )

    @staticmethod
    def _eve_flow_tuple(record):
        try:
            proto = {"TCP": 6, "UDP": 17}.get(record.get("proto", "").upper())
            if proto is None:
                return None
            ends = sorted(((str(record["src_ip"]), int(record["src_port"])), (str(record["dest_ip"]), int(record["dest_port"]))))
            if any(not 0 <= p <= 65535 for _, p in ends):
                return None
            return (proto, ends[0][0], ends[0][1], ends[1][0], ends[1][1])
        except (KeyError, TypeError, ValueError, AttributeError):
            return None

    def _pcap_probe_impl(self, file: Path, *, expect_alert: bool, case=None, label=None, scenario=None, phase="active") -> bool:
        started = time.monotonic()
        result = {
            "case": case, "label": label, "scenario": scenario, "phase": phase,
            "pcap_sha256": None, "expected_alert": expect_alert,
            "candidate_alerts": 0, "result": False, "outcome": "FAIL",
            "failure_reason": "probe_observation_incomplete", "traffic_proof": None,
            "evidence_correlation_id": None,
            "counter_baseline": None, "counter_delta": None,
            "counter_baseline_eve_offset": None,
            "baseline_source": None, "baseline_age_seconds": None,
            "stats_interval_seconds": None, "baseline_max_age_seconds": None,
            "eve_offset_start": None, "eve_offset_end": None,
            "replay_started_at": None, "replay_ended_at": None,
            "observation_started_at": None,
            "observation_ended_at": None, "clock_type": "monotonic",
        }
        candidate_alerts = 0
        candidate_alert_flow_ids = set()
        candidate_alert_events = []
        eve = self.logdir / "eve.json"
        try:
            if phase == "active":
                self._check_activation_deadline()
            else:
                self._check_deadline()
            result["pcap_sha256"], expected_flows = self._pcap_flow_set(file)
            planned = next((item for item in self.probe_plan if item.get("case") == case), None)
            if planned is None or planned.get("pcap_sha256") != result["pcap_sha256"]:
                raise ValueError("probe PCAP does not match frozen probe plan")
            stats_interval = self._configured_stats_interval()
            max_stats_age = stats_interval * 2.0
            result["stats_interval_seconds"] = stats_interval
            result["baseline_max_age_seconds"] = max_stats_age
            baseline_deadline = time.monotonic() + min(
                PROBE_BASELINE_SECONDS, stats_interval,
            )
            if self.deadline_monotonic is not None:
                baseline_deadline = min(baseline_deadline, self.deadline_monotonic)
            activation_deadline = getattr(self, "activation_window_deadline_monotonic", None)
            if phase == "active" and activation_deadline is not None:
                baseline_deadline = min(
                    baseline_deadline, activation_deadline,
                )
            cursor = 0
            baseline_record = None
            last_baseline_time = None
            last_baseline_counters = None
            baseline_source = "eve_history"
            cached = getattr(self, "_last_probe_stats", None)
            if cached is not None:
                try:
                    cached_time = self._eve_timestamp({"timestamp": cached["timestamp"]})
                    cached_counters = cached["counters"]
                    cached_offset = cached["eve_offset"]
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError("cached post-replay stats baseline is malformed") from exc
                eve_size = eve.stat().st_size if eve.is_file() else -1
                if type(cached_offset) is not int or cached_offset < 0 or cached_offset > eve_size:
                    raise ValueError("EVE file changed after the cached probe baseline")
                now_utc = datetime.now(timezone.utc)
                if cached_time > now_utc:
                    raise ValueError("cached stats timestamp is in the future")
                if not isinstance(cached_counters, dict) or set(cached_counters) != {
                    "capture.kernel_packets", "decoder.pkts",
                } or any(type(value) is not int or value < 0 for value in cached_counters.values()):
                    raise ValueError("cached post-replay stats counters are malformed")
                cursor = cached_offset
                last_baseline_time, last_baseline_counters = cached_time, cached_counters
                if (now_utc - cached_time).total_seconds() <= max_stats_age:
                    baseline_record = (cached_time, cached_counters, cached_offset)
                    baseline_source = "previous_probe"
                else:
                    baseline_source = "fresh_eve_record"

            def consume_baseline_records(records):
                nonlocal baseline_record, last_baseline_time, last_baseline_counters, baseline_source
                for record, record_end in records:
                    counters = self._stats_counters(record)
                    if counters is None:
                        continue
                    stats_time = self._eve_timestamp(record)
                    now_utc = datetime.now(timezone.utc)
                    if stats_time > now_utc:
                        raise ValueError("pre-replay stats timestamp is in the future")
                    if last_baseline_time is not None and (
                        stats_time < last_baseline_time
                        or any(counters[key] < last_baseline_counters[key] for key in counters)
                    ):
                        raise ValueError("pre-replay Suricata counters reset or timestamp regressed")
                    prior_is_stale = baseline_record is not None and (
                        now_utc - baseline_record[0]
                    ).total_seconds() > max_stats_age
                    if cached is not None or prior_is_stale or baseline_source == "fresh_eve_record":
                        baseline_source = "fresh_eve_record"
                    last_baseline_time, last_baseline_counters = stats_time, counters
                    baseline_record = (stats_time, counters, record_end)

            while time.monotonic() < baseline_deadline:
                if not eve.is_file():
                    raise ValueError("EVE file is missing")
                records, cursor, _ = self._eve_records(eve, cursor)
                consume_baseline_records(records)
                now_utc = datetime.now(timezone.utc)
                fresh = baseline_record is not None and (
                    now_utc - baseline_record[0]
                ).total_seconds() <= max_stats_age
                if fresh:
                    # Drain once more immediately before replay so the baseline
                    # is the newest complete valid pre-replay sample available.
                    latest, cursor, _ = self._eve_records(eve, cursor)
                    consume_baseline_records(latest)
                    now_utc = datetime.now(timezone.utc)
                    fresh = baseline_record is not None and (
                        now_utc - baseline_record[0]
                    ).total_seconds() <= max_stats_age
                if fresh:
                    break
                time.sleep(min(0.1, max(0.0, baseline_deadline - time.monotonic())))
            if baseline_record is None:
                raise ValueError("valid fresh pre-replay stats baseline was not observed")
            baseline_time, baseline, baseline_eve_offset = baseline_record
            replay_start = datetime.now(timezone.utc)
            if baseline_time > replay_start:
                raise ValueError("pre-replay stats timestamp is in the future")
            baseline_age = (replay_start - baseline_time).total_seconds()
            if baseline_age > max_stats_age:
                raise ValueError("pre-replay stats baseline exceeded freshness limit")
            result["baseline_source"] = baseline_source
            result["baseline_age_seconds"] = baseline_age
            result["counter_baseline"] = dict(baseline)
            result["counter_baseline_eve_offset"] = baseline_eve_offset
            result["replay_started_at"] = replay_start.isoformat()
            result["eve_offset_start"] = cursor
            replay_deadline = self.deadline_monotonic
            activation_deadline = getattr(self, "activation_window_deadline_monotonic", None)
            if phase == "active" and activation_deadline is not None:
                replay_deadline = (
                    activation_deadline if replay_deadline is None
                    else min(replay_deadline, activation_deadline)
                )
            _run([
                self.tcpreplay, "--intf1=lo", "--pps=150", str(file),
            ], timeout=calculate_replay_timeout(self._pcap_packet_count(file)), deadline_monotonic=replay_deadline)
            replay_end = datetime.now(timezone.utc)
            result["replay_ended_at"] = replay_end.isoformat()
            observation_deadline = time.monotonic() + PROBE_OBSERVATION_SECONDS
            if self.deadline_monotonic is not None:
                observation_deadline = min(observation_deadline, self.deadline_monotonic)
            activation_deadline = getattr(self, "activation_window_deadline_monotonic", None)
            if phase == "active" and activation_deadline is not None:
                observation_deadline = min(
                    observation_deadline, activation_deadline,
                )
            result["observation_started_at"] = replay_end.isoformat()
            cursor = result["eve_offset_start"]
            traffic_stats = None
            traffic_stats_time = None
            traffic_stats_offset = None
            previous_counters = baseline
            matched_flows = set()
            flow_ids = {}
            while time.monotonic() < observation_deadline:
                if phase == "active":
                    self._check_activation_deadline()
                else:
                    self._check_deadline()
                records, cursor, current_end = self._eve_records(eve, cursor)
                result["eve_offset_end"] = current_end
                for record, record_end in records:
                    stats_counters = self._stats_counters(record)
                    # An undated EVE record cannot safely be classified as stale
                    # or as belonging to this probe, so reject the observation.
                    timestamp = self._eve_timestamp(record)
                    if timestamp > datetime.now(timezone.utc):
                        raise ValueError("EVE timestamp is in the future")
                    if stats_counters is not None and timestamp >= replay_start:
                        if any(stats_counters[key] < previous_counters[key] for key in previous_counters):
                            raise ValueError("Suricata counters reset during probe observation")
                        previous_counters = stats_counters
                        if timestamp > replay_end:
                            traffic_stats = stats_counters
                            traffic_stats_time = timestamp
                            traffic_stats_offset = record_end
                    flow_tuple = self._eve_flow_tuple(record)
                    flow_id = record.get("flow_id")
                    if record.get("event_type") == "flow" and timestamp is not None and timestamp > replay_start and flow_tuple in expected_flows and type(flow_id) is int:
                        matched_flows.add(flow_tuple)
                        flow_ids.setdefault(flow_tuple, set()).add(flow_id)
                    if record.get("event_type") == "alert":
                        alert = record.get("alert")
                        if not isinstance(alert, dict) or type(alert.get("signature_id")) is not int:
                            raise ValueError("alert event has invalid signature identity")
                        if timestamp is not None and replay_start <= timestamp <= datetime.now(timezone.utc) and alert["signature_id"] == self.sid:
                            candidate_alerts += 1
                            candidate_alert_events.append((flow_tuple, flow_id))
                time.sleep(min(0.1, max(0.0, observation_deadline - time.monotonic())))
            if traffic_stats is None:
                raise ValueError("post-replay auxiliary stats sample was not observed")
            delta = {key: traffic_stats[key] - baseline[key] for key in baseline}
            if any(value < 0 for value in delta.values()):
                raise ValueError("Suricata counters reset during probe observation")
            if any(value == 0 for value in delta.values()):
                raise ValueError("post-replay auxiliary stats show no counter liveness")
            result["counter_delta"] = delta
            if matched_flows != expected_flows:
                raise ValueError("probe-specific PCAP/EVE flow correlation is incomplete")
            for flow_tuple, flow_id in candidate_alert_events:
                if flow_tuple not in expected_flows:
                    raise ValueError("candidate alert belongs to unrelated probe flow")
                if type(flow_id) is int and flow_id in flow_ids.get(flow_tuple, set()):
                    candidate_alert_flow_ids.add(flow_id)
            flow_hash = hashlib.sha256(json.dumps(sorted(expected_flows), separators=(",", ":")).encode()).hexdigest()
            flow_id_hash = hashlib.sha256(json.dumps(sorted({fid for ids in flow_ids.values() for fid in ids})).encode()).hexdigest()
            result["traffic_proof"] = {
                "type": "pcap_eve_flow_tuple_correlation_v1",
                "pcap_flow_set_sha256": flow_hash,
                "expected_flow_count": len(expected_flows),
                "matched_flow_count": len(matched_flows),
                "flow_id_set_sha256": flow_id_hash,
            }
            result["evidence_correlation_id"] = hashlib.sha256(
                f"{case}:{result['pcap_sha256']}:{flow_hash}:{flow_id_hash}".encode()
            ).hexdigest()
            if expect_alert and not candidate_alert_flow_ids:
                raise ValueError("candidate_alert_expectation_mismatch")
            if not expect_alert and candidate_alerts:
                raise ValueError("candidate_alert_expectation_mismatch")
            result["candidate_alerts"] = candidate_alerts
            result["failure_reason"] = None
            result["result"] = True
            result["outcome"] = "PASS"
            self._last_probe_stats = {
                "timestamp": traffic_stats_time.isoformat(),
                "counters": dict(traffic_stats),
                "eve_offset": traffic_stats_offset,
            }
            if expect_alert:
                self._last_attack_eve = sha256_file(eve)
            return True
        except (IsolatedRuntimeError, OSError, UnicodeError, ValueError, TypeError) as exc:
            result["failure_reason"] = str(exc) if isinstance(exc, ValueError) else "probe_observation_error"
            return False
        finally:
            result["candidate_alerts"] = candidate_alerts
            result["observation_ended_at"] = datetime.now(timezone.utc).isoformat()
            result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
            try:
                if eve.is_file():
                    result["eve_offset_end"] = eve.stat().st_size
            except OSError:
                pass
            self.probe_results.append(result)

    def validate(self, rule: str) -> bool:
        return self._measure_bool(
            "candidate_rule_validation", "hybrid", lambda: self._validate_impl(rule)
        )

    def _validate_impl(self, rule: str) -> bool:
        self._check_deadline()
        if not rule.startswith("alert tcp ") or "\n" in rule or "\r" in rule:
            return False
        if sha256_file(self.attack_pcap) != self.attack_sha256:
            return False
        directory = self.attempt_root / "runtime"
        temporary = directory / "validate-candidate.rules"
        if temporary.exists():
            return False
        syntax_deadline = time.monotonic() + SYNTAX_VALIDATION_SECONDS
        if self.deadline_monotonic is not None:
            syntax_deadline = min(syntax_deadline, self.deadline_monotonic)
        syntax_timeout = max(0.0, min(
            SYNTAX_VALIDATION_SECONDS, syntax_deadline - time.monotonic(),
        ))
        try:
            _atomic(temporary, rule.encode("utf-8") + b"\n")
            result = _run(
                self._validation_rule_arguments(temporary),
                timeout=syntax_timeout, deadline_monotonic=syntax_deadline,
                cwd=self.attempt_root,
            )
            if time.monotonic() > syntax_deadline:
                self._record_diagnostic(
                    "syntax_validation", status="failed",
                    error="syntax validation exceeded its 60-second phase deadline",
                )
                return False
            return result.returncode == 0
        except IsolatedRuntimeError as exc:
            self._record_diagnostic("syntax_validation", status="failed", error=str(exc))
            return False
        finally:
            temporary.unlink(missing_ok=True)

    def activate(self, destination: Path, sid: int, rule_sha256: str) -> bool:
        return self._measure_bool(
            "isolated_runtime_activation", "runtime",
            lambda: self._activate_impl(destination, sid, rule_sha256),
        )

    def _activate_impl(self, destination: Path, sid: int, rule_sha256: str) -> bool:
        self.activation_attempted = True
        if sid != self.sid or rule_sha256 != self.rule_sha256:
            return False
        source = Path(destination)
        if source.is_symlink() or sha256_file(source) != rule_sha256:
            return False
        try:
            if self.probe_plan or getattr(self, "require_rollback_calibration", False):
                self._ensure_activation_budget(calibrate=False)
            self._start()
            if self.probe_plan or getattr(self, "require_rollback_calibration", False):
                self._ensure_activation_budget(calibrate=True)
            self._begin_activation_window()
            try:
                self._replace_active_rules(source.read_bytes())
                self._command(
                    "ruleset-reload-rules",
                    timeout_seconds=SOCKET_CANDIDATE_COMMAND_TIMEOUT_SECONDS,
                )
            except IsolatedRuntimeError as exc:
                self._record_diagnostic("reload", status="failed", error=str(exc))
                raise
            if not self._rules_loaded(
                1, timeout_seconds=SOCKET_CANDIDATE_COMMAND_TIMEOUT_SECONDS,
            ):
                raise IsolatedRuntimeError("Exact candidate rule not confirmed loaded")
            self._activated = True
            return True
        except (IsolatedRuntimeError, OSError) as exc:
            self._record_diagnostic("activation", status="failed", error=str(exc))
            return False

    def verify_active(self, sid: int, rule_sha256: str) -> bool:
        return self._measure_bool(
            "probe_verification_active", "runtime",
            lambda: self._verify_active_impl(sid, rule_sha256),
        )

    def _verify_active_impl(self, sid: int, rule_sha256: str) -> bool:
        if (
            sid != self.sid or rule_sha256 != self.rule_sha256 or not self._activated
            or self.process is None or self.process.poll() is not None
            or sha256_file(self.active_rules) != self.rule_sha256
        ):
            if self.probe_plan:
                self._record_not_run("active", "active runtime prerequisites failed")
            return False
        try:
            if not self._rules_loaded(1):
                if self.probe_plan:
                    self._record_not_run("active", "candidate ruleset was not verified")
                return False
            if self.probe_plan:
                return self._run_probe_plan("active", stop_on_failure=True)
            outcomes = [
                self._pcap_probe(self.attack_pcap, expect_alert=True),
                self._pcap_probe(self.normal_pcap, expect_alert=False),
            ]
            outcomes.extend(self._pcap_probe(path, expect_alert=False) for path in self.negative_pcaps)
            return all(outcomes)
        except (IsolatedRuntimeError, OSError):
            if self.probe_plan:
                self._record_not_run("active", "active verification stopped after runtime error")
            return False

    def rollback(self, destination: Path, sid: int, rule_sha256: str) -> bool:
        return self._measure_bool(
            "mandatory_rollback", "runtime",
            lambda: self._rollback_impl(destination, sid, rule_sha256),
        )

    def _rollback_impl(self, destination: Path, sid: int, rule_sha256: str) -> bool:
        self.rollback_attempted = True
        if sid != self.sid or rule_sha256 != self.rule_sha256 or self.process is None:
            return False
        try:
            self._replace_active_rules(self._old_rules)
            try:
                self._command(
                    "ruleset-reload-rules", enforce_activation=False,
                    timeout_seconds=SOCKET_ROLLBACK_COMMAND_TIMEOUT_SECONDS,
                )
            except IsolatedRuntimeError as exc:
                self._record_diagnostic("rollback", status="failed", error=str(exc))
                raise
            self.rollback_verified = self._rules_loaded(
                0, enforce_activation=False,
                timeout_seconds=SOCKET_ROLLBACK_COMMAND_TIMEOUT_SECONDS,
            )
            if not self.rollback_verified:
                self._record_diagnostic(
                    "rollback", status="failed", error="empty ruleset was not confirmed loaded",
                )
            return self.rollback_verified
        except (IsolatedRuntimeError, OSError, TypeError) as exc:
            self._record_diagnostic("rollback", status="failed", error=str(exc))
            return False

    def verify_rollback(self, sid: int, rule_sha256: str) -> bool:
        return self._measure_bool(
            "post_rollback_verification", "runtime",
            lambda: self._verify_rollback_impl(sid, rule_sha256),
        )

    def _verify_rollback_impl(self, sid: int, rule_sha256: str) -> bool:
        if sid != self.sid or rule_sha256 != self.rule_sha256 or self.process is None:
            if self.probe_plan:
                self._record_not_run("rollback", "rollback runtime prerequisites failed")
            return False
        try:
            if self.process.poll() is not None:
                if self.probe_plan:
                    self._record_not_run("rollback", "isolated process is not running")
                return False
            rules_empty = self._rules_loaded(0, enforce_activation=False)
            if rules_empty and getattr(self, "rollback_verified", False):
                self._end_activation_window()
            if self.probe_plan:
                if rules_empty:
                    no_sid = self._run_probe_plan("rollback", stop_on_failure=False)
                else:
                    self._record_not_run("rollback", "empty rollback ruleset was not verified")
                    no_sid = False
            elif rules_empty:
                no_sid = self._pcap_probe(self.attack_pcap, expect_alert=False)
                no_sid = self._pcap_probe(self.normal_pcap, expect_alert=False) and no_sid
                for path in self.negative_pcaps:
                    no_sid = self._pcap_probe(path, expect_alert=False) and no_sid
            else:
                no_sid = False
        except (IsolatedRuntimeError, OSError) as exc:
            self._record_diagnostic("rollback", status="failed", error=str(exc))
            if self.probe_plan:
                self._record_not_run("rollback", "rollback verification stopped after runtime error")
            no_sid = False
        finally:
            cleanup = self.shutdown()
            stopped = self.process is None or self.process.poll() is not None
            self.post_rollback_verified = bool(locals().get("no_sid", False) and cleanup and stopped)
        return self.post_rollback_verified

    def _record_not_run(self, phase: str, reason: str) -> None:
        completed = {
            (item.get("phase"), item.get("case")) for item in self.probe_results
        }
        for probe in self.probe_plan:
            if (phase, probe["case"]) in completed:
                continue
            self.probe_results.append({
                "case": probe["case"], "label": probe["label"],
                "scenario": probe.get("scenario"), "phase": phase,
                "pcap_sha256": probe["pcap_sha256"],
                "expected_alert": probe["expected_alert"] if phase == "active" else False,
                "candidate_alerts": 0, "result": False, "outcome": "NOT_RUN",
                "failure_reason": reason, "traffic_proof": False,
                "counter_baseline": None, "counter_delta": None,
                "replay_started_at": None, "replay_ended_at": None,
                "observation_started_at": None, "observation_ended_at": None,
                "eve_offset_start": None, "eve_offset_end": None,
                "elapsed_ms": None, "clock_type": "monotonic",
            })

    def _run_probe_plan(self, phase: str, *, stop_on_failure: bool) -> bool:
        all_passed = True
        for index, probe in enumerate(self.probe_plan):
            if phase == "active":
                self._check_activation_deadline()
                measured_reserve = getattr(self, "rollback_reserve_seconds", None)
                if type(measured_reserve) not in (int, float) or not math.isfinite(measured_reserve) or measured_reserve <= 0:
                    self._record_not_run(phase, "measured rollback reserve is unavailable")
                    return False
                acl_plan = getattr(self, "expected_acl_operation_plan", None) or {}
                active_replace_ops = acl_plan.get("active_rules_replacement_operations", 0)
                if type(active_replace_ops) is not int or active_replace_ops % 2:
                    self._record_not_run(phase, "signed rollback ACL reserve is invalid")
                    return False
                rollback_acl_seconds = (
                    active_replace_ops // 2 * ACL_SUBPROCESS_TIMEOUT_SECONDS
                )
                reserve = ROLLBACK_PHASE_BUDGET_SECONDS + rollback_acl_seconds
                required = self._activation_plan_seconds(index) + reserve
                deadline = getattr(self, "activation_window_deadline_monotonic", None)
                if deadline is None:
                    self._record_not_run(phase, "candidate activation window was not started")
                    return False
                remaining = deadline - time.monotonic()
                if remaining <= required:
                    self._record_not_run(phase, "activation window reserved for mandatory rollback")
                    return False
            passed = self._pcap_probe(
                Path(probe["path"]),
                expect_alert=probe["label"] == "ATTACK" if phase == "active" else False,
                case=probe["case"], label=probe["label"],
                scenario=probe.get("scenario"), phase=phase,
            )
            all_passed = passed and all_passed
            if not passed and stop_on_failure:
                self._record_not_run(phase, "stopped after failed active probe")
                break
            if self.deadline_monotonic is not None and time.monotonic() >= self.deadline_monotonic:
                self._record_not_run(phase, "lifecycle deadline reached")
                all_passed = False
                break
        return all_passed

    def shutdown(self) -> bool:
        """Only shut down the Popen-owned isolated process, never systemd."""
        shutdown_error = False
        shutdown_deadline = time.monotonic() + SHUTDOWN_PHASE_SECONDS
        outer_deadline = getattr(self, "deadline_monotonic", None)
        if outer_deadline is not None:
            shutdown_deadline = min(shutdown_deadline, outer_deadline)
        try:
            if self.process is not None and self.process.poll() is None:
                remaining = shutdown_deadline - time.monotonic()
                if remaining <= 0:
                    raise IsolatedRuntimeError("shutdown phase deadline expired")
                self._command(
                    "shutdown", timeout_seconds=min(
                        SOCKET_SHUTDOWN_COMMAND_TIMEOUT_SECONDS, remaining,
                    ), phase_deadline=shutdown_deadline,
                )
                remaining = shutdown_deadline - time.monotonic()
                if remaining <= 0:
                    raise IsolatedRuntimeError("shutdown phase deadline expired")
                wait_timeout = min(20.0, remaining)
                self.process.wait(timeout=wait_timeout)
        except (IsolatedRuntimeError, subprocess.TimeoutExpired):
            shutdown_error = True
            self._record_diagnostic("cleanup", status="failed", error="graceful shutdown failed")
            if not self._terminate_child(phase_deadline=shutdown_deadline):
                self._record_diagnostic(
                    "cleanup", status="failed", error="child termination could not be verified",
                )
        finally:
            output = self._close_process_output()
            if output["stdout"] or output["stderr"]:
                self._record_diagnostic("cleanup", status="output", **output)
        process_stopped = self.process is None or self.process.poll() is not None
        acl_cleanup = True
        if process_stopped and getattr(self, "_acl_paths", None) is not None:
            try:
                remove_attempt_acls(
                    self._acl_paths, username=self.service_user,
                    transaction=getattr(self, "_acl_transaction", None),
                    deadline_monotonic=self.deadline_monotonic,
                )
            except PrivilegeSeparationError as exc:
                acl_cleanup = False
                self._record_diagnostic("cleanup", status="failed", error=str(exc))
        if process_stopped and acl_cleanup:
            self.pidfile.unlink(missing_ok=True)
            self.socket_path.unlink(missing_ok=True)
            self.active_rules.unlink(missing_ok=True)
        artifacts_removed = not any(
            path.exists() for path in (self.pidfile, self.socket_path, self.active_rules)
        )
        cleanup_verified = not shutdown_error and process_stopped and acl_cleanup and artifacts_removed
        self._record_diagnostic(
            "cleanup", status="verified" if cleanup_verified else "failed",
            process_stopped=process_stopped, artifacts_removed=artifacts_removed,
        )
        return cleanup_verified

#!/usr/bin/env python3
"""Run a disposable Suricata 8.0.3 ruleset test in a private Linux netns.

The harness requires an explicit approved scope, creates a fresh named network
namespace containing only loopback, and uses isolated config/rules/socket/logs.
It never reuses project or production Suricata paths.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import signal
import statistics
import stat
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

EXACT_CANDIDATE_SHA256 = "171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49"
SURICATA_BINARY = Path("/usr/bin/suricata")
SURICATA_BINARY_SHA256 = "6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27"
SURICATASC_BINARY = Path("/usr/bin/suricatasc")
SURICATASC_BINARY_SHA256 = "1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123"
PRODUCTION_CONFIG = Path("/etc/suricata/suricata.yaml")
PRODUCTION_RULES = Path("/var/lib/suricata/rules/suricata.rules")
PRODUCTION_CONFIG_SHA256 = "6224bc7d0bc04d97c4282f54a71e0736341341aa82c530fe22aed3da28814d72"
PRODUCTION_RULES_SHA256 = "30d7a02cd85f7f7544231a91008a20dedbb15ff0e11ca388ac07aa8d564bf36b"
PRODUCTION_SERVICES = {
    "suricata.service": "active",
    "suricata-ai-send.timer": "active",
    "suricata-ai-send.service": "inactive",
}
MAX_TEST_SECONDS = 180.0
COMMAND_TIMEOUT_SECONDS = 10.0
TEARDOWN_SECONDS = 30.0
SYNTHETIC_RULE = (
    'alert tcp any any -> any any '
    '(msg:"G5R4 SYNTHETIC RULESET CONTRACT FIXTURE"; sid:9900001; rev:1;)\n'
).encode("ascii")
EMPTY_RULES = b"# Disposable native ruleset reload test: intentionally empty.\n"
RELOAD_CYCLES = 10


def _run(argv: list[str], *, timeout: float = COMMAND_TIMEOUT_SECONDS, deadline: float | None = None):
    if deadline is not None:
        timeout = min(timeout, deadline - time.monotonic())
    if timeout <= 0:
        raise subprocess.TimeoutExpired(argv, timeout)
    started = time.monotonic_ns()
    try:
        process = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        def captured(value):
            if isinstance(value, bytes):
                return value.decode("utf-8", errors="replace")
            return value or ""
        return {
            "argv": [str(value) for value in argv],
            "stdout": captured(exc.stdout),
            "stderr": captured(exc.stderr),
            "exit_code": None,
            "timed_out": True,
            "duration_seconds": (time.monotonic_ns() - started) / 1_000_000_000,
        }
    return {
        "argv": [str(value) for value in argv],
        "stdout": process.stdout,
        "stderr": process.stderr,
        "exit_code": process.returncode,
        "duration_seconds": (time.monotonic_ns() - started) / 1_000_000_000,
    }


def _require_ok(record, label):
    if record["exit_code"] != 0:
        raise RuntimeError(
            f"{label} failed ({record['exit_code']}): {record['stderr'][-1000:]}"
        )


def _write_rules(path: Path, content: bytes):
    with path.open("wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _stats_from_message(message):
    if not isinstance(message, list) or len(message) != 1 or not isinstance(message[0], dict):
        raise RuntimeError(f"Unexpected native ruleset-stats message: {message!r}")
    stats = message[0]
    counts = {}
    for field in ("rules_loaded", "rules_failed", "rules_skipped"):
        value = stats.get(field)
        if type(value) is not int or value < 0:
            raise RuntimeError(f"Native ruleset-stats omitted a valid {field}: {message!r}")
        counts[field] = value
    return counts


def _parse(record):
    return _parse_socket_response(record["stdout"])


def _parse_socket_response(stdout: str) -> object:
    try:
        output = json.loads(stdout)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("Suricata socket returned invalid JSON") from exc
    if not isinstance(output, dict) or output.get("return") != "OK" or "message" not in output:
        raise RuntimeError("Suricata UNIX command failed or returned an incomplete response")
    return output["message"]


def _validate_namespace_snapshot(links, addresses, ipv4_routes, ipv6_routes):
    if not isinstance(links, list) or len(links) != 1 or links[0].get("ifname") != "lo":
        raise RuntimeError("isolated namespace must contain only loopback")
    if "UP" not in links[0].get("flags", []):
        raise RuntimeError("isolated namespace loopback is not up")
    if not isinstance(addresses, list) or len(addresses) != 1 or addresses[0].get("ifname") != "lo":
        raise RuntimeError("isolated namespace has unexpected interface addresses")
    address_set = {
        f"{item.get('local')}/{item.get('prefixlen')}"
        for item in addresses[0].get("addr_info", [])
        if isinstance(item, dict)
    }
    if not address_set or not address_set.issubset({"127.0.0.1/8", "::1/128"}):
        raise RuntimeError("isolated namespace loopback has unexpected addresses")
    if "127.0.0.1/8" not in address_set:
        raise RuntimeError("isolated namespace loopback IPv4 address is missing")
    if ipv4_routes or ipv6_routes:
        raise RuntimeError("isolated namespace route table is not empty")
    return True


def _validate_child_identity(
    *, namespace_pids, harness_pid, pidfile_text, executable, argv, expected_executable,
    expected_argv, actual_namespace, expected_namespace,
):
    try:
        pid = int(pidfile_text.strip())
    except (AttributeError, TypeError, ValueError) as exc:
        raise RuntimeError("exact child process has an invalid PID file") from exc
    if pid <= 0 or pid == harness_pid or sorted(namespace_pids) != sorted([harness_pid, pid]):
        raise RuntimeError("exact child process is not the only child alongside its harness")
    if os.path.realpath(executable) != os.path.realpath(expected_executable):
        raise RuntimeError("Suricata child binary identity does not match the pinned executable")
    if argv != expected_argv:
        raise RuntimeError("Suricata child command identity does not match the isolated invocation")
    if actual_namespace != expected_namespace:
        raise RuntimeError("Suricata child process is outside its private network namespace")
    return pid


def _sudo(argv, *, timeout=COMMAND_TIMEOUT_SECONDS, deadline=None):
    return _run(["sudo", "-n", *argv], timeout=timeout, deadline=deadline)


def _namespace_snapshot(namespace_name: str, *, deadline=None, privileged=True):
    records = {}
    for key, argv in {
        "links": ["ip", "-n", namespace_name, "-j", "link", "show"],
        "addresses": ["ip", "-n", namespace_name, "-j", "address", "show"],
        "ipv4_routes": ["ip", "-n", namespace_name, "-j", "route", "show"],
        "ipv6_routes": ["ip", "-n", namespace_name, "-j", "-6", "route", "show"],
    }.items():
        record = _sudo(argv, deadline=deadline) if privileged else _run(argv, deadline=deadline)
        _require_ok(record, f"inspect private namespace {key}")
        try:
            records[key] = json.loads(record["stdout"])
        except ValueError as exc:
            raise RuntimeError(f"ip returned malformed JSON for private namespace {key}") from exc
    _validate_namespace_snapshot(**records)
    return records


def _production_baseline(*, deadline=None):
    try:
        config_sha = hashlib.sha256(PRODUCTION_CONFIG.read_bytes()).hexdigest()
        rules_sha = hashlib.sha256(PRODUCTION_RULES.read_bytes()).hexdigest()
    except OSError as exc:
        raise RuntimeError("cannot read pinned production config/rules baseline") from exc
    states = {}
    for service in PRODUCTION_SERVICES:
        record = _run(["systemctl", "is-active", service], timeout=5, deadline=deadline)
        states[service] = record["stdout"].strip()
    baseline = {
        "config_sha256": config_sha,
        "rules_sha256": rules_sha,
        "service_states": states,
    }
    expected = {
        "config_sha256": PRODUCTION_CONFIG_SHA256,
        "rules_sha256": PRODUCTION_RULES_SHA256,
        "service_states": PRODUCTION_SERVICES,
    }
    if baseline != expected:
        raise RuntimeError(f"production safety baseline does not match pinned expected state: {baseline}")
    return baseline


def _isolation_inventory(*, deadline=None):
    main_pid_record = _run(
        ["systemctl", "show", "--property=MainPID", "--value", "suricata.service"],
        timeout=5,
        deadline=deadline,
    )
    _require_ok(main_pid_record, "read production Suricata main PID")
    try:
        production_pid = int(main_pid_record["stdout"].strip())
    except ValueError as exc:
        raise RuntimeError("production Suricata main PID is unavailable") from exc
    process_record = _sudo(["ps", "-eo", "pid=,comm=,args="], deadline=deadline)
    _require_ok(process_record, "inspect existing Suricata processes")
    suricata_processes = []
    for line in process_record["stdout"].splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) == 3 and parts[1].casefold().startswith("suricata"):
            suricata_processes.append({"pid": int(parts[0]), "comm": parts[1], "args": parts[2]})
    if len(suricata_processes) != 1 or suricata_processes[0]["pid"] != production_pid:
        raise RuntimeError(f"unexpected existing Suricata process inventory: {suricata_processes}")
    namespaces = _sudo(["ip", "netns", "list"], deadline=deadline)
    namespace_names = sorted(_netns_names(namespaces))
    namespace_table = _sudo(
        ["lsns", "-t", "net", "-o", "NS,TYPE,NPROCS,PID,COMMAND"],
        deadline=deadline,
    )
    _require_ok(namespace_table, "inspect network namespace inventory")
    return {
        "production_main_pid": production_pid,
        "suricata_processes": suricata_processes,
        "named_network_namespaces": namespace_names,
        "network_namespace_table": namespace_table["stdout"],
    }


def _production_process_inventory_unchanged(before, after):
    keys = ("production_main_pid", "suricata_processes", "named_network_namespaces")
    return all(before.get(key) == after.get(key) for key in keys)


def _process_group_options(platform_name=None):
    platform_name = os.name if platform_name is None else platform_name
    if platform_name == "posix":
        # Keep the caller's controlling TTY so sudo's interactive auth ticket is usable.
        return {"preexec_fn": os.setpgrp}
    return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}


def _is_unix_socket(path: Path):
    try:
        return stat.S_ISSOCK(path.lstat().st_mode)
    except FileNotFoundError:
        return False


def _remove_stale_socket(path: Path, *, process_stopped: bool):
    if not process_stopped:
        raise RuntimeError("refusing to remove native socket while Suricata is still running")
    if not path.exists():
        return True
    if not _is_unix_socket(path):
        raise RuntimeError("refusing to remove non-socket from isolated runtime directory")
    path.unlink()
    return not path.exists()


def _write_parent_summary(root: Path, result):
    result["completed_at"] = datetime.now(timezone.utc).isoformat()
    summary_path = root / "native-integration-summary.json"
    summary_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary_path


def _check_timer_window(test_seconds: float, *, deadline=None):
    record = _run(
        ["systemctl", "show", "--property=NextElapseUSecRealtime", "--value", "suricata-ai-send.timer"],
        timeout=5,
        deadline=deadline,
    )
    _require_ok(record, "read production timer schedule")
    try:
        next_run = datetime.strptime(record["stdout"].strip(), "%a %Y-%m-%d %H:%M:%S %Z").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise RuntimeError("production timer next-run time is unavailable or malformed") from exc
    required = datetime.now(timezone.utc).timestamp() + test_seconds + TEARDOWN_SECONDS + 30
    if next_run.timestamp() <= required:
        raise RuntimeError("production send timer is scheduled within the isolated test and cleanup window")
    return next_run.isoformat()


def _config_text(root: Path, socket: Path) -> str:
    rules = root / "rules"
    logs = root / "logs"
    return f"""%YAML 1.1
---
default-rule-path: {rules}
rule-files:
  - active.rules
af-packet:
  - interface: lo
    threads: 1
runmode: autofp
unix-command:
  enabled: yes
  filename: {socket}
stats:
  enabled: yes
  interval: 4
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - flow
        - stats
logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: no
    - file:
        enabled: yes
        filename: suricata.log
"""


def _validate_workdir(path: Path):
    text = os.path.normpath(str(path))
    if (
        text != str(path)
        or not text.startswith("/tmp/g5r4-native-integration-")
        or Path(text).parent != Path("/tmp")
    ):
        raise RuntimeError("native test evidence must use a new /tmp/g5r4-native-integration-* directory")
    if path.exists() or path.is_symlink():
        raise RuntimeError(f"refusing to reuse native integration evidence directory: {path}")
    return Path(text)


def _approved_rules(args):
    if args.owner_approved_scope == "exact-candidate":
        if args.owner_approved_exact_candidate_sha256 != EXACT_CANDIDATE_SHA256:
            raise RuntimeError("exact-candidate test lacks explicit approval of the pinned rule SHA256")
        if args.candidate_rules is None or not args.candidate_rules.is_file():
            raise RuntimeError("approved exact candidate rule file is unavailable")
        candidate = args.candidate_rules.read_bytes()
        if hashlib.sha256(candidate).hexdigest() != EXACT_CANDIDATE_SHA256:
            raise RuntimeError("exact candidate rule hash does not match approved SHA256")
        if re.search(rb"(?<!\d)sid\s*:\s*9103005\s*;", candidate) is None:
            raise RuntimeError("exact-hash candidate bytes do not contain SID 9103005")
        return candidate, "exact_frozen_candidate"
    if args.owner_approved_exact_candidate_sha256 is not None:
        raise RuntimeError("synthetic-only approval cannot include an exact candidate SHA256")
    return SYNTHETIC_RULE, "synthetic_contract_fixture"


def _validate_native_binary(path: Path, expected_path: Path, expected_sha256: str, label: str):
    try:
        resolved = path.resolve(strict=True)
        digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
    except OSError as exc:
        raise RuntimeError(f"cannot verify installed {label} binary") from exc
    if resolved != expected_path or digest != expected_sha256:
        raise RuntimeError(f"installed {label} path or SHA256 does not match read-only preflight")
    return resolved, digest


def _netns_names(record):
    _require_ok(record, "list network namespaces")
    return {line.split()[0] for line in record["stdout"].splitlines() if line.split()}


def _matching_namespace_pids(process_namespaces, expected_inode):
    return sorted(pid for pid, inode in process_namespaces if inode == expected_inode)


def _namespace_process_ids():
    namespace_inode = Path("/proc/self/ns/net").stat().st_ino
    process_namespaces = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            inode = (entry / "ns/net").stat().st_ino
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        process_namespaces.append((int(entry.name), inode))
    return _matching_namespace_pids(process_namespaces, namespace_inode)


def _read_process_identity(pid: int, namespace_name: str):
    proc = Path("/proc") / str(pid)
    try:
        executable = os.readlink(proc / "exe")
        argv = [part.decode("utf-8") for part in (proc / "cmdline").read_bytes().split(b"\0") if part]
    except (OSError, UnicodeError) as exc:
        raise RuntimeError("cannot read exact Suricata child process identity") from exc
    identified = _run(["ip", "netns", "identify", str(pid)], timeout=5)
    _require_ok(identified, "identify Suricata child namespace")
    pids = _namespace_process_ids()
    return executable, argv, identified["stdout"].strip(), pids


def _run_inside_namespace(args, namespace_name: str):
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise RuntimeError("native test child must run as root inside the isolated namespace")
    root = args.workdir.resolve()
    suricata_path, suricata_sha256 = _validate_native_binary(
        args.suricata, SURICATA_BINARY, SURICATA_BINARY_SHA256, "Suricata",
    )
    suricatasc_path, suricatasc_sha256 = _validate_native_binary(
        args.suricatasc, SURICATASC_BINARY, SURICATASC_BINARY_SHA256, "suricatasc",
    )
    rules = root / "rules"
    logs = root / "logs"
    runtime = root / "runtime"
    rules.mkdir(mode=0o700)
    logs.mkdir(mode=0o700)
    runtime.mkdir(mode=0o700)
    socket = runtime / "suricata.sock"
    pidfile = runtime / "suricata.pid"
    active = rules / "active.rules"
    config = root / "suricata.yaml"
    config.write_text(_config_text(root, socket), encoding="utf-8")

    rule_bytes, rule_label = _approved_rules(args)
    exact_bytes = rule_bytes if rule_label == "exact_frozen_candidate" else None
    env = {
        "suricata_version": _run([str(args.suricata), "-V"]),
        "suricata_build_info": _run([str(args.suricata), "--build-info"]),
        "suricatasc_help": _run([str(args.suricatasc), "--help"]),
        "python_version": sys.version,
        "kernel": platform.release(),
        "suricata_binary_path": str(suricata_path),
        "suricata_binary_sha256": suricata_sha256,
        "suricatasc_path": str(suricatasc_path),
        "suricatasc_sha256": suricatasc_sha256,
        "workdir": str(root),
        "network_namespace": namespace_name,
        "unix_socket": str(socket),
        "exact_candidate_sha256_expected": EXACT_CANDIDATE_SHA256,
        "ruleset_under_test": rule_label,
        "candidate_rule_sha256": hashlib.sha256(rule_bytes).hexdigest(),
    }
    _require_ok(env["suricata_version"], "suricata -V")
    if "Suricata version 8.0.3 RELEASE" not in env["suricata_version"]["stdout"]:
        raise RuntimeError("exact Suricata 8.0.3 RELEASE is required")
    _require_ok(env["suricata_build_info"], "suricata --build-info")
    _require_ok(env["suricatasc_help"], "suricatasc --help")
    build_info = env["suricata_build_info"]["stdout"]
    if "AF_PACKET support:                       yes" not in build_info:
        raise RuntimeError("native Suricata build does not report AF_PACKET support")
    if "Unix socket enabled:                     yes" not in build_info:
        raise RuntimeError("native Suricata build does not report UNIX socket support")

    current_ns = _run(["ip", "netns", "identify", str(os.getpid())], timeout=5)
    _require_ok(current_ns, "verify native harness network namespace")
    if current_ns["stdout"].strip() != namespace_name:
        raise RuntimeError("native harness is not inside its approved private namespace")
    topology = _namespace_snapshot(
        namespace_name, deadline=time.monotonic() + 15, privileged=False,
    )
    empty_sha = _write_rules(active, EMPTY_RULES)
    env["empty_rules_sha256"] = empty_sha
    env["effective_config_sha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
    env["namespace_snapshot_before"] = topology

    commands = []
    rollback_samples = []
    candidate_samples = []
    exact_sid_failed = None
    result = {
        "schema_version": "g5r4_native_suricata_803_ruleset_v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "environment": env,
        "commands": commands,
        "reload_cycles": RELOAD_CYCLES,
        "native_socket_contract_pass": False,
        "exact_candidate_native_load": "BLOCKED" if exact_bytes is None else False,
        "native_rollback_pass": False,
    }
    deadline = time.monotonic() + args.deadline_seconds
    daemon_log_path = logs / "daemon.stdout-stderr.log"
    daemon_log = daemon_log_path.open("xb")
    daemon_argv = [
        str(args.suricata.resolve()), "-c", str(config), "-l", str(logs),
        "--af-packet=lo", "--pidfile", str(pidfile), "--init-errors-fatal", "-k", "none",
    ]
    daemon = None

    def verify_child_identity(pid: int, pidfile_text: str):
        executable, argv, actual_ns, namespace_pids = _read_process_identity(pid, namespace_name)
        verified_pid = _validate_child_identity(
            namespace_pids=namespace_pids,
            harness_pid=os.getpid(),
            pidfile_text=pidfile_text,
            executable=executable,
            argv=argv,
            expected_executable=str(args.suricata.resolve()),
            expected_argv=daemon_argv,
            actual_namespace=actual_ns,
            expected_namespace=namespace_name,
        )
        return {
            "pid": verified_pid,
            "executable": executable,
            "argv": argv,
            "namespace_pids": namespace_pids,
            "network_namespace": actual_ns,
        }

    def native(command):
        record = _run([str(args.suricatasc.resolve()), "-c", command, str(socket)], deadline=deadline)
        record["command"] = command
        record["raw_response"] = record["stdout"]
        commands.append(record)
        if record["exit_code"] == 0:
            try:
                record["parsed_message"] = _parse(record)
            except RuntimeError as exc:
                record["parse_error"] = str(exc)
                raise
        _require_ok(record, f"suricatasc {command}")
        return record["parsed_message"]

    def check_stats(expected_loaded):
        message = native("ruleset-stats")
        stats = _stats_from_message(message)
        if stats != {
            "rules_loaded": expected_loaded,
            "rules_failed": 0,
            "rules_skipped": 0,
        }:
            raise RuntimeError(f"native ruleset-stats mismatch: expected {expected_loaded}/0/0, got {stats}")
        return stats

    try:
        _write_rules(active, EMPTY_RULES)
        daemon = subprocess.Popen(daemon_argv, cwd=root, stdout=daemon_log, stderr=subprocess.STDOUT)
        socket_deadline = min(deadline, time.monotonic() + 30)
        process_identity = None
        while time.monotonic() < socket_deadline:
            if daemon.poll() is not None:
                raise RuntimeError("native Suricata child exited before its socket became ready")
            if socket.exists() and pidfile.is_file():
                try:
                    pid_text = pidfile.read_text(encoding="ascii")
                    child_pid = int(pid_text.strip())
                    if child_pid != daemon.pid:
                        raise RuntimeError("Suricata PID file does not identify the exact spawned child")
                    process_identity = verify_child_identity(daemon.pid, pid_text)
                    break
                except (OSError, ValueError):
                    pass
            time.sleep(min(0.1, max(0, socket_deadline - time.monotonic())))
        if not socket.exists() or process_identity is None:
            raise RuntimeError("native Suricata socket or exact process identity did not become ready")
        result["process_identity"] = process_identity
        result["initial_empty_stats"] = check_stats(0)

        for cycle in range(RELOAD_CYCLES):
            _write_rules(active, rule_bytes)
            start_ns = time.monotonic_ns()
            native("ruleset-reload-rules")
            candidate_stats = check_stats(1)
            candidate_samples.append((time.monotonic_ns() - start_ns) / 1_000_000_000)
            if exact_bytes is not None:
                failed = native("ruleset-failed-rules")
                exact_sid_failed = failed
                if "9103005" in json.dumps(failed):
                    raise RuntimeError("exact SID 9103005 appears in native failed-rules response")
            native("ruleset-reload-time")

            _write_rules(active, EMPTY_RULES)
            start_ns = time.monotonic_ns()
            native("ruleset-reload-rules")
            empty_stats = check_stats(0)
            verification_stats = check_stats(0)
            rollback_samples.append((time.monotonic_ns() - start_ns) / 1_000_000_000)
            native("ruleset-reload-time")
            result.setdefault("cycles", []).append({
                "cycle": cycle + 1,
                "candidate_stats": candidate_stats,
                "empty_stats": empty_stats,
                "rollback_verification_stats": verification_stats,
                "candidate_rules_sha256": hashlib.sha256(rule_bytes).hexdigest(),
                "empty_rules_sha256": hashlib.sha256(EMPTY_RULES).hexdigest(),
            })

        result["namespace_snapshot_after_reloads"] = _namespace_snapshot(
            namespace_name, deadline=deadline, privileged=False,
        )
        result["native_socket_contract_pass"] = True
        result["native_rollback_pass"] = True
        if exact_bytes is not None:
            result["exact_candidate_native_load"] = True
            result["native_failed_rules_message"] = exact_sid_failed
        else:
            result["exact_candidate_native_load"] = "BLOCKED"
            result["synthetic_fixture_sid"] = 9900001
            result["synthetic_does_not_prove_sid_9103005"] = True
        result["timings"] = {
            "candidate_reload_plus_stats": {
                "sample_count": len(candidate_samples), "min_seconds": min(candidate_samples),
                "median_seconds": statistics.median(candidate_samples),
                "max_seconds": max(candidate_samples), "samples_seconds": candidate_samples,
            },
            "empty_rollback_reload_plus_stats": {
                "sample_count": len(rollback_samples), "min_seconds": min(rollback_samples),
                "median_seconds": statistics.median(rollback_samples),
                "max_seconds": max(rollback_samples), "samples_seconds": rollback_samples,
            },
        }
    except Exception as exc:
        result["failure"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        if daemon is not None and daemon.poll() is None and socket.exists():
            try:
                native("shutdown")
                daemon.wait(timeout=10)
            except Exception as exc:
                result["shutdown_error"] = f"{type(exc).__name__}: {exc}"
        if daemon is not None and daemon.poll() is None:
            try:
                if process_identity is None:
                    process_identity = verify_child_identity(daemon.pid, str(daemon.pid))
                    result["process_identity"] = process_identity
                if process_identity.get("pid") != daemon.pid:
                    raise RuntimeError("refused to signal an unverified Suricata child identity")
                daemon.terminate()
                daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                if process_identity is not None and process_identity.get("pid") == daemon.pid:
                    daemon.kill()
                    daemon.wait(timeout=10)
            except Exception as exc:
                result["shutdown_error"] = f"{type(exc).__name__}: {exc}"
        result["process_exit_code"] = daemon.poll() if daemon is not None else None
        result["process_stopped"] = daemon is None or daemon.poll() is not None
        try:
            result["socket_removed"] = _remove_stale_socket(
                socket,
                process_stopped=daemon is None or daemon.poll() is not None,
            )
        except RuntimeError as exc:
            result["socket_removed"] = False
            result["socket_cleanup_error"] = str(exc)
        result["pidfile_removed"] = not pidfile.exists()
        result["daemon_log_path"] = str(daemon_log_path)
        result["completed_at"] = datetime.now(timezone.utc).isoformat()
        daemon_log.flush()
        os.fsync(daemon_log.fileno())
        daemon_log.close()
        result["daemon_log_sha256"] = hashlib.sha256(daemon_log_path.read_bytes()).hexdigest()
        result["namespace_pids_after_daemon"] = [str(pid) for pid in _namespace_process_ids()]
        (root / "native-integration.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8",
        )
    if daemon is None or daemon.poll() is None or socket.exists() or pidfile.exists():
        raise RuntimeError("native child process, socket, or PID file was not cleaned up")
    if result.get("namespace_pids_after_daemon") != [str(os.getpid())]:
        raise RuntimeError("unexpected process remained in private namespace after Suricata shutdown")
    if result.get("native_socket_contract_pass") is not True:
        raise RuntimeError("native socket contract sequence did not pass")
    return result


def _run_parent(args):
    root = _validate_workdir(args.workdir)
    rule_bytes, rule_label = _approved_rules(args)
    _ = rule_bytes, rule_label
    deadline = time.monotonic() + 30
    auth = _sudo(["true"], timeout=3, deadline=deadline)
    _require_ok(auth, "non-interactive sudo preflight")
    production_before = _production_baseline(deadline=deadline)
    timer_next = _check_timer_window(args.deadline_seconds, deadline=deadline)
    inventory = _isolation_inventory(deadline=deadline)
    names_before = inventory["named_network_namespaces"]
    if any(name.startswith("g5r4n-") for name in names_before):
        raise RuntimeError("an existing G5R4 native test namespace is present")
    namespace_name = f"g5r4n-{uuid.uuid4().hex[:8]}"
    if namespace_name in names_before:
        raise RuntimeError("generated private namespace name already exists")

    root.mkdir(mode=0o700, parents=False)
    os.chmod(root, 0o700)
    namespace_created = False
    child_record = None
    isolation_commands = []
    result = {
        "schema_version": "g5r4_native_suricata_803_ruleset_v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "native_socket_contract_pass": False,
        "exact_candidate_native_load": "BLOCKED" if rule_label != "exact_frozen_candidate" else False,
        "native_rollback_pass": False,
        "ruleset_under_test": rule_label,
        "approved_scope": args.owner_approved_scope,
        "workdir": str(root),
        "network_namespace": namespace_name,
        "production_before": production_before,
        "production_timer_next_run": timer_next,
        "existing_isolation_inventory": inventory,
        "namespaces_before": names_before,
        "isolation_commands": isolation_commands,
    }
    try:
        record = _sudo(["ip", "netns", "add", namespace_name], timeout=10)
        isolation_commands.append(record)
        _require_ok(record, "create private network namespace")
        namespace_created = True
        record = _sudo(["ip", "-n", namespace_name, "link", "set", "lo", "up"], timeout=10)
        isolation_commands.append(record)
        _require_ok(record, "enable private loopback")
        result["namespace_snapshot_before_process"] = _namespace_snapshot(namespace_name)

        command = [
            "sudo", "-n", "ip", "netns", "exec", namespace_name,
            sys.executable, str(Path(__file__).resolve()),
            "--inside-namespace", namespace_name,
            "--suricata", str(args.suricata.resolve()),
            "--suricatasc", str(args.suricatasc.resolve()),
            "--workdir", str(root),
            "--owner-approved-scope", args.owner_approved_scope,
            "--deadline-seconds", str(args.deadline_seconds),
        ]
        if args.candidate_rules is not None:
            command.extend(["--candidate-rules", str(args.candidate_rules.resolve())])
        if args.owner_approved_exact_candidate_sha256 is not None:
            command.extend([
                "--owner-approved-exact-candidate-sha256",
                args.owner_approved_exact_candidate_sha256,
            ])
        started = time.monotonic_ns()
        child = subprocess.Popen(
            command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, **_process_group_options(),
        )
        try:
            stdout, stderr = child.communicate(timeout=args.deadline_seconds + TEARDOWN_SECONDS)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGTERM)
            try:
                stdout, stderr = child.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                stdout, stderr = child.communicate(timeout=10)
        child_record = {
            "argv": command,
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": child.returncode,
            "duration_seconds": (time.monotonic_ns() - started) / 1_000_000_000,
        }
        result["harness_process"] = child_record
        evidence_path = root / "native-integration.json"
        if evidence_path.is_file():
            result["native_sequence"] = json.loads(evidence_path.read_text(encoding="utf-8"))
        else:
            result["native_sequence"] = {"failure": "inner native harness produced no result file"}
        if child.returncode != 0:
            raise RuntimeError(f"isolated native harness failed with exit code {child.returncode}")
    except Exception as exc:
        result["failure"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        try:
            if not namespace_created:
                inventory = _sudo(["ip", "netns", "list"], timeout=5)
                namespace_created = namespace_name in _netns_names(inventory)
            if namespace_created:
                pids = _sudo(["ip", "netns", "pids", namespace_name], timeout=5)
                result["namespace_pids_at_cleanup"] = pids["stdout"].splitlines() if pids["exit_code"] == 0 else None
                if pids["exit_code"] == 0 and not pids["stdout"].strip():
                    result["namespace_snapshot_at_cleanup"] = _namespace_snapshot(namespace_name)
                    deleted = _sudo(["ip", "netns", "del", namespace_name], timeout=10)
                    isolation_commands.append(deleted)
                    result["namespace_delete"] = deleted
                    result["namespace_cleanup_pass"] = deleted["exit_code"] == 0
                    remaining = _sudo(["ip", "netns", "list"], timeout=5)
                    result["namespace_cleanup_pass"] = bool(
                        result["namespace_cleanup_pass"]
                        and namespace_name not in _netns_names(remaining)
                    )
                else:
                    result["namespace_cleanup_pass"] = False
                    result["cleanup_blocker"] = "namespace still contains a process; namespace left intact"
        except Exception as exc:
            result["namespace_cleanup_pass"] = False
            result["cleanup_blocker"] = f"namespace cleanup could not be verified: {type(exc).__name__}"
        result["production_after"] = None
        result["isolation_inventory_after"] = None
        try:
            result["production_after"] = _production_baseline(deadline=time.monotonic() + 20)
            result["production_unchanged"] = result["production_after"] == production_before
        except Exception as exc:
            result["production_unchanged"] = False
            result["production_after_error"] = f"{type(exc).__name__}: {exc}"
        try:
            result["isolation_inventory_after"] = _isolation_inventory(deadline=time.monotonic() + 20)
            result["production_process_inventory_unchanged"] = _production_process_inventory_unchanged(
                inventory, result["isolation_inventory_after"],
            )
        except Exception as exc:
            result["production_process_inventory_unchanged"] = False
            result["isolation_inventory_after_error"] = f"{type(exc).__name__}: {exc}"
        sequence = result.get("native_sequence")
        if isinstance(sequence, dict):
            result["native_socket_contract_pass"] = sequence.get("native_socket_contract_pass") is True
            result["exact_candidate_native_load"] = sequence.get("exact_candidate_native_load", "BLOCKED")
            result["native_rollback_pass"] = sequence.get("native_rollback_pass") is True
            sequence["namespace_cleanup_pass"] = result.get("namespace_cleanup_pass") is True
            sequence["production_unchanged"] = result.get("production_unchanged") is True
            sequence["production_process_inventory_unchanged"] = result.get(
                "production_process_inventory_unchanged",
            ) is True
            sequence["production_before"] = production_before
            sequence["production_after"] = result["production_after"]
            sequence["namespace_cleanup"] = {
                "name": namespace_name,
                "pids_at_cleanup": result.get("namespace_pids_at_cleanup"),
                "removed": result.get("namespace_cleanup_pass") is True,
            }
            result["native_sequence"] = sequence
        if root.exists():
            _write_parent_summary(root, result)
    if not result.get("namespace_cleanup_pass"):
        raise RuntimeError("private network namespace cleanup was not verified")
    if not result.get("production_unchanged") or not result.get("production_process_inventory_unchanged"):
        raise RuntimeError("production baseline changed or could not be verified")
    if result.get("native_socket_contract_pass") is not True:
        raise RuntimeError("native ruleset socket contract did not pass")
    return result


def run_test(args):
    if args.owner_approved_scope not in ("synthetic-only", "exact-candidate"):
        raise RuntimeError("explicit Owner-approved native test scope is required")
    if args.inside_namespace is not None:
        if args.owner_approved_scope == "exact-candidate" and args.owner_approved_exact_candidate_sha256 != EXACT_CANDIDATE_SHA256:
            raise RuntimeError("inner harness lacks approval for exact candidate hash")
        return _run_inside_namespace(args, args.inside_namespace)
    return _run_parent(args)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suricata", type=Path, required=True)
    parser.add_argument("--suricatasc", type=Path, required=True)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--candidate-rules", type=Path)
    parser.add_argument("--deadline-seconds", type=float, default=MAX_TEST_SECONDS)
    parser.add_argument(
        "--owner-approved-scope",
        choices=("synthetic-only", "exact-candidate"),
        required=True,
    )
    parser.add_argument("--owner-approved-exact-candidate-sha256")
    parser.add_argument("--inside-namespace", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not 1 <= args.deadline_seconds <= MAX_TEST_SECONDS:
        parser.error(f"--deadline-seconds must be between 1 and {int(MAX_TEST_SECONDS)}")
    if args.owner_approved_scope == "exact-candidate":
        if args.owner_approved_exact_candidate_sha256 != EXACT_CANDIDATE_SHA256:
            parser.error("exact-candidate scope requires explicit approval of the pinned rule SHA256")
        if args.candidate_rules is None:
            parser.error("exact-candidate scope requires --candidate-rules")
    elif args.owner_approved_exact_candidate_sha256 is not None:
        parser.error("synthetic-only scope cannot authorize an exact candidate SHA256")
    result = run_test(args)
    print(json.dumps({
        "native_socket_contract_pass": result["native_socket_contract_pass"],
        "exact_candidate_native_load": result["exact_candidate_native_load"],
        "native_rollback_pass": result["native_rollback_pass"],
        "production_unchanged": result.get("production_unchanged"),
        "namespace_cleanup_pass": result.get("namespace_cleanup_pass"),
        "evidence": str(args.workdir.resolve() / "native-integration.json"),
        "summary": str(args.workdir.resolve() / "native-integration-summary.json"),
        "timings": result.get("native_sequence", {}).get("timings"),
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"native Suricata integration failed: {exc}", file=sys.stderr)
        raise SystemExit(1)

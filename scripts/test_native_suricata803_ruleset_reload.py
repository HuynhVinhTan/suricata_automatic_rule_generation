#!/usr/bin/env python3
"""Run a disposable native Suricata 8.0.3 ruleset reload sequence.

This test starts only the caller-supplied local Linux binary, on loopback, with
an isolated config, rules directory, socket, and log directory. It does not
connect to a VM or use project/production Suricata configuration.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from netids.isolated_suricata_runtime import IsolatedRuntimeError, IsolatedSuricataRuntime


EXACT_CANDIDATE_SHA256 = "171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49"
SYNTHETIC_RULE = (
    'alert tcp any any -> any any '
    '(msg:"G5R4 SYNTHETIC RULESET CONTRACT FIXTURE"; sid:9900001; rev:1;)\n'
).encode("ascii")
EMPTY_RULES = b"# Disposable native ruleset reload test: intentionally empty.\n"
RELOAD_CYCLES = 10


def _run(argv: list[str], *, timeout: float = 30.0):
    started = time.monotonic_ns()
    process = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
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
    try:
        return IsolatedSuricataRuntime._parse_socket_response(record["stdout"])
    except IsolatedRuntimeError as exc:
        raise RuntimeError(f"Native CLI response parser rejected captured stdout: {exc}") from exc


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


def run_test(args):
    root = args.workdir.resolve()
    if root.exists() or root.is_symlink():
        raise RuntimeError(f"Refusing to reuse native integration evidence directory: {root}")
    root.mkdir(mode=0o700, parents=True)
    rules = root / "rules"
    logs = root / "logs"
    rules.mkdir(mode=0o700)
    logs.mkdir(mode=0o700)
    socket = root / "runtime" / "suricata.sock"
    (root / "runtime").mkdir(mode=0o700)
    active = rules / "active.rules"
    config = root / "suricata.yaml"
    config.write_text(_config_text(root, socket), encoding="utf-8")

    exact_bytes = None
    exact_hash_status = "unavailable"
    if args.candidate_rules is not None:
        candidate_path = args.candidate_rules.resolve()
        if candidate_path.is_file():
            candidate_bytes = candidate_path.read_bytes()
            digest = hashlib.sha256(candidate_bytes).hexdigest()
            if digest == EXACT_CANDIDATE_SHA256:
                exact_bytes = candidate_bytes
                exact_hash_status = "exact_match"
            else:
                exact_hash_status = f"hash_mismatch:{digest}"
    rule_bytes = exact_bytes if exact_bytes is not None else SYNTHETIC_RULE
    if exact_bytes is not None and re.search(rb"(?<!\d)sid\s*:\s*9103005\s*;", exact_bytes) is None:
        raise RuntimeError("exact-hash candidate bytes do not contain SID 9103005")
    rule_label = "exact_frozen_candidate" if exact_bytes is not None else "synthetic_contract_fixture"

    env = {
        "suricata_version": _run([args.suricata, "-V"]),
        "suricata_build_info": _run([args.suricata, "--build-info"]),
        "suricatasc_help": _run([args.suricatasc, "--help"]),
        "wsl_kernel": platform.release(),
        "source_sha256": args.source_sha256,
        "runtime_path": str(Path(args.suricata).resolve()),
        "suricatasc_path": str(Path(args.suricatasc).resolve()),
        "workdir": str(root),
        "af_packet_loopback": "tested by native daemon start",
        "unix_socket": str(socket),
        "exact_candidate_sha256_expected": EXACT_CANDIDATE_SHA256,
        "candidate_search_status": exact_hash_status,
        "ruleset_under_test": rule_label,
        "candidate_rule_sha256": hashlib.sha256(rule_bytes).hexdigest(),
    }
    _require_ok(env["suricata_version"], "suricata -V")
    if "Suricata version 8.0.3 RELEASE" not in env["suricata_version"]["stdout"]:
        raise RuntimeError(f"Exact Suricata 8.0.3 RELEASE required: {env['suricata_version']['stdout']}")
    _require_ok(env["suricata_build_info"], "suricata --build-info")
    _require_ok(env["suricatasc_help"], "suricatasc --help")
    if "AF_PACKET" not in env["suricata_build_info"]["stdout"]:
        raise RuntimeError("Native Suricata build info does not report AF_PACKET support")

    empty_sha = _write_rules(active, EMPTY_RULES)
    env["empty_rules_sha256"] = empty_sha
    env["effective_config_sha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
    daemon_log = (logs / "daemon.stdout-stderr.log").open("wb")
    daemon_argv = [
        "sudo", "-n", args.suricata, "-c", str(config), "-l", str(logs),
        "--af-packet=lo", "--pidfile", str(root / "runtime" / "suricata.pid"),
        "--init-errors-fatal", "-k", "none",
    ]
    daemon = subprocess.Popen(daemon_argv, cwd=root, stdout=daemon_log, stderr=subprocess.STDOUT)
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
    }

    def native(command):
        record = _run([args.suricatasc, "-c", command, str(socket)])
        record["command"] = command
        record["raw_response"] = record["stdout"]
        if record["exit_code"] == 0:
            record["parsed_message"] = _parse(record)
        commands.append(record)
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
            raise RuntimeError(f"Native ruleset-stats mismatch: expected {expected_loaded}/0/0, got {stats}")
        return stats

    try:
        socket_deadline = time.monotonic() + 30
        while not socket.exists() and daemon.poll() is None and time.monotonic() < socket_deadline:
            time.sleep(0.1)
        if not socket.exists():
            raise RuntimeError(
                "Native UNIX socket did not become ready; inspect daemon.stdout-stderr.log "
                "for AF_PACKET loopback or startup failure"
            )
        initial = check_stats(0)
        result["initial_empty_stats"] = initial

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
                    raise RuntimeError("Exact SID 9103005 appears in native failed-rules response")
            native("ruleset-reload-time")

            _write_rules(active, EMPTY_RULES)
            start_ns = time.monotonic_ns()
            native("ruleset-reload-rules")
            empty_stats = check_stats(0)
            # Match the runtime's calibrated reserve: include an additional
            # native empty-ruleset stats verification in each timing sample.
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

        result["native_socket_contract_pass"] = True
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
        if daemon.poll() is None and socket.exists():
            try:
                native("shutdown")
                daemon.wait(timeout=20)
            except Exception as exc:
                result["shutdown_error"] = f"{type(exc).__name__}: {exc}"
        if daemon.poll() is None:
            daemon.terminate()
            try:
                daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=10)
        result["process_exit_code"] = daemon.poll()
        result["process_stopped"] = daemon.poll() is not None
        result["socket_removed"] = not socket.exists()
        result["daemon_log_path"] = str(logs / "daemon.stdout-stderr.log")
        result["completed_at"] = datetime.now(timezone.utc).isoformat()
        daemon_log.flush()
        os.fsync(daemon_log.fileno())
        daemon_log.close()
        result["daemon_log_sha256"] = hashlib.sha256(
            (logs / "daemon.stdout-stderr.log").read_bytes()
        ).hexdigest()
        (root / "native-integration.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8",
        )
    if daemon.poll() is None or socket.exists():
        raise RuntimeError("Native process or UNIX socket was not cleaned up")
    if result.get("native_socket_contract_pass") is not True:
        raise RuntimeError("Native socket contract sequence did not pass")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suricata", type=Path, required=True)
    parser.add_argument("--suricatasc", type=Path, required=True)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--source-sha256", required=True)
    parser.add_argument("--candidate-rules", type=Path)
    args = parser.parse_args(argv)
    result = run_test(args)
    print(json.dumps({
        "native_socket_contract_pass": result["native_socket_contract_pass"],
        "exact_candidate_native_load": result["exact_candidate_native_load"],
        "evidence": str(args.workdir.resolve() / "native-integration.json"),
        "timings": result.get("timings"),
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"native Suricata integration failed: {exc}", file=sys.stderr)
        raise SystemExit(1)

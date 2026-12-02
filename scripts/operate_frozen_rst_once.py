#!/usr/bin/env python3
"""Run one owner-authorized SID9103005 isolated activation and rollback."""

from __future__ import annotations

import argparse
import getpass
import json
import math
import os
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

if __package__ in (None, ""):
    _repository_root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(_repository_root), str(_repository_root / "src")]

from netids.g5_frozen_candidate import (
    FROZEN_OWNER_DOMAIN,
    FROZEN_REPLAY_DOMAIN,
    FROZEN_RUNTIME_DOMAIN,
    FROZEN_RUNTIME_SCHEMA,
    FrozenCandidateError,
    verify_frozen_candidate,
    verify_frozen_owner_authorization,
    verify_frozen_replay_attestation,
    verify_frozen_runtime_result,
)
from netids.isolated_suricata_runtime import (
    IsolatedSuricataRuntime, VM1_HOST, is_verified_vm1_host,
    plan_effective_runtime_configuration, validate_attempt_namespace,
    _redact_diagnostic,
)
from netids.lifecycle_ed25519 import private_key_matches_public, sha256_file, sign_record
from netids.g5_runtime_budget import (
    enforce_runtime_prompt_delay, verify_execution_budget_manifest,
)
from netids.latency import LatencyTrace
from netids.privilege_separation import require_root_operator_if_supported
from netids.rule_lifecycle import RuleLifecycle
from scripts.operate_isolated_once import OperationError, _digest, _read_json, _require_candidate_baseline, production_snapshot


SID = 9103005
RUNTIME_ID = "suricata-vm1:isolated-lifecycle-9103005:lo"


def _write_exclusive(path, value):
    if path.exists() or path.is_symlink():
        raise OperationError("output exists; refusing overwrite")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def _preflight_failure_record(*, phase, exc, authorization=None, now=None):
    now = now or datetime.now(timezone.utc)
    remaining = None
    try:
        expires = datetime.fromisoformat(
            str(authorization["expires_at"]).replace("Z", "+00:00")
        )
        if expires.tzinfo is not None:
            remaining = max(0.0, (expires.astimezone(timezone.utc) - now.astimezone(timezone.utc)).total_seconds())
    except (KeyError, TypeError, ValueError, AttributeError):
        pass
    return {
        "schema_version": "g5_frozen_preflight_failure_v1",
        "created_at": now.astimezone(timezone.utc).isoformat(),
        "failure_phase": str(phase),
        "exception_type": type(exc).__name__,
        "exception_message": _redact_diagnostic(str(exc)),
        "remaining_authorization_seconds": remaining,
        "attempt_created": False,
        "suricata_started": False,
        "outcome": "PREFLIGHT_REJECTED",
    }


def _write_preflight_failure(path, *, isolated_root, phase, exc, authorization=None):
    path = Path(path).resolve()
    root = Path(isolated_root).resolve()
    if path.is_relative_to(root):
        raise OperationError("preflight failure output must remain outside the attempt root")
    _write_exclusive(path, _preflight_failure_record(
        phase=phase, exc=exc, authorization=authorization,
    ))


_PREFLIGHT_FAILURE_PHASES = {
    "operator_validation", "candidate_validation", "replay_attestation",
    "authorization_verification", "runtime_prompt_deadline", "scope_verification",
    "stage_a_admission", "production_snapshot", "runtime_keypair_verification",
    "runtime_private_key_loading",
}


def _probe_paths(specs, probe_plan):
    if not isinstance(specs, (list, tuple)) or len(specs) != len(probe_plan):
        raise OperationError("exactly six signed cohort probes are required")
    expected = {probe["case"]: probe for probe in probe_plan}
    paths = {}
    for spec in specs:
        if "=" not in str(spec):
            raise OperationError("probe must be CASE=ABSOLUTE_PATH")
        case, raw_path = str(spec).split("=", 1)
        if case not in expected or case in paths or not raw_path:
            raise OperationError("probe case substitution or duplicate")
        path = Path(raw_path)
        if path.is_symlink() or not path.is_file():
            raise OperationError(f"probe path is not a regular file: {path}")
        if sha256_file(path) != expected[case]["pcap_sha256"]:
            raise OperationError(f"probe hash mismatch for {case}")
        paths[case] = path
    if set(paths) != set(expected):
        raise OperationError("probes do not cover the exact signed cohort")
    return [dict(probe, path=paths[probe["case"]]) for probe in probe_plan]


def _require_runtime_keypair(runtime_private_pem, runtime_private_password, runtime_public_pem):
    if not private_key_matches_public(runtime_private_pem, runtime_private_password, runtime_public_pem):
        raise OperationError("runtime private/public key mismatch")


def _production_state(before, after):
    if not isinstance(before, dict) or not isinstance(after, dict):
        return "not_verified"
    return "unchanged" if before == after else "changed"


def _cleanup_state_without_runtime(attempt_root: Path):
    """Prove absence when Stage B never returned a runtime owner object."""
    attempt_root = Path(attempt_root)
    owned_artifacts = (
        attempt_root / "runtime" / "lab-suricata.pid",
        attempt_root / "runtime" / "lab-suricata.socket",
        attempt_root / "rules" / "active.rules",
    )
    namespace_absent = not attempt_root.exists() and not attempt_root.is_symlink()
    artifacts_absent = not any(path.exists() or path.is_symlink() for path in owned_artifacts)
    verified = namespace_absent and artifacts_absent
    return {
        "process_stopped": verified,
        "artifacts_removed": verified,
        "cleanup_verified": verified,
        "cleanup_status": "not_needed" if verified else "failed",
    }


def _plan_frozen_runtime_admission(
    *, candidate, replay, budget_manifest, probe_specs, isolated_yaml,
    isolated_root, attempt_id,
):
    """Pure Stage A: bind the signed budget to all exact inputs before writes."""
    if not verify_execution_budget_manifest(
        budget_manifest, require_dependency_binding=True,
    ):
        raise OperationError("execution budget manifest does not recalculate exactly")
    if (
        budget_manifest.get("candidate_id") != candidate.get("candidate_id")
        or budget_manifest.get("replay_attestation_sha256") != _digest(replay)
        or budget_manifest.get("attempt_id") != attempt_id
    ):
        raise OperationError("budget candidate, replay or attempt binding mismatch")
    probe_plan = _probe_paths(probe_specs, replay.get("probe_plan"))
    signed_probes = budget_manifest.get("probes")
    if not isinstance(signed_probes, list) or len(signed_probes) != 6 or len(probe_plan) != 6:
        raise OperationError("budget requires the exact six replay probes")
    for actual, signed in zip(probe_plan, signed_probes):
        if (
            actual.get("case") != signed.get("case")
            or actual.get("label") != signed.get("label")
            or actual.get("pcap_sha256") != signed.get("pcap_sha256")
        ):
            raise OperationError("budget probe identity differs from signed replay attestation")
        try:
            packet_count = IsolatedSuricataRuntime._pcap_packet_count(
                actual["path"], expected_sha256=signed["pcap_sha256"],
            )
        except (KeyError, OSError, ValueError, TypeError) as exc:
            raise OperationError("could not independently count a frozen PCAP") from exc
        if packet_count != signed.get("packet_count"):
            raise OperationError(f"actual PCAP packet count mismatch for {actual['case']}")
    plan = plan_effective_runtime_configuration(
        isolated_yaml, root=Path(isolated_root), attempt_id=attempt_id,
    )
    if plan["effective_config_sha256"] != budget_manifest.get("isolated_config_sha256"):
        raise OperationError("effective isolated configuration hash mismatch")
    if plan["dependency_inventory"] != budget_manifest.get("dependency_inventory"):
        raise OperationError("configuration dependency inventory differs from signed budget")
    if plan["stats_interval_seconds"] != budget_manifest.get("stats_interval_seconds"):
        raise OperationError("effective stats.interval differs from signed budget")
    if plan["acl_operation_plan"] != budget_manifest.get("acl_operation_plan"):
        raise OperationError("actual ACL operation plan differs from signed budget")
    plan["probe_plan"] = probe_plan
    return plan


def _deadline_from_authorization(
    authorization, *, started_at: datetime, started_monotonic: float,
):
    if not isinstance(authorization, dict) or not isinstance(authorization.get("expires_at"), str):
        raise OperationError("signed authorization expiry is missing")
    try:
        expires = datetime.fromisoformat(authorization["expires_at"].replace("Z", "+00:00"))
    except ValueError as exc:
        raise OperationError("signed authorization expiry is invalid") from exc
    if expires.tzinfo is None or started_at.tzinfo is None:
        raise OperationError("signed authorization expiry must include a timezone")
    try:
        approved = datetime.fromisoformat(str(authorization.get("approved_at", "")).replace("Z", "+00:00"))
    except ValueError as exc:
        raise OperationError("signed authorization approval time is invalid") from exc
    if approved.tzinfo is None:
        raise OperationError("signed authorization approval time must include a timezone")
    if expires <= started_at.astimezone(timezone.utc):
        raise OperationError("signed authorization has expired")
    lifetime = (expires - approved).total_seconds()
    if not math.isfinite(lifetime) or lifetime <= 0 or lifetime > 900:
        raise OperationError("signed authorization lifetime exceeds 900-second maximum")
    expires = expires.astimezone(timezone.utc)
    remaining = (expires - started_at.astimezone(timezone.utc)).total_seconds()
    if not math.isfinite(remaining) or remaining <= 0:
        raise OperationError("signed authorization has expired")
    return started_monotonic + remaining, expires.isoformat(), remaining


def _check_outer_deadline(deadline_monotonic):
    if time.monotonic() >= deadline_monotonic:
        raise OperationError("signed authorization expired during the complete attempt")


def _execute_frozen_once_impl(
    *, candidate_file, replay_file, owner_file, replay_public_file, owner_public_file,
    runtime_public_file,
    production_yaml, production_rules, isolated_yaml, isolated_root,
    attempt_id, probe_specs, audit_path, failure_path,
    runtime_private_pem, runtime_private_password,
    budget_manifest=None, runtime_prompt_completed_at=None, _phase_callback=None,
):
    mark_phase = _phase_callback or (lambda _phase, _authorization=None: None)
    mark_phase("operator_validation")
    attempt_started_at = datetime.now(timezone.utc)
    started_monotonic = time.monotonic()
    if not is_verified_vm1_host():
        raise OperationError("owner authorization is only for verified VM1")
    try:
        require_root_operator_if_supported()
    except RuntimeError as exc:
        raise OperationError(str(exc)) from exc
    try:
        attempt_evidence_root, _ = validate_attempt_namespace(isolated_root, attempt_id)
    except ValueError as exc:
        raise OperationError(str(exc)) from exc
    if not Path(failure_path).resolve().is_relative_to(attempt_evidence_root):
        raise OperationError("attempt evidence output must remain inside its attempt namespace")
    candidate = _read_json(candidate_file)
    replay = _read_json(replay_file)
    owner = _read_json(owner_file)
    mark_phase("candidate_validation", owner)
    trace_run_id = candidate.get("run_id") if isinstance(candidate.get("run_id"), str) else f"invalid-g5-{SID}"
    latency = LatencyTrace(
        run_id=trace_run_id,
        host=socket.gethostname(),
        clock_sync={"status": "same_process_monotonic", "offset_ms": 0.0},
    )
    for name, component in (
        ("capture", "capture"),
        ("capture_sealing", "capture"),
        ("handoff_transport", "transport"),
        ("handoff_receipt", "transport"),
        ("worker_queue", "worker"),
        ("worker_processing", "worker"),
        ("feature_extraction", "ai"),
        ("model_inference", "ai"),
        ("hybrid_evaluation", "hybrid"),
        ("candidate_generation", "hybrid"),
        ("owner_approval_wait", "human"),
    ):
        latency.record(name, status="not_measured", component=component)
    replay_public = Path(replay_public_file).read_bytes()
    owner_public = Path(owner_public_file).read_bytes()
    runtime_public = Path(runtime_public_file).read_bytes()
    try:
        with latency.stage("candidate_validation", component="hybrid"):
            verify_frozen_candidate(candidate, candidate.get("baseline_comparison"))
    except FrozenCandidateError as exc:
        raise OperationError(str(exc)) from exc
    mark_phase("replay_attestation", owner)
    with latency.stage("replay_attestation", component="human"):
        if not verify_frozen_replay_attestation(candidate, replay, replay_public):
            raise OperationError("untrusted or mismatched frozen replay attestation")
    mark_phase("authorization_verification", owner)
    with latency.stage("owner_authorization_verification", component="human"):
        if not verify_frozen_owner_authorization(
            candidate, replay, owner, replay_public, owner_public, runtime_public,
            now=attempt_started_at, budget_manifest=budget_manifest,
            require_budget_binding=True,
        ):
            raise OperationError("untrusted or mismatched frozen owner authorization")
    if not isinstance(budget_manifest, dict):
        raise OperationError("signed execution budget manifest is required")
    deadline, authorization_expires_at, authorization_remaining_at_start = (
        _deadline_from_authorization(
            owner, started_at=attempt_started_at, started_monotonic=started_monotonic,
        )
    )
    mark_phase("runtime_prompt_deadline", owner)
    _check_outer_deadline(deadline)
    try:
        enforce_runtime_prompt_delay(
            approved_at=datetime.fromisoformat(owner["approved_at"]),
            prompt_completed_at=runtime_prompt_completed_at or datetime.now(timezone.utc),
            expires_at=datetime.fromisoformat(owner["expires_at"]),
            complete_execution_budget_seconds=budget_manifest["complete_execution_budget_seconds"],
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise OperationError(str(exc)) from exc
    mark_phase("scope_verification", owner)
    if (
        owner.get("runtime_id") != RUNTIME_ID
        or owner.get("target_vm") != VM1_HOST
        or owner.get("interface") != "lo"
        or owner.get("isolated_root") != str(Path(isolated_root).resolve())
    ):
        raise OperationError("frozen owner authorization scope mismatch")
    if Path(audit_path).resolve() != Path(isolated_root).resolve() / "audit" / "owner-once.jsonl":
        raise OperationError("audit path must be the candidate-specific persistent one-shot ledger")
    _check_outer_deadline(deadline)
    mark_phase("stage_a_admission", owner)
    admitted_plan = _plan_frozen_runtime_admission(
        candidate=candidate, replay=replay, budget_manifest=budget_manifest,
        probe_specs=probe_specs, isolated_yaml=isolated_yaml,
        isolated_root=isolated_root, attempt_id=attempt_id,
    )
    probe_plan = admitted_plan["probe_plan"]
    mark_phase("production_snapshot", owner)
    with latency.stage("production_safety_snapshot_before", component="runtime"):
        before = production_snapshot(production_yaml, production_rules, forbidden_sid=SID)
    _check_outer_deadline(deadline)
    _require_candidate_baseline(candidate, before)
    mark_phase("runtime_keypair_verification", owner)
    with latency.stage("probe_hash_verification", component="runtime"):
        _require_runtime_keypair(runtime_private_pem, runtime_private_password, runtime_public)
    _check_outer_deadline(deadline)
    mark_phase("runtime_execution", owner)
    lifecycle = None
    runtime = None
    after = None
    operation_error = None
    cleanup_verified = False
    cleanup_process_stopped = False
    cleanup_artifacts_removed = False
    signed = None
    try:
        _check_outer_deadline(deadline)
        mark_phase("runtime_construction", owner)
        runtime = IsolatedSuricataRuntime(
            config=isolated_yaml,
            attack_pcap=next(probe["path"] for probe in probe_plan if probe["label"] == "ATTACK"),
            attack_sha256=next(probe["pcap_sha256"] for probe in probe_plan if probe["label"] == "ATTACK"),
            normal_pcap=next(probe["path"] for probe in probe_plan if probe["label"] == "NORMAL"),
            normal_sha256=next(probe["pcap_sha256"] for probe in probe_plan if probe["label"] == "NORMAL"),
            probe_plan=probe_plan, deadline_monotonic=deadline,
            require_rollback_calibration=True,
            expected_acl_operation_plan=budget_manifest["acl_operation_plan"],
            admitted_plan=admitted_plan, defer_preflight=True,
            signed_activation_budget_seconds=budget_manifest["activation_window_seconds"],
            candidate_sid=SID, candidate_rule_sha256=candidate["rule_sha256"],
            root=isolated_root, attempt_id=attempt_id, latency_trace=latency,
        )
        mark_phase("runtime_prepare_attempt", owner)
        runtime.prepare_attempt()
        mark_phase("attempt_namespace_prepared", owner)
        lifecycle = RuleLifecycle(
            audit_path, isolated_root=isolated_root,
            replay_verification_key=replay_public, owner_verification_key=owner_public,
            attestation_mode="ed25519", replay_domain=FROZEN_REPLAY_DOMAIN,
            owner_domain=FROZEN_OWNER_DOMAIN,
        )
        proposed = lifecycle.create_candidate(candidate)
        mark_phase("lifecycle_candidate_created", owner)
        lifecycle.transition(proposed, "VALIDATING")
        lifecycle.record_validation(proposed, replay)
        lifecycle.transition(proposed, "AWAITING_APPROVAL")
        lifecycle.approve(proposed, owner)
        mark_phase("lifecycle_approval_recorded", owner)
        staged = lifecycle.stage(proposed, Path(isolated_root) / "rules", activate=True, runtime=runtime)
        _check_outer_deadline(deadline)
        if staged.get("status") != "active_in_isolated_lab":
            raise OperationError("candidate did not reach verified active isolated state")
        mark_phase("isolated_activation_verified", owner)
        lifecycle.rollback(proposed, runtime=runtime)
        _check_outer_deadline(deadline)
        if proposed.get("state") != "ROLLED_BACK":
            raise OperationError("mandatory rollback was not verified")
        mark_phase("mandatory_rollback_verified", owner)
        if (
            runtime.activation_window_started_monotonic is None
            or runtime.activation_window_ended_monotonic is None
            or runtime.activation_window_within_limit is not True
        ):
            raise OperationError("candidate activation exceeded 300 seconds or was not completely verified")
        with latency.stage("production_safety_snapshot_after", component="runtime"):
            after = production_snapshot(production_yaml, production_rules, forbidden_sid=SID)
        _check_outer_deadline(deadline)
        if before != after:
            raise OperationError("production before/after state changed")
        attempt_elapsed_seconds = max(0.0, time.monotonic() - started_monotonic)
        result = {
            "schema_version": FROZEN_RUNTIME_SCHEMA,
            "candidate_id": candidate["candidate_id"],
            "sid": SID,
            "rule_file_sha256": candidate["rule_file_sha256"],
            "replay_evidence_sha256": _digest(replay),
            "owner_authorization_sha256": _digest(owner),
            "attempt_elapsed_seconds": attempt_elapsed_seconds,
            "activation_elapsed_seconds": runtime.activation_elapsed_seconds,
            "max_activation_seconds": 300,
            "activation_window_started_at": runtime.activation_window_started_at,
            "activation_window_ended_at": runtime.activation_window_ended_at,
            "authorization_expires_at": authorization_expires_at,
            "authorization_remaining_seconds_at_start": authorization_remaining_at_start,
            "attempt_started_at": attempt_started_at.isoformat(),
            "attempt_elapsed_clock": "monotonic",
            "deadline_enforced": True,
            "candidate_loaded": True,
            "attack_replay_passed": True,
            "normal_replay_passed": True,
            "negative_control_passed": True,
            "rollback_verified": True,
            "post_rollback_verified": True,
            "child_process_cleanup_verified": runtime.process is not None and runtime.process.poll() is not None,
            "production_unchanged": True,
            "probe_results": runtime.probe_results,
            "production_before": before,
            "production_after": after,
            "lifecycle_audit_records": lifecycle.verify_audit(),
            "outcome": "VERIFIED_ISOLATED_ACTIVATION_AND_ROLLBACK",
            "approved": False,
            "deployed": False,
            "latency_trace_binding": "signed_runtime_result_field",
            "latency_trace": latency.as_dict(),
        }
        if not private_key_matches_public(runtime_private_pem, runtime_private_password, runtime_public):
            raise OperationError("runtime private key does not match the trusted runtime public key")
        signed = sign_record(result, runtime_private_pem, runtime_private_password, domain=FROZEN_RUNTIME_DOMAIN)
        _check_outer_deadline(deadline)
        verify_frozen_runtime_result(candidate, replay, signed, runtime_public)
        mark_phase("runtime_evidence_signed", owner)
    except Exception as exc:
        operation_error = exc
    finally:
        if runtime is not None:
            try:
                cleanup_verified = runtime.shutdown() is True
                if not cleanup_verified and operation_error is None:
                    operation_error = OperationError("isolated runtime cleanup was not verified")
            except Exception as cleanup_error:
                cleanup_verified = False
                operation_error = operation_error or cleanup_error
            cleanup_process_stopped = runtime.process is None or runtime.process.poll() is not None
            cleanup_artifacts_removed = not any(
                path.exists() for path in (runtime.pidfile, runtime.socket_path, runtime.active_rules)
            )
        else:
            cleanup = _cleanup_state_without_runtime(attempt_evidence_root)
            cleanup_process_stopped = cleanup["process_stopped"]
            cleanup_artifacts_removed = cleanup["artifacts_removed"]
            cleanup_verified = cleanup["cleanup_verified"]

    if operation_error is None and time.monotonic() >= deadline:
        operation_error = OperationError("signed authorization expired during cleanup")

    if operation_error is not None:
        if before is not None:
            try:
                after = production_snapshot(production_yaml, production_rules, forbidden_sid=SID)
            except Exception:
                after = None
        production_state = _production_state(before, after)
        audit_records = None
        if lifecycle is not None:
            try:
                audit_records = lifecycle.verify_audit()
            except Exception:
                audit_records = None
        diagnostic_path = getattr(runtime, "diagnostic_path", None) if runtime is not None else None
        diagnostic_sha256 = (
            sha256_file(diagnostic_path) if diagnostic_path is not None and diagnostic_path.is_file() else None
        )
        rollback_verified = bool(
            runtime is not None
            and runtime.rollback_verified
            and runtime.post_rollback_verified
        )
        rollback_status = (
            "verified" if rollback_verified
            else "unverified" if runtime is not None and runtime.rollback_attempted
            else "not_attempted"
        )
        report = {
            "schema_version": "g5_frozen_runtime_failure_v1",
            "candidate_id": candidate.get("candidate_id"),
            "sid": SID,
            "attempt_id": attempt_id,
            "attempt_evidence_root": str(
                getattr(runtime, "attempt_root", attempt_evidence_root)
            ),
            "failure_phase": getattr(runtime, "failure_phase", None) or "operator",
            "primary_failure_phase": getattr(runtime, "primary_failure_phase", None)
            or getattr(runtime, "failure_phase", None) or "operator",
            "primary_failure_reason": getattr(runtime, "primary_failure_reason", None),
            "failure_reason": str(operation_error),
            "outcome": "FAILED",
            "accepted": False,
            "rollback_status": rollback_status,
            "rollback_verified": rollback_verified,
            "cleanup_status": (
                "verified" if cleanup_verified else "failed"
                if runtime is not None or attempt_evidence_root.exists() else "not_needed"
            ),
            "cleanup_verified": cleanup_verified,
            "cleanup_process_stopped": cleanup_process_stopped,
            "cleanup_artifacts_removed": cleanup_artifacts_removed,
            "production_state": production_state,
            "production_unchanged": production_state == "unchanged",
            "production_before": before,
            "production_after": after,
            "replay_evidence_sha256": _digest(replay),
            "owner_authorization_sha256": _digest(owner),
            "lifecycle_audit_records": audit_records,
            "lifecycle_audit_sha256": sha256_file(audit_path) if Path(audit_path).is_file() else None,
            "diagnostic_log_path": str(diagnostic_path) if diagnostic_path is not None else None,
            "diagnostic_log_sha256": diagnostic_sha256,
            "probe_results": list(getattr(runtime, "probe_results", ())) if runtime is not None else [],
            "attempt_elapsed_seconds": max(0.0, time.monotonic() - started_monotonic),
            "activation_elapsed_seconds": (
                getattr(runtime, "activation_elapsed_seconds", None) if runtime is not None else None
            ),
            "max_activation_seconds": 300,
            "activation_window_started_at": (
                getattr(runtime, "activation_window_started_at", None) if runtime is not None else None
            ),
            "activation_window_ended_at": (
                getattr(runtime, "activation_window_ended_at", None) if runtime is not None else None
            ),
            "authorization_expires_at": authorization_expires_at,
            "authorization_remaining_seconds_at_start": authorization_remaining_at_start,
            "attempt_started_at": attempt_started_at.isoformat(),
            "attempt_elapsed_clock": "monotonic",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "latency_trace_binding": "unsigned_failure_record_field",
            "latency_trace": latency.as_dict(),
        }
        _write_exclusive(failure_path, report)
        raise operation_error
    return signed


def execute_frozen_once(
    *, candidate_file, replay_file, owner_file, replay_public_file, owner_public_file,
    runtime_public_file, production_yaml, production_rules, isolated_yaml, isolated_root,
    attempt_id, probe_specs, audit_path, failure_path, runtime_private_pem,
    runtime_private_password, budget_manifest=None, preflight_failure_path=None,
    runtime_prompt_completed_at=None,
):
    state = {"phase": "operator_validation", "authorization": None}

    def mark_phase(phase, authorization=None):
        state["phase"] = phase
        if authorization is not None:
            state["authorization"] = authorization
        print(f"EXECUTION_PHASE={phase}", flush=True)

    try:
        return _execute_frozen_once_impl(
            candidate_file=candidate_file, replay_file=replay_file,
            owner_file=owner_file, replay_public_file=replay_public_file,
            owner_public_file=owner_public_file, runtime_public_file=runtime_public_file,
            production_yaml=production_yaml, production_rules=production_rules,
            isolated_yaml=isolated_yaml, isolated_root=isolated_root,
            attempt_id=attempt_id, probe_specs=probe_specs, audit_path=audit_path,
            failure_path=failure_path, runtime_private_pem=runtime_private_pem,
            runtime_private_password=runtime_private_password,
            budget_manifest=budget_manifest,
            runtime_prompt_completed_at=runtime_prompt_completed_at,
            _phase_callback=mark_phase,
        )
    except Exception as exc:
        if preflight_failure_path is not None and state["phase"] in _PREFLIGHT_FAILURE_PHASES:
            _write_preflight_failure(
                preflight_failure_path, isolated_root=isolated_root,
                phase=state["phase"], exc=exc, authorization=state["authorization"],
            )
        print(f"FINAL_EXECUTION_PHASE={state['phase']}", flush=True)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    paths = (
        "candidate", "replay", "owner-authorization", "replay-public", "owner-public", "runtime-public",
        "production-yaml", "production-rules", "isolated-yaml", "isolated-root",
        "audit-path", "runtime-private",
        "evidence-output", "failure-output", "preflight-failure-output",
        "budget-manifest",
    )
    for name in paths:
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument("--probe", action="append", required=True, help="six CASE=ABSOLUTE_PATH entries from the signed cohort")
    args = parser.parse_args(argv)
    phase = "operator_validation"
    owner_preview = None
    try:
        preflight_path = args.preflight_failure_output.resolve()
        if preflight_path.is_relative_to(args.isolated_root.resolve()):
            raise OperationError("preflight failure output must be outside the isolated runtime root")
        if preflight_path.exists() or preflight_path.is_symlink():
            raise OperationError("preflight failure output exists; refusing overwrite")
        phase = "budget_manifest_validation"
        budget_manifest = json.loads(args.budget_manifest.read_text(encoding="utf-8"))
        owner_preview = _read_json(args.owner_authorization)
        phase = "output_path_validation"
        if args.evidence_output.exists() or args.failure_output.exists():
            raise OperationError("evidence/failure output exists; never overwrite")
        phase = "attempt_namespace_validation"
        attempt_evidence_root, _ = validate_attempt_namespace(args.isolated_root, args.attempt_id)
        if not args.evidence_output.resolve().is_relative_to(attempt_evidence_root):
            raise OperationError("evidence output must remain inside its attempt namespace")
        if not args.failure_output.resolve().is_relative_to(attempt_evidence_root):
            raise OperationError("failure output must remain inside its attempt namespace")
    except Exception as exc:
        _write_preflight_failure(
            preflight_path, isolated_root=args.isolated_root,
            phase=phase, exc=exc, authorization=owner_preview,
        )
        print(f"PREFLIGHT_FAILURE_RECORD={preflight_path}", flush=True)
        print(f"OPERATOR_ERROR={_redact_diagnostic(str(exc))}", file=sys.stderr, flush=True)
        print(f"FINAL_EXECUTION_PHASE={phase}", flush=True)
        return 2

    prompt_started = datetime.now(timezone.utc)
    print(f"RUNTIME_KEY_PROMPT_START_UTC={prompt_started.isoformat()}", flush=True)
    try:
        password = getpass.getpass("Runtime encrypted signing key passphrase: ").encode()
    except Exception as exc:
        _write_preflight_failure(
            preflight_path, isolated_root=args.isolated_root,
            phase="runtime_key_prompt", exc=exc, authorization=owner_preview,
        )
        print(f"PREFLIGHT_FAILURE_RECORD={preflight_path}", flush=True)
        print(f"OPERATOR_ERROR={_redact_diagnostic(str(exc))}", file=sys.stderr, flush=True)
        print("FINAL_EXECUTION_PHASE=runtime_key_prompt", flush=True)
        return 2
    prompt_completed = datetime.now(timezone.utc)
    print(f"RUNTIME_KEY_PROMPT_COMPLETE_UTC={prompt_completed.isoformat()}", flush=True)
    try:
        runtime_private_pem = args.runtime_private.read_bytes()
    except Exception as exc:
        _write_preflight_failure(
            preflight_path, isolated_root=args.isolated_root,
            phase="runtime_private_key_loading", exc=exc, authorization=owner_preview,
        )
        print(f"PREFLIGHT_FAILURE_RECORD={preflight_path}", flush=True)
        print(f"OPERATOR_ERROR={_redact_diagnostic(str(exc))}", file=sys.stderr, flush=True)
        print("FINAL_EXECUTION_PHASE=runtime_private_key_loading", flush=True)
        return 2
    try:
        evidence = execute_frozen_once(
            candidate_file=args.candidate, replay_file=args.replay,
            owner_file=args.owner_authorization, replay_public_file=args.replay_public,
            owner_public_file=args.owner_public, runtime_public_file=args.runtime_public,
            production_yaml=args.production_yaml,
            production_rules=args.production_rules, isolated_yaml=args.isolated_yaml,
            isolated_root=args.isolated_root, attempt_id=args.attempt_id, probe_specs=args.probe,
            audit_path=args.audit_path, failure_path=args.failure_output,
            runtime_private_pem=runtime_private_pem, runtime_private_password=password,
            budget_manifest=budget_manifest, preflight_failure_path=preflight_path,
            runtime_prompt_completed_at=prompt_completed,
        )
        _write_exclusive(args.evidence_output, evidence)
        print(f"Frozen runtime evidence saved: {args.evidence_output}")
        print("FINAL_EXECUTION_PHASE=complete", flush=True)
        return 0
    except Exception as exc:
        print(f"OPERATOR_ERROR={_redact_diagnostic(str(exc))}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

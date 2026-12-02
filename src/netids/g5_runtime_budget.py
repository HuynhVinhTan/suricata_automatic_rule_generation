"""Deterministic admission budgets for the one-shot frozen G5 runtime."""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Mapping


MAX_OWNER_AUTHORIZATION_SECONDS = 900
MIN_REMAINING_AFTER_OWNER_SIGN_SECONDS = 720
MIN_REMAINING_AFTER_RUNTIME_PROMPT_SECONDS = 420
REPLAY_RATE_PACKETS_PER_SECOND = 150.0
REPLAY_ALLOWANCE_SECONDS = 5.0
OBSERVATION_SECONDS = 15.0
MAX_BASELINE_WAIT_SECONDS = 15.0
ACL_SUBPROCESS_TIMEOUT_SECONDS = 2.0
SAFETY_MARGIN_SECONDS = 120.0
SIGNING_TO_EXECUTION_RESERVE_SECONDS = 10.0
LEGACY_SIGNING_TO_EXECUTION_RESERVE_SECONDS = 60.0
SYNTAX_VALIDATION_SECONDS = 60.0
SHUTDOWN_PHASE_SECONDS = 35.0
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_BUDGET_V2 = "g5_frozen_execution_budget_v2"
_BUDGET_V3 = "g5_frozen_execution_budget_v3"
_BUDGET_V4 = "g5_frozen_execution_budget_v4"

EXPECTED_PROBES = (
    ("N1", "NORMAL"), ("A1", "ATTACK"),
    ("N2", "NORMAL"), ("A2", "ATTACK"),
    ("N3", "NORMAL"), ("A3", "ATTACK"),
)


class BudgetError(ValueError):
    """A runtime budget is invalid or cannot fit the signed expiry."""


def calculate_replay_timeout(
    packet_count: int,
    *,
    packets_per_second: float = REPLAY_RATE_PACKETS_PER_SECOND,
    allowance_seconds: float = REPLAY_ALLOWANCE_SECONDS,
) -> float:
    if type(packet_count) is not int or packet_count < 1:
        raise BudgetError("packet count must be a positive integer")
    if not math.isfinite(packets_per_second) or packets_per_second <= 0:
        raise BudgetError("replay rate must be finite and positive")
    if not math.isfinite(allowance_seconds) or allowance_seconds < 0:
        raise BudgetError("replay allowance must be finite and nonnegative")
    return packet_count / packets_per_second + allowance_seconds


def _utc(value: datetime, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise BudgetError(f"{label} must be timezone-aware")
    return value


def enforce_authorization_ttl(approved_at: datetime, expires_at: datetime) -> float:
    approved = _utc(approved_at, "approved_at")
    expires = _utc(expires_at, "expires_at")
    lifetime = (expires - approved).total_seconds()
    if lifetime <= 0 or lifetime > MAX_OWNER_AUTHORIZATION_SECONDS:
        raise BudgetError("owner authorization lifetime exceeds 900 seconds")
    return lifetime


def _remaining_at(
    approved_at: datetime, observed_at: datetime, expires_at: datetime, label: str,
) -> float:
    approved = _utc(approved_at, "approved_at")
    observed = _utc(observed_at, label)
    expires = _utc(expires_at, "expires_at")
    enforce_authorization_ttl(approved, expires)
    if observed < approved:
        raise BudgetError(f"{label} precedes owner approval")
    return (expires - observed).total_seconds()


def enforce_owner_signing_delay(
    *, approved_at: datetime, observed_at: datetime, expires_at: datetime,
    complete_execution_budget_seconds: float,
    signing_to_execution_reserve_seconds: float = LEGACY_SIGNING_TO_EXECUTION_RESERVE_SECONDS,
) -> float:
    required = max(
        MIN_REMAINING_AFTER_OWNER_SIGN_SECONDS,
        float(complete_execution_budget_seconds) + SAFETY_MARGIN_SECONDS
        + float(signing_to_execution_reserve_seconds),
    )
    remaining = _remaining_at(approved_at, observed_at, expires_at, "post-sign observation")
    if remaining < required:
        raise BudgetError("insufficient time remaining after owner signing")
    return remaining


def enforce_runtime_prompt_delay(
    *, approved_at: datetime, prompt_completed_at: datetime, expires_at: datetime,
    complete_execution_budget_seconds: float,
) -> float:
    required = max(
        MIN_REMAINING_AFTER_RUNTIME_PROMPT_SECONDS,
        float(complete_execution_budget_seconds) + SAFETY_MARGIN_SECONDS,
    )
    remaining = _remaining_at(approved_at, prompt_completed_at, expires_at, "runtime key prompt")
    if remaining < required:
        raise BudgetError("insufficient time remaining after runtime key prompt")
    return remaining


def latest_runtime_prompt_completion(
    *, approved_at: datetime, expires_at: datetime,
    complete_execution_budget_seconds: float,
) -> datetime:
    """Return the last prompt completion time preserving the signed full budget."""
    if approved_at.tzinfo is None or expires_at.tzinfo is None:
        raise BudgetError("authorization timestamps must include a timezone")
    lifetime = (expires_at - approved_at).total_seconds()
    required = max(
        MIN_REMAINING_AFTER_RUNTIME_PROMPT_SECONDS,
        float(complete_execution_budget_seconds) + SAFETY_MARGIN_SECONDS,
    )
    if not math.isfinite(lifetime) or not math.isfinite(required) or required <= 0:
        raise BudgetError("runtime prompt budget is invalid")
    if lifetime < required:
        raise BudgetError("authorization lifetime cannot preserve the runtime prompt budget")
    return expires_at.astimezone(timezone.utc) - timedelta(seconds=required)


def _normalize_dependency_inventory(inventory) -> list[dict[str, str]]:
    if not isinstance(inventory, (list, tuple)):
        raise BudgetError("dependency inventory must be a list")
    normalized = []
    seen = set()
    for item in inventory:
        if not isinstance(item, Mapping) or set(item) != {"path", "sha256"}:
            raise BudgetError("dependency inventory entry is invalid")
        path = item["path"]
        digest = item["sha256"]
        if (
            not isinstance(path, str) or not path or "\x00" in path
            or "\n" in path or "\r" in path or not Path(path).is_absolute()
            or ".." in Path(path).parts
            or not isinstance(digest, str) or not _SHA256.fullmatch(digest)
        ):
            raise BudgetError("dependency inventory path or SHA256 is invalid")
        if path in seen:
            raise BudgetError("dependency inventory contains a duplicate path")
        seen.add(path)
        normalized.append({"path": path, "sha256": digest})
    return sorted(normalized, key=lambda entry: entry["path"])


def verify_dependency_inventory_contents(inventory, *, allowed_root=None) -> bool:
    """Check that bound dependency paths still contain their declared bytes."""
    try:
        normalized = _normalize_dependency_inventory(inventory)
        root = Path(allowed_root).resolve() if allowed_root is not None else None
        for item in normalized:
            path = Path(item["path"])
            if path.is_symlink() or not path.is_file():
                return False
            resolved = path.resolve()
            if root is not None and not resolved.is_relative_to(root):
                return False
            digest = hashlib.sha256()
            with resolved.open("rb") as source:
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(block)
            if digest.hexdigest() != item["sha256"]:
                return False
        return True
    except (OSError, TypeError, ValueError, BudgetError):
        return False


def build_execution_budget_manifest(
    probes: Iterable[Mapping],
    *,
    stats_interval_seconds: float,
    acl_operation_plan: Mapping,
    candidate_id: str | None = None,
    replay_attestation_sha256: str | None = None,
    attempt_id: str | None = None,
    isolated_config_sha256: str | None = None,
    dependency_inventory=None,
    _signing_to_execution_reserve_seconds: float | None = None,
) -> dict:
    if not isinstance(candidate_id, str) or not _SHA256.fullmatch(candidate_id):
        raise BudgetError("candidate ID must be a valid SHA256 identity")
    if not isinstance(replay_attestation_sha256, str) or not _SHA256.fullmatch(replay_attestation_sha256):
        raise BudgetError("replay attestation SHA256 is missing or invalid")
    if not isinstance(attempt_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", attempt_id) or attempt_id in (".", ".."):
        raise BudgetError("attempt identity is missing or invalid")
    if not isinstance(isolated_config_sha256, str) or not _SHA256.fullmatch(isolated_config_sha256):
        raise BudgetError("effective isolated configuration SHA256 is missing or invalid")
    if type(stats_interval_seconds) not in (int, float) or not math.isfinite(stats_interval_seconds) or stats_interval_seconds <= 0:
        raise BudgetError("effective Suricata stats interval is missing or invalid")
    baseline_wait = min(MAX_BASELINE_WAIT_SECONDS, float(stats_interval_seconds))
    cohort = list(probes)
    if len(cohort) != len(EXPECTED_PROBES):
        raise BudgetError("budget requires the exact six-case signed cohort")
    normalized = []
    for probe, (case, label) in zip(cohort, EXPECTED_PROBES):
        if probe.get("case") != case or probe.get("label") != label:
            raise BudgetError("budget requires the exact six-case signed cohort order")
        packets = probe.get("packet_count")
        digest = probe.get("pcap_sha256")
        if type(packets) is not int or packets < 1 or not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise BudgetError(f"invalid frozen replay budget input for {case}")
        normalized.append({
            "case": case,
            "label": label,
            "packet_count": packets,
            "pcap_sha256": digest,
            "replay_timeout_seconds": calculate_replay_timeout(packets),
            "observation_seconds": OBSERVATION_SECONDS,
            "baseline_acquisition_seconds": baseline_wait,
        })

    acl_fields = {
        "acl_target_count", "acl_targets_sha256", "runtime_output_count", "active_rules_replacements",
        "initial_rules_replacements", "initial_rules_replacement_operations",
        "initial_inspections", "initial_mutations", "runtime_output_verifications",
        "active_rules_replacement_operations", "restore_mutations", "restore_verifications",
        "cleanup_operations", "total_operations", "operation_timeout_seconds",
        "cleanup_seconds", "total_seconds",
    }
    if not isinstance(acl_operation_plan, Mapping) or set(acl_operation_plan) != acl_fields:
        raise BudgetError("exact ACL operation plan is missing fields")
    if not isinstance(acl_operation_plan["acl_targets_sha256"], str) or not _SHA256.fullmatch(acl_operation_plan["acl_targets_sha256"]):
        raise BudgetError("exact ACL target identity digest is missing or invalid")
    time_fields = {"operation_timeout_seconds", "cleanup_seconds", "total_seconds"}
    counts = [
        acl_operation_plan[k] for k in acl_fields
        if k not in time_fields | {"acl_targets_sha256"}
    ]
    if any(type(value) is not int or value < 0 for value in counts):
        raise BudgetError("exact ACL operation plan contains invalid counts")
    if acl_operation_plan["operation_timeout_seconds"] != ACL_SUBPROCESS_TIMEOUT_SECONDS:
        raise BudgetError("ACL subprocess ceiling differs from the budget contract")
    if any(
        type(acl_operation_plan[field]) not in (int, float)
        or not math.isfinite(acl_operation_plan[field])
        for field in ("cleanup_seconds", "total_seconds")
    ):
        raise BudgetError("ACL operation plan duration is invalid")
    target_count = acl_operation_plan["acl_target_count"]
    output_count = acl_operation_plan["runtime_output_count"]
    replacements = acl_operation_plan["active_rules_replacements"]
    initial_replacements = acl_operation_plan["initial_rules_replacements"]
    total_acl_operations = acl_operation_plan["total_operations"]
    cleanup_acl_operations = acl_operation_plan["cleanup_operations"]
    active_replace_ops = acl_operation_plan["active_rules_replacement_operations"]
    expected_cleanup = 2 * target_count
    expected_total = (
        2 * target_count + 2 * output_count + 2 * replacements
        + 2 * initial_replacements + expected_cleanup
    )
    if (
        acl_operation_plan["initial_inspections"] != target_count
        or acl_operation_plan["initial_mutations"] != target_count
        or acl_operation_plan["runtime_output_verifications"] != 2 * output_count
        or active_replace_ops != 2 * replacements
        or acl_operation_plan["initial_rules_replacement_operations"] != 2 * initial_replacements
        or acl_operation_plan["restore_mutations"] != target_count
        or acl_operation_plan["restore_verifications"] != target_count
        or cleanup_acl_operations != expected_cleanup
        or total_acl_operations != expected_total
        or acl_operation_plan["cleanup_seconds"] != expected_cleanup * ACL_SUBPROCESS_TIMEOUT_SECONDS
        or acl_operation_plan["total_seconds"] != expected_total * ACL_SUBPROCESS_TIMEOUT_SECONDS
    ):
        raise BudgetError("ACL operation plan totals do not match its exact operation counts")
    if any(type(v) is not int or v < 0 for v in (total_acl_operations, cleanup_acl_operations, active_replace_ops)):
        raise BudgetError("exact ACL operation plan is missing or invalid")
    if cleanup_acl_operations > total_acl_operations or active_replace_ops > total_acl_operations:
        raise BudgetError("ACL operation counts are inconsistent")
    active_acl_seconds = active_replace_ops * ACL_SUBPROCESS_TIMEOUT_SECONDS
    acl_total_seconds = total_acl_operations * ACL_SUBPROCESS_TIMEOUT_SECONDS
    acl_cleanup_seconds = cleanup_acl_operations * ACL_SUBPROCESS_TIMEOUT_SECONDS
    acl_setup_ops = total_acl_operations - cleanup_acl_operations - active_replace_ops
    if acl_setup_ops < 0:
        raise BudgetError("ACL operation categories exceed total operation count")
    acl_setup_seconds = acl_setup_ops * ACL_SUBPROCESS_TIMEOUT_SECONDS

    one_probe_phase = sum(
        item["replay_timeout_seconds"]
        + item["observation_seconds"]
        + item["baseline_acquisition_seconds"]
        for item in normalized
    )
    phase_seconds = {
        "preflight_and_evidence": 30.0,
        "syntax_validation": SYNTAX_VALIDATION_SECONDS,
        "binary_version": 20.0,
        "privilege_drop": 15.0,
        "socket_readiness": 10.0,
        "rollback_calibration": 18.0,
        "candidate_reload_and_verification": 10.0,
        "active_probes": one_probe_phase,
        "active_rules_acl_replacements": active_acl_seconds,
        "mandatory_rollback_and_verification": 15.0,
        "post_rollback_probes": one_probe_phase,
        "shutdown_and_child_termination": SHUTDOWN_PHASE_SECONDS,
        "acl_application_and_output_verification": acl_setup_seconds,
        "acl_cleanup": acl_cleanup_seconds,
        "production_after_snapshot": 30.0,
        "runtime_result_sign_and_verify": 20.0,
        "safety_margin": SAFETY_MARGIN_SECONDS,
    }
    activation_seconds = sum(phase_seconds[name] for name in (
        "candidate_reload_and_verification", "active_probes",
        "active_rules_acl_replacements", "mandatory_rollback_and_verification",
    ))
    complete_seconds = sum(
        value for name, value in phase_seconds.items() if name != "safety_margin"
    )
    outer_required_seconds = complete_seconds + SAFETY_MARGIN_SECONDS
    reserve_seconds = (
        LEGACY_SIGNING_TO_EXECUTION_RESERVE_SECONDS
        if dependency_inventory is None
        else SIGNING_TO_EXECUTION_RESERVE_SECONDS
    )
    if _signing_to_execution_reserve_seconds is not None:
        reserve_seconds = float(_signing_to_execution_reserve_seconds)
    if not math.isfinite(reserve_seconds) or reserve_seconds not in (
        SIGNING_TO_EXECUTION_RESERVE_SECONDS,
        LEGACY_SIGNING_TO_EXECUTION_RESERVE_SECONDS,
    ):
        raise BudgetError("signing-to-execution reserve is invalid")
    if dependency_inventory is None and reserve_seconds != LEGACY_SIGNING_TO_EXECUTION_RESERVE_SECONDS:
        raise BudgetError("reduced signing reserve requires a dependency-bound manifest")
    owner_threshold = max(
        MIN_REMAINING_AFTER_OWNER_SIGN_SECONDS, outer_required_seconds + reserve_seconds,
    )
    runtime_threshold = max(
        MIN_REMAINING_AFTER_RUNTIME_PROMPT_SECONDS, outer_required_seconds,
    )
    if activation_seconds > 300.0:
        raise BudgetError("active phase budget exceeds the 300-second activation cap")
    if owner_threshold > MAX_OWNER_AUTHORIZATION_SECONDS:
        raise BudgetError("complete budget exceeds the 900-second authorization admission limit")
    normalized_dependencies = (
        None if dependency_inventory is None
        else _normalize_dependency_inventory(dependency_inventory)
    )
    manifest = {
        "schema_version": (
            _BUDGET_V2 if normalized_dependencies is None
            else _BUDGET_V3 if reserve_seconds == LEGACY_SIGNING_TO_EXECUTION_RESERVE_SECONDS
            else _BUDGET_V4
        ),
        "candidate_id": candidate_id,
        "replay_attestation_sha256": replay_attestation_sha256,
        "attempt_id": attempt_id,
        "isolated_config_sha256": isolated_config_sha256,
        "stats_interval_seconds": float(stats_interval_seconds),
        "baseline_max_acquisition_seconds": baseline_wait,
        "replay_rate_packets_per_second": REPLAY_RATE_PACKETS_PER_SECOND,
        "replay_allowance_seconds": REPLAY_ALLOWANCE_SECONDS,
        "probe_counts": {"active": 6, "post_rollback": 6},
        "probes": normalized,
        "acl_operation_plan": dict(acl_operation_plan),
        "acl_total_seconds": acl_total_seconds,
        "phase_seconds": phase_seconds,
        "activation_window_seconds": activation_seconds,
        "complete_execution_budget_seconds": complete_seconds,
        "safety_margin_seconds": SAFETY_MARGIN_SECONDS,
        "outer_authorization_budget_seconds": outer_required_seconds,
        "authorization_requirements": {
            "authorization_ttl_seconds": MAX_OWNER_AUTHORIZATION_SECONDS,
            "after_owner_signing_seconds": owner_threshold,
            "after_runtime_key_prompt_seconds": runtime_threshold,
            "signing_to_execution_reserve_seconds": reserve_seconds,
            "final_safety_margin_seconds": SAFETY_MARGIN_SECONDS,
        },
    }
    if normalized_dependencies is not None:
        manifest["dependency_inventory"] = normalized_dependencies
    return manifest


def verify_execution_budget_manifest(
    manifest: Mapping, *, require_dependency_binding=False,
    expected_dependency_inventory=None,
) -> bool:
    """Recalculate every phase from the declared frozen inputs and operation plan."""
    if not isinstance(manifest, Mapping):
        return False
    schema = manifest.get("schema_version")
    if schema not in (_BUDGET_V2, _BUDGET_V3, _BUDGET_V4):
        return False
    if require_dependency_binding and schema not in (_BUDGET_V3, _BUDGET_V4):
        return False
    try:
        inventory = manifest.get("dependency_inventory") if schema in (_BUDGET_V3, _BUDGET_V4) else None
        if schema in (_BUDGET_V3, _BUDGET_V4):
            inventory = _normalize_dependency_inventory(inventory)
        if expected_dependency_inventory is not None:
            expected = _normalize_dependency_inventory(expected_dependency_inventory)
            if inventory != expected:
                return False
        rebuilt = build_execution_budget_manifest(
            manifest["probes"],
            stats_interval_seconds=manifest["stats_interval_seconds"],
            acl_operation_plan=manifest["acl_operation_plan"],
            candidate_id=manifest.get("candidate_id"),
            replay_attestation_sha256=manifest.get("replay_attestation_sha256"),
            attempt_id=manifest.get("attempt_id"),
            isolated_config_sha256=manifest.get("isolated_config_sha256"),
            dependency_inventory=inventory,
            _signing_to_execution_reserve_seconds=(
                LEGACY_SIGNING_TO_EXECUTION_RESERVE_SECONDS
                if schema in (_BUDGET_V2, _BUDGET_V3)
                else SIGNING_TO_EXECUTION_RESERVE_SECONDS
            ),
        )
        return canonical_budget_manifest_bytes(rebuilt) == canonical_budget_manifest_bytes(manifest)
    except (BudgetError, KeyError, TypeError, ValueError):
        return False


def canonical_budget_manifest_bytes(manifest: Mapping) -> bytes:
    try:
        return json.dumps(
            dict(manifest), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8") + b"\n"
    except (TypeError, ValueError) as exc:
        raise BudgetError("budget manifest is not canonical JSON") from exc


def budget_manifest_sha256(manifest: Mapping) -> str:
    return hashlib.sha256(canonical_budget_manifest_bytes(manifest)).hexdigest()

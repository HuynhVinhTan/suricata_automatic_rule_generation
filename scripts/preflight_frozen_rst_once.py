#!/usr/bin/env python3
"""Read-only VM1 readiness check for a future frozen G5 one-shot run."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
sys.dont_write_bytecode = True
from pathlib import Path

if __package__ in (None, ""):
    _repository_root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(_repository_root), str(_repository_root / "src")]

from netids.g5_frozen_candidate import (
    FrozenCandidateError, verify_frozen_candidate,
    verify_frozen_replay_attestation,
)
from netids.g5_runtime_budget import (
    latest_runtime_prompt_completion, verify_execution_budget_manifest,
)
from netids.isolated_suricata_runtime import (
    VM1_HOST, _redact_diagnostic, is_verified_vm1_host, validate_attempt_namespace,
)
from netids.lifecycle_ed25519 import (
    private_key_matches_public, public_key_fingerprint,
)
from netids.privilege_separation import require_root_operator_if_supported
from scripts.operate_frozen_rst_once import (
    _plan_frozen_runtime_admission, _require_candidate_baseline,
)
from scripts.operate_isolated_once import production_snapshot

MIN_RUNTIME_PROMPT_ENTRY_SECONDS = 30.0


def verify_source_revision(source_root: Path, expected_commit: str) -> str:
    head = subprocess.run(
        ["git", "-C", str(source_root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    if head != expected_commit:
        raise ValueError(f"source revision mismatch: expected {expected_commit}, got {head}")
    clean = subprocess.run(
        ["git", "-C", str(source_root), "diff", "--quiet", expected_commit, "--"],
        check=False,
    )
    if clean.returncode:
        raise ValueError("source tree has tracked changes from the expected revision")
    status = subprocess.run(
        ["git", "-C", str(source_root), "status", "--porcelain", "--untracked-files=all"],
        check=True, capture_output=True, text=True,
    ).stdout
    if status.strip():
        raise ValueError("source tree is not clean at the expected revision")
    return head


def calculate_timing_readiness(budget: dict, *, approved_at: datetime) -> dict:
    complete = float(budget["complete_execution_budget_seconds"])
    required_after_prompt = max(
        float(budget["authorization_requirements"]["after_runtime_key_prompt_seconds"]),
        float(budget["outer_authorization_budget_seconds"]),
    )
    ttl = float(budget["authorization_requirements"]["authorization_ttl_seconds"])
    transfer_allowance = float(budget["authorization_requirements"].get(
        "signing_to_execution_reserve_seconds", 60.0,
    ))
    expires_at = approved_at + timedelta(seconds=ttl)
    latest_prompt_completion = latest_runtime_prompt_completion(
        approved_at=approved_at, expires_at=expires_at,
        complete_execution_budget_seconds=complete,
    )
    prompt_completion_headroom = (latest_prompt_completion - approved_at).total_seconds()
    prompt_entry_headroom = prompt_completion_headroom - transfer_allowance
    return {
        "authorization_ttl_seconds": ttl,
        "required_remaining_after_prompt_seconds": required_after_prompt,
        "latest_prompt_completion": latest_prompt_completion,
        "prompt_completion_headroom_after_signing_seconds": prompt_completion_headroom,
        "signing_to_transfer_allowance_seconds": transfer_allowance,
        "prompt_entry_headroom_after_transfer_seconds": prompt_entry_headroom,
        "minimum_prompt_entry_seconds": MIN_RUNTIME_PROMPT_ENTRY_SECONDS,
        "ready": prompt_entry_headroom >= MIN_RUNTIME_PROMPT_ENTRY_SECONDS,
    }


def run_preflight(args, *, password_prompt=getpass.getpass) -> dict:
    if not is_verified_vm1_host():
        raise ValueError(f"preflight is only allowed on verified {VM1_HOST}")
    require_root_operator_if_supported()
    revision = verify_source_revision(args.source_root, args.expected_commit)
    candidate = json.loads(args.candidate.read_text(encoding="utf-8"))
    replay = json.loads(args.replay_attestation.read_text(encoding="utf-8"))
    budget = json.loads(args.budget_manifest.read_text(encoding="utf-8"))
    replay_public = args.replay_public.read_bytes()
    runtime_public = args.runtime_public.read_bytes()
    if not verify_frozen_candidate(candidate, candidate.get("baseline_comparison")):
        raise FrozenCandidateError("frozen candidate verification failed")
    if not verify_frozen_replay_attestation(candidate, replay, replay_public):
        raise ValueError("frozen replay signature verification failed")
    if not verify_execution_budget_manifest(budget, require_dependency_binding=True):
        raise ValueError("dependency-bound budget manifest verification failed")
    if budget.get("candidate_id") != candidate.get("candidate_id"):
        raise ValueError("budget manifest candidate binding mismatch")
    admission = _plan_frozen_runtime_admission(
        candidate=candidate, replay=replay, budget_manifest=budget,
        probe_specs=args.probe, isolated_yaml=args.isolated_yaml,
        isolated_root=args.isolated_root, attempt_id=args.attempt_id,
    )
    validate_attempt_namespace(args.isolated_root, args.attempt_id)
    production = production_snapshot(
        args.production_yaml, args.production_rules, forbidden_sid=9103005,
    )
    _require_candidate_baseline(candidate, production)

    package = subprocess.run(
        ["dpkg-query", "-W", "-f=${Version}", "suricata"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    if re.search(r"(?:^|:)8\.0\.3(?:[-+~]|$)", package) is None:
        raise ValueError(f"Suricata package version mismatch: {package}")
    import socket
    if args.interface != "lo":
        raise ValueError("frozen G5R4 runtime interface must be lo")
    socket.if_nametoindex(args.interface)

    approved_at = datetime.now(timezone.utc)
    timing = calculate_timing_readiness(budget, approved_at=approved_at)
    if not timing["ready"]:
        raise ValueError(
            "authorization budget leaves only "
            f"{timing['prompt_entry_headroom_after_transfer_seconds']:.3f} seconds for the interactive runtime prompt "
            f"after the {timing['signing_to_transfer_allowance_seconds']:.0f}-second signing-to-transfer allowance; "
            f"at least {MIN_RUNTIME_PROMPT_ENTRY_SECONDS:.0f} seconds are required"
        )
    fingerprint = public_key_fingerprint(runtime_public)
    private_pem = args.runtime_private.read_bytes()
    password = password_prompt("Runtime encrypted signing key passphrase (preflight only): ").encode()
    if not private_key_matches_public(private_pem, password, runtime_public):
        raise ValueError("runtime private/public keypair verification failed")
    report = {
        "source_commit": revision,
        "candidate_id": candidate.get("candidate_id"),
        "candidate_signature_verified": True,
        "replay_signature_verified": True,
        "budget_manifest_sha256": hashlib.sha256(args.budget_manifest.read_bytes()).hexdigest(),
        "dependency_inventory_verified": True,
        "probe_count": len(admission["probe_plan"]),
        "effective_configuration_sha256": admission["effective_config_sha256"],
        "dependency_count": len(admission["dependency_inventory"]),
        "acl_operation_plan": budget["acl_operation_plan"],
        "attempt_namespace_absent": True,
        "production_baseline_verified": True,
        "suricata_package_version": package,
        "interface": args.interface,
        "runtime_public_fingerprint": fingerprint,
        "runtime_keypair_verified": True,
        "authorization_ttl_seconds": timing["authorization_ttl_seconds"],
        "complete_execution_budget_seconds": budget["complete_execution_budget_seconds"],
        "required_remaining_after_prompt_seconds": timing["required_remaining_after_prompt_seconds"],
        "latest_prompt_headroom_after_signing_seconds": timing["prompt_completion_headroom_after_signing_seconds"],
        "latest_prompt_completion_if_signed_now_utc": timing["latest_prompt_completion"].isoformat(),
        "signing_to_transfer_allowance_seconds": timing["signing_to_transfer_allowance_seconds"],
        "prompt_entry_headroom_after_transfer_seconds": timing["prompt_entry_headroom_after_transfer_seconds"],
        "minimum_prompt_entry_seconds": timing["minimum_prompt_entry_seconds"],
        "status": "READY",
        "read_only": True,
    }
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "source-root", "candidate", "replay-attestation", "replay-public",
        "runtime-public", "runtime-private", "budget-manifest", "production-yaml",
        "production-rules", "isolated-yaml", "isolated-root",
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument("--interface", default="lo")
    parser.add_argument("--probe", action="append", required=True)
    args = parser.parse_args(argv)
    try:
        report = run_preflight(args)
    except Exception as exc:
        message = _redact_diagnostic(str(exc))
        print(f"G5R4_PREFLIGHT=FAIL phase=read_only_validation error={type(exc).__name__}: {message}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    print("G5R4_PREFLIGHT=PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

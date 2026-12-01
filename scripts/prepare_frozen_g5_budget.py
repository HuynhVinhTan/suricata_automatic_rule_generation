#!/usr/bin/env python3
"""Prepare a canonical, read-only G5R4 budget manifest for one future attempt."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    _repository_root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(_repository_root), str(_repository_root / "src")]

from netids.g5_frozen_candidate import (
    FrozenCandidateError, verify_frozen_candidate,
    verify_frozen_replay_attestation,
)
from netids.g5_runtime_budget import (
    build_execution_budget_manifest, canonical_budget_manifest_bytes,
    verify_execution_budget_manifest,
)
from netids.isolated_suricata_runtime import (
    IsolatedSuricataRuntime, plan_effective_runtime_configuration,
)
from netids.lifecycle_ed25519 import sha256_file


_CASE = re.compile(r"^(N1|A1|N2|A2|N3|A3)=(.+)$")


def prepare_budget_manifest(
    candidate: dict, replay: dict, replay_public_pem: bytes,
    *, isolated_yaml: Path, isolated_root: Path, attempt_id: str,
    probe_specs: list[str],
) -> dict:
    """Verify frozen evidence and derive the future runtime plan without writes."""
    verify_frozen_candidate(candidate, candidate.get("baseline_comparison"))
    if not verify_frozen_replay_attestation(candidate, replay, replay_public_pem):
        raise ValueError("replay attestation is invalid")
    signed_plan = replay.get("probe_plan")
    if not isinstance(signed_plan, list) or len(signed_plan) != 6:
        raise ValueError("replay attestation must contain exactly six probes")
    paths: dict[str, Path] = {}
    for raw in probe_specs:
        match = _CASE.fullmatch(str(raw))
        if not match:
            raise ValueError("probe must be CASE=PATH for one of the six signed cases")
        case, raw_path = match.groups()
        path = Path(raw_path)
        if case in paths or path.is_symlink() or not path.is_file():
            raise ValueError("duplicate probe or unsafe/missing PCAP")
        paths[case] = path
    expected_order = (("N1", "NORMAL"), ("A1", "ATTACK"), ("N2", "NORMAL"), ("A2", "ATTACK"), ("N3", "NORMAL"), ("A3", "ATTACK"))
    if len(paths) != 6:
        raise ValueError("exactly six PCAP paths are required")
    normalized = []
    for probe, (case, label) in zip(signed_plan, expected_order):
        if probe.get("case") != case or probe.get("label") != label:
            raise ValueError("frozen replay cohort order or label is invalid")
        path = paths.get(case)
        if path is None or sha256_file(path) != probe.get("pcap_sha256"):
            raise ValueError(f"PCAP SHA256 mismatch for {case}")
        normalized.append({
            "case": case, "label": label,
            "pcap_sha256": probe["pcap_sha256"],
            "packet_count": IsolatedSuricataRuntime._pcap_packet_count(
                path, expected_sha256=probe["pcap_sha256"],
            ),
        })
    runtime_plan = plan_effective_runtime_configuration(
        isolated_yaml, root=isolated_root, attempt_id=attempt_id,
    )
    manifest = build_execution_budget_manifest(
        normalized,
        stats_interval_seconds=runtime_plan["stats_interval_seconds"],
        acl_operation_plan=runtime_plan["acl_operation_plan"],
        candidate_id=candidate["candidate_id"],
        replay_attestation_sha256=hashlib.sha256(
            json.dumps(replay, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        ).hexdigest(),
        attempt_id=attempt_id,
        isolated_config_sha256=runtime_plan["effective_config_sha256"],
        dependency_inventory=runtime_plan["dependency_inventory"],
    )
    if not verify_execution_budget_manifest(
        manifest, require_dependency_binding=True,
        expected_dependency_inventory=runtime_plan["dependency_inventory"],
    ):
        raise ValueError("derived budget manifest did not verify by recalculation")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--replay-attestation", type=Path, required=True)
    parser.add_argument("--replay-public", type=Path, required=True)
    parser.add_argument("--isolated-yaml", type=Path, required=True)
    parser.add_argument("--isolated-root", type=Path, required=True)
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument("--probe", action="append", required=True, help="six CASE=PCAP_PATH values")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    output = args.output
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        parser.error("output must be new and its parent directory must already exist")
    try:
        resolved_output = output.resolve()
        if resolved_output.is_relative_to(args.isolated_root.resolve()):
            parser.error("budget output must remain outside the isolated runtime root")
        candidate = json.loads(args.candidate.read_text(encoding="utf-8"))
        replay = json.loads(args.replay_attestation.read_text(encoding="utf-8"))
        replay_public = args.replay_public.read_bytes()
        manifest = prepare_budget_manifest(
            candidate, replay, replay_public,
            isolated_yaml=args.isolated_yaml,
            isolated_root=args.isolated_root,
            attempt_id=args.attempt_id,
            probe_specs=args.probe,
        )
        data = canonical_budget_manifest_bytes(manifest)
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except (OSError, UnicodeError, json.JSONDecodeError, FrozenCandidateError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Budget manifest SHA256: {hashlib.sha256(data).hexdigest()}")
    print(f"Complete execution seconds: {manifest['complete_execution_budget_seconds']:.3f}")
    print(f"Outer authorization reserve seconds: {manifest['outer_authorization_budget_seconds']:.3f}")
    print(f"Budget manifest saved exclusively: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

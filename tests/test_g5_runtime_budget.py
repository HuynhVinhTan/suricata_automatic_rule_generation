import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

def _budget_api():
    try:
        from netids import g5_runtime_budget
    except ImportError:
        pytest.fail("the G5 runtime budget admission API is not implemented")
    return g5_runtime_budget


def _budget_error():
    return _budget_api().BudgetError


PROBES = [
    {"case": "N1", "label": "NORMAL", "packet_count": 224, "pcap_sha256": "1" * 64},
    {"case": "A1", "label": "ATTACK", "packet_count": 48, "pcap_sha256": "2" * 64},
    {"case": "N2", "label": "NORMAL", "packet_count": 225, "pcap_sha256": "3" * 64},
    {"case": "A2", "label": "ATTACK", "packet_count": 48, "pcap_sha256": "4" * 64},
    {"case": "N3", "label": "NORMAL", "packet_count": 228, "pcap_sha256": "5" * 64},
    {"case": "A3", "label": "ATTACK", "packet_count": 48, "pcap_sha256": "6" * 64},
]
ACL_PLAN = {
    "acl_target_count": 7, "acl_targets_sha256": "e" * 64, "runtime_output_count": 1,
    "active_rules_replacements": 2, "initial_rules_replacements": 1,
    "initial_rules_replacement_operations": 2, "initial_inspections": 7,
    "initial_mutations": 7, "runtime_output_verifications": 2,
    "active_rules_replacement_operations": 4, "restore_mutations": 7,
    "restore_verifications": 7, "cleanup_operations": 14,
    "total_operations": 36, "operation_timeout_seconds": 2,
    "cleanup_seconds": 28, "total_seconds": 72,
}


def _build(api, *, probes=PROBES, interval=8, acl=ACL_PLAN, **overrides):
    fields = {
        "candidate_id": "c" * 64,
        "replay_attestation_sha256": "a" * 64,
        "attempt_id": "attempt-budget-test",
        "isolated_config_sha256": "b" * 64,
    }
    fields.update(overrides)
    return api.build_execution_budget_manifest(
        probes, stats_interval_seconds=interval,
        acl_operation_plan=acl, **fields,
    )


def test_replay_timeout_uses_exact_packet_count_plus_five_second_allowance():
    api = _budget_api()
    assert api.calculate_replay_timeout(224) == pytest.approx(6.493333333333333)
    assert api.calculate_replay_timeout(48) == pytest.approx(5.32)


def test_complete_budget_counts_all_twelve_baseline_waits_and_full_observations():
    api = _budget_api()
    manifest = _build(api)

    assert manifest["probe_counts"] == {"active": 6, "post_rollback": 6}
    assert manifest["phase_seconds"]["active_probes"] == pytest.approx(173.47333333333333)
    assert manifest["phase_seconds"]["post_rollback_probes"] == pytest.approx(173.47333333333333)
    assert manifest["acl_total_seconds"] == 72
    assert manifest["phase_seconds"]["acl_application_and_output_verification"] == 36
    assert manifest["phase_seconds"]["acl_cleanup"] == 28
    assert manifest["phase_seconds"]["safety_margin"] == 120
    assert manifest["safety_margin_seconds"] == 120
    assert manifest["outer_authorization_budget_seconds"] == pytest.approx(
        manifest["complete_execution_budget_seconds"] + 120,
    )
    assert manifest["authorization_requirements"]["after_owner_signing_seconds"] == max(
        720, manifest["outer_authorization_budget_seconds"] + 60,
    )


def test_budget_rejects_an_incomplete_or_substituted_probe_cohort():
    with pytest.raises(_budget_error(), match="exact six-case"):
        _budget_api().build_execution_budget_manifest(
            PROBES[:-1], stats_interval_seconds=8,
            acl_operation_plan=ACL_PLAN, candidate_id="c" * 64,
            replay_attestation_sha256="a" * 64, attempt_id="attempt-budget-test",
            isolated_config_sha256="b" * 64,
        )


def test_budget_fails_closed_when_stats_interval_is_missing_or_invalid():
    for interval in (None, 0, -1, float("nan")):
        with pytest.raises(_budget_error(), match="stats interval"):
            _budget_api().build_execution_budget_manifest(
                PROBES, stats_interval_seconds=interval,
                acl_operation_plan=ACL_PLAN, candidate_id="c" * 64,
                replay_attestation_sha256="a" * 64, attempt_id="attempt-budget-test",
                isolated_config_sha256="b" * 64,
            )


def test_owner_signing_delay_must_leave_the_reviewed_execution_budget():
    approved = datetime(2026, 12, 1, tzinfo=timezone.utc)
    expires = approved + timedelta(seconds=900)
    with pytest.raises(_budget_error(), match="after owner signing"):
        _budget_api().enforce_owner_signing_delay(
        approved_at=approved, observed_at=approved + timedelta(seconds=200),
            expires_at=expires, complete_execution_budget_seconds=800,
        )


def test_prepared_signing_to_transfer_reserve_uses_ten_seconds():
    approved = datetime(2026, 12, 1, tzinfo=timezone.utc)
    expires = approved + timedelta(seconds=900)
    remaining = _budget_api().enforce_owner_signing_delay(
        approved_at=approved,
        observed_at=approved + timedelta(seconds=50),
        expires_at=expires,
        complete_execution_budget_seconds=717.9466667,
        signing_to_execution_reserve_seconds=10,
    )
    assert remaining == pytest.approx(850)
    with pytest.raises(_budget_error(), match="owner signing"):
        _budget_api().enforce_owner_signing_delay(
            approved_at=approved,
            observed_at=approved + timedelta(seconds=53),
            expires_at=expires,
            complete_execution_budget_seconds=717.9466667,
            signing_to_execution_reserve_seconds=10,
        )


def test_runtime_passphrase_delay_must_leave_the_complete_budget():
    approved = datetime(2026, 12, 1, tzinfo=timezone.utc)
    expires = approved + timedelta(seconds=900)
    with pytest.raises(_budget_error(), match="runtime key prompt"):
        _budget_api().enforce_runtime_prompt_delay(
            approved_at=approved, prompt_completed_at=approved + timedelta(seconds=300),
            expires_at=expires, complete_execution_budget_seconds=650,
        )


def test_runtime_prompt_after_deadline_fails_even_if_ttl_has_not_expired():
    approved = datetime(2026, 12, 1, tzinfo=timezone.utc)
    expires = approved + timedelta(seconds=900)
    with pytest.raises(_budget_error(), match="runtime key prompt"):
        _budget_api().enforce_runtime_prompt_delay(
            approved_at=approved, prompt_completed_at=approved + timedelta(seconds=301),
            expires_at=expires, complete_execution_budget_seconds=717.9466667,
        )


def test_sixty_second_signing_transfer_allowance_leaves_only_two_seconds_for_prompt():
    api = _budget_api()
    approved = datetime(2026, 12, 1, 14, 50, 2, 686126, tzinfo=timezone.utc)
    latest = api.latest_runtime_prompt_completion(
        approved_at=approved,
        expires_at=approved + timedelta(seconds=900),
        complete_execution_budget_seconds=717.9466667,
    )
    total_prompt_headroom = (latest - approved).total_seconds()
    assert total_prompt_headroom == pytest.approx(62.0533333)
    assert total_prompt_headroom - 60 == pytest.approx(2.0533333)


def test_budget_manifest_cannot_claim_more_than_fifteen_minute_authorization():
    with pytest.raises(_budget_error(), match="900-second"):
        _budget_api().build_execution_budget_manifest(
            PROBES, stats_interval_seconds=8,
            acl_operation_plan={
                "acl_target_count": 250, "acl_targets_sha256": "e" * 64, "runtime_output_count": 1,
                "active_rules_replacements": 2, "initial_rules_replacements": 1,
                "initial_rules_replacement_operations": 2, "initial_inspections": 250,
                "initial_mutations": 250, "runtime_output_verifications": 2,
                "active_rules_replacement_operations": 4, "restore_mutations": 250,
                "restore_verifications": 250, "cleanup_operations": 500,
                "total_operations": 1008, "operation_timeout_seconds": 2,
                "cleanup_seconds": 1000, "total_seconds": 2016,
            },
            candidate_id="c" * 64, replay_attestation_sha256="a" * 64,
            attempt_id="attempt-budget-test", isolated_config_sha256="b" * 64,
        )


def test_budget_manifest_recalculation_rejects_claimed_total_or_acl_tampering():
    api = _budget_api()
    manifest = _build(api)
    assert api.verify_execution_budget_manifest(manifest)
    tampered = dict(manifest)
    tampered["complete_execution_budget_seconds"] -= 1
    assert not api.verify_execution_budget_manifest(tampered)


def test_dependency_bound_manifest_verifies_inputs_and_keeps_legacy_v2_compatible():
    api = _budget_api()
    dependency_inventory = [
        {"path": str(Path(__file__).resolve()), "sha256": "c" * 64},
        {"path": str(Path(__file__).resolve().parent / "test_isolated_runtime_preflight.py"), "sha256": "d" * 64},
    ]
    legacy = _build(api)
    assert legacy["schema_version"] == "g5_frozen_execution_budget_v2"
    assert api.verify_execution_budget_manifest(legacy)
    assert not api.verify_execution_budget_manifest(legacy, require_dependency_binding=True)

    manifest = _build(api, dependency_inventory=dependency_inventory)
    assert manifest["schema_version"] == "g5_frozen_execution_budget_v4"
    assert manifest["dependency_inventory"] == dependency_inventory
    assert manifest["authorization_requirements"]["signing_to_execution_reserve_seconds"] == 10
    assert manifest["authorization_requirements"]["after_owner_signing_seconds"] == max(
        720, manifest["outer_authorization_budget_seconds"] + 10,
    )
    assert api.verify_execution_budget_manifest(
        manifest, require_dependency_binding=True,
        expected_dependency_inventory=dependency_inventory,
    )

    changed = dict(manifest)
    changed["dependency_inventory"] = [
        dict(item) for item in dependency_inventory
    ]
    changed["dependency_inventory"][0]["sha256"] = "e" * 64
    assert not api.verify_execution_budget_manifest(
        changed, require_dependency_binding=True,
        expected_dependency_inventory=dependency_inventory,
    )

    historical_v3 = _build(
        api, dependency_inventory=dependency_inventory,
        _signing_to_execution_reserve_seconds=60,
    )
    assert historical_v3["schema_version"] == "g5_frozen_execution_budget_v3"
    assert api.verify_execution_budget_manifest(
        historical_v3, require_dependency_binding=True,
        expected_dependency_inventory=dependency_inventory,
    )


def test_dependency_content_verification_rejects_changed_bytes_at_same_path(tmp_path):
    api = _budget_api()
    dependency = tmp_path / "classification.config"
    dependency.write_bytes(b"classification original\n")
    inventory = [{
        "path": str(dependency.resolve()),
        "sha256": hashlib.sha256(dependency.read_bytes()).hexdigest(),
    }]
    assert api.verify_dependency_inventory_contents(inventory, allowed_root=tmp_path)

    dependency.write_bytes(b"classification changed\n")

    assert not api.verify_dependency_inventory_contents(inventory, allowed_root=tmp_path)


@pytest.mark.parametrize(
    "inventory",
    [
        [{"path": "relative.config", "sha256": "a" * 64}],
        [{"path": "/isolated/a.config", "sha256": "bad"}],
        [
            {"path": "/isolated/a.config", "sha256": "a" * 64},
            {"path": "/isolated/a.config", "sha256": "b" * 64},
        ],
    ],
)
def test_dependency_manifest_rejects_incomplete_or_ambiguous_inventory(inventory):
    api = _budget_api()
    with pytest.raises(api.BudgetError, match="dependency inventory"):
        _build(api, dependency_inventory=inventory)


def test_budget_manifest_requires_acl_target_identity_digest():
    acl = dict(ACL_PLAN, acl_targets_sha256="invalid")
    with pytest.raises(_budget_error(), match="ACL target identity digest"):
        _budget_api().build_execution_budget_manifest(
            PROBES, stats_interval_seconds=8, acl_operation_plan=acl,
            candidate_id="c" * 64,
            replay_attestation_sha256="a" * 64,
            attempt_id="attempt-budget-test",
            isolated_config_sha256="b" * 64,
        )


def test_budget_requires_valid_effective_config_and_replay_hashes():
    api = _budget_api()
    for field, value in (
        ("isolated_config_sha256", None),
        ("isolated_config_sha256", "z" * 64),
        ("replay_attestation_sha256", None),
        ("replay_attestation_sha256", "a" * 63),
    ):
        with pytest.raises(api.BudgetError):
            _build(api, **{field: value})


def test_budget_rejects_malformed_probe_packet_count_and_pcaps():
    api = _budget_api()
    for key, value in (("packet_count", None), ("packet_count", True), ("packet_count", 0), ("pcap_sha256", "g" * 64)):
        probes = [dict(probe) for probe in PROBES]
        probes[0][key] = value
        with pytest.raises(api.BudgetError):
            _build(api, probes=probes)

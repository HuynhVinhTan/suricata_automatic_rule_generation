from datetime import datetime, timedelta, timezone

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


def test_replay_timeout_uses_exact_packet_count_plus_five_second_allowance():
    api = _budget_api()
    assert api.calculate_replay_timeout(224) == pytest.approx(6.493333333333333)
    assert api.calculate_replay_timeout(48) == pytest.approx(5.32)


def test_complete_budget_counts_all_twelve_baseline_waits_and_full_observations():
    api = _budget_api()
    manifest = api.build_execution_budget_manifest(
        PROBES,
        stats_interval_seconds=8,
        acl_operation_plan={"total_operations": 10, "cleanup_operations": 4},
    )

    assert manifest["probe_counts"] == {"active": 6, "post_rollback": 6}
    assert manifest["phase_seconds"]["active_probes"] == pytest.approx(173.47333333333333)
    assert manifest["phase_seconds"]["post_rollback_probes"] == pytest.approx(173.47333333333333)
    assert manifest["acl_total_seconds"] == 20
    assert manifest["phase_seconds"]["acl_application_and_output_verification"] == 12
    assert manifest["phase_seconds"]["acl_cleanup"] == 8
    assert manifest["phase_seconds"]["safety_margin"] == 120
    assert manifest["authorization_requirements"]["after_owner_signing_seconds"] == max(
        720, manifest["complete_execution_budget_seconds"] + 60,
    )


def test_budget_rejects_an_incomplete_or_substituted_probe_cohort():
    with pytest.raises(_budget_error(), match="exact six-case"):
        _budget_api().build_execution_budget_manifest(
            PROBES[:-1], stats_interval_seconds=8,
            acl_operation_plan={"total_operations": 10, "cleanup_operations": 4},
        )


def test_budget_fails_closed_when_stats_interval_is_missing_or_invalid():
    for interval in (None, 0, -1, float("nan")):
        with pytest.raises(_budget_error(), match="stats interval"):
            _budget_api().build_execution_budget_manifest(
                PROBES, stats_interval_seconds=interval,
                acl_operation_plan={"total_operations": 10, "cleanup_operations": 4},
            )


def test_owner_signing_delay_must_leave_the_reviewed_execution_budget():
    approved = datetime(2026, 12, 1, tzinfo=timezone.utc)
    expires = approved + timedelta(seconds=900)
    with pytest.raises(_budget_error(), match="after owner signing"):
        _budget_api().enforce_owner_signing_delay(
            approved_at=approved, observed_at=approved + timedelta(seconds=200),
            expires_at=expires, complete_execution_budget_seconds=800,
        )


def test_runtime_passphrase_delay_must_leave_the_complete_budget():
    approved = datetime(2026, 12, 1, tzinfo=timezone.utc)
    expires = approved + timedelta(seconds=900)
    with pytest.raises(_budget_error(), match="runtime key prompt"):
        _budget_api().enforce_runtime_prompt_delay(
            approved_at=approved, prompt_completed_at=approved + timedelta(seconds=300),
            expires_at=expires, complete_execution_budget_seconds=650,
        )


def test_budget_manifest_cannot_claim_more_than_fifteen_minute_authorization():
    with pytest.raises(_budget_error(), match="900-second"):
        _budget_api().build_execution_budget_manifest(
            PROBES, stats_interval_seconds=8,
            acl_operation_plan={"total_operations": 1000, "cleanup_operations": 400},
        )


def test_budget_manifest_recalculation_rejects_claimed_total_or_acl_tampering():
    api = _budget_api()
    manifest = api.build_execution_budget_manifest(
        PROBES, stats_interval_seconds=8,
        acl_operation_plan={"total_operations": 10, "cleanup_operations": 4},
    )
    assert api.verify_execution_budget_manifest(manifest)
    tampered = dict(manifest)
    tampered["complete_execution_budget_seconds"] -= 1
    assert not api.verify_execution_budget_manifest(tampered)

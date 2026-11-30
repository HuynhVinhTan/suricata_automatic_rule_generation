import json

import pytest

from scripts import test_native_suricata803_ruleset_reload as harness


def test_native_test_requires_explicit_exact_candidate_approval_before_runner(monkeypatch, tmp_path):
    workdir = tmp_path / "g5r4-native-integration-test"
    monkeypatch.setattr(
        harness, "run_test",
        lambda _args: pytest.fail("native runner started without exact-candidate approval"),
    )

    with pytest.raises(SystemExit) as exc:
        harness.main([
            "--suricata", "/usr/bin/suricata",
            "--suricatasc", "/usr/bin/suricatasc",
            "--workdir", str(workdir),
            "--candidate-rules", "/tmp/candidate.rules",
        ])

    assert exc.value.code == 2
    assert not workdir.exists()


def test_exact_candidate_scope_requires_the_pinned_hash_before_runner(monkeypatch, tmp_path):
    workdir = tmp_path / "g5r4-native-integration-test"
    monkeypatch.setattr(
        harness, "run_test",
        lambda _args: pytest.fail("native runner started with an unapproved candidate hash"),
    )

    with pytest.raises(SystemExit) as exc:
        harness.main([
            "--suricata", "/usr/bin/suricata",
            "--suricatasc", "/usr/bin/suricatasc",
            "--workdir", str(workdir),
            "--candidate-rules", "/tmp/candidate.rules",
            "--owner-approved-scope", "exact-candidate",
            "--owner-approved-exact-candidate-sha256", "0" * 64,
        ])

    assert exc.value.code == 2
    assert not workdir.exists()


def test_synthetic_approval_does_not_select_available_exact_candidate(tmp_path):
    candidate = tmp_path / "candidate.rules"
    candidate.write_bytes(b"exact bytes are available but not approved")
    args = type("Args", (), {
        "owner_approved_scope": "synthetic-only",
        "owner_approved_exact_candidate_sha256": None,
        "candidate_rules": candidate,
    })()

    rules, label = harness._approved_rules(args)

    assert rules == harness.SYNTHETIC_RULE
    assert label == "synthetic_contract_fixture"


def test_native_binary_requires_preflight_path_and_hash(tmp_path):
    binary = tmp_path / "suricata"
    binary.write_bytes(b"pinned binary bytes")
    digest = __import__("hashlib").sha256(binary.read_bytes()).hexdigest()

    assert harness._validate_native_binary(binary, binary, digest, "Suricata") == (binary, digest)
    with pytest.raises(RuntimeError, match="path or SHA256"):
        harness._validate_native_binary(binary, binary, "0" * 64, "Suricata")


def test_evidence_workdir_rejects_project_or_production_paths(tmp_path):
    with pytest.raises(RuntimeError, match="new /tmp"):
        harness._validate_workdir(tmp_path / "g5r4-native-integration-test")


def test_namespace_validator_rejects_any_non_loopback_interface():
    with pytest.raises(RuntimeError, match="only loopback"):
        harness._validate_namespace_snapshot(
            links=[{"ifname": "lo", "flags": ["LOOPBACK", "UP"]}, {"ifname": "eth0", "flags": ["UP"]}],
            addresses=[],
            ipv4_routes=[],
            ipv6_routes=[],
        )


def test_namespace_validator_rejects_any_external_route():
    with pytest.raises(RuntimeError, match="route table is not empty"):
        harness._validate_namespace_snapshot(
            links=[{"ifname": "lo", "flags": ["LOOPBACK", "UP"]}],
            addresses=[{"ifname": "lo", "addr_info": [
                {"local": "127.0.0.1", "prefixlen": 8},
            ]}],
            ipv4_routes=[{"dst": "default", "dev": "lo"}],
            ipv6_routes=[],
        )


def test_namespace_validator_accepts_only_up_loopback_with_no_routes():
    assert harness._validate_namespace_snapshot(
        links=[{"ifname": "lo", "flags": ["LOOPBACK", "UP"]}],
        addresses=[{"ifname": "lo", "addr_info": [
            {"local": "127.0.0.1", "prefixlen": 8},
            {"local": "::1", "prefixlen": 128},
        ]}],
        ipv4_routes=[],
        ipv6_routes=[],
    ) is True


def test_child_identity_rejects_pidfile_not_equal_to_only_namespace_process():
    with pytest.raises(RuntimeError, match="exact child process"):
        harness._validate_child_identity(
            namespace_pids=[120, 121, 122],
            harness_pid=120,
            pidfile_text="121\n",
            executable="/usr/bin/suricata",
            argv=["/usr/bin/suricata", "-c", "/tmp/test/suricata.yaml"],
            expected_executable="/usr/bin/suricata",
            expected_argv=["/usr/bin/suricata", "-c", "/tmp/test/suricata.yaml"],
            actual_namespace="g5r4n-aabbccdd",
            expected_namespace="g5r4n-aabbccdd",
        )


def test_child_identity_rejects_binary_or_namespace_mismatch():
    with pytest.raises(RuntimeError, match="binary identity"):
        harness._validate_child_identity(
            namespace_pids=[120, 121],
            harness_pid=120,
            pidfile_text="121\n",
            executable="/usr/bin/other",
            argv=["/usr/bin/other", "-c", "/tmp/test/suricata.yaml"],
            expected_executable="/usr/bin/suricata",
            expected_argv=["/usr/bin/suricata", "-c", "/tmp/test/suricata.yaml"],
            actual_namespace="g5r4n-aabbccdd",
            expected_namespace="g5r4n-aabbccdd",
        )


def test_child_identity_accepts_exact_binary_argv_pid_and_private_namespace():
    assert harness._validate_child_identity(
        namespace_pids=[120, 121],
        harness_pid=120,
        pidfile_text="121\n",
        executable="/usr/bin/suricata",
        argv=["/usr/bin/suricata", "-c", "/tmp/test/suricata.yaml"],
        expected_executable="/usr/bin/suricata",
        expected_argv=["/usr/bin/suricata", "-c", "/tmp/test/suricata.yaml"],
        actual_namespace="g5r4n-aabbccdd",
        expected_namespace="g5r4n-aabbccdd",
    ) == 121


def test_namespace_process_inventory_selects_only_pids_in_private_network_namespace():
    assert harness._matching_namespace_pids(
        [(100, 10), (101, 20), (102, 20), (103, 30)],
        expected_inode=20,
    ) == [101, 102]


def test_production_process_inventory_must_match_after_namespace_cleanup():
    before = {
        "production_main_pid": 1587,
        "suricata_processes": [{"pid": 1587, "comm": "Suricata-Main", "args": "/usr/bin/suricata"}],
        "named_network_namespaces": ["existing"],
        "network_namespace_table": "transient table may differ",
    }
    after = dict(before, network_namespace_table="new observation")

    assert harness._production_process_inventory_unchanged(before, after)
    after["production_main_pid"] = 2222
    assert not harness._production_process_inventory_unchanged(before, after)


def test_namespace_child_gets_own_process_group_without_leaving_sudo_tty_session(monkeypatch):
    set_process_group = object()
    monkeypatch.setattr(harness.os, "setpgrp", set_process_group, raising=False)
    options = harness._process_group_options(platform_name="posix")

    assert options == {"preexec_fn": set_process_group}
    assert "start_new_session" not in options


def test_stopped_child_stale_socket_is_removed_and_running_child_is_preserved(tmp_path, monkeypatch):
    socket_path = tmp_path / "suricata.sock"
    socket_path.write_text("socket placeholder")
    with pytest.raises(RuntimeError, match="still running"):
        harness._remove_stale_socket(socket_path, process_stopped=False)
    assert socket_path.exists()

    monkeypatch.setattr(harness, "_is_unix_socket", lambda _path: True)
    assert harness._remove_stale_socket(socket_path, process_stopped=True) is True
    assert not socket_path.exists()


def test_stale_socket_cleanup_refuses_regular_file(tmp_path, monkeypatch):
    path = tmp_path / "suricata.sock"
    path.write_text("not a socket")
    monkeypatch.setattr(harness, "_is_unix_socket", lambda _path: False)

    with pytest.raises(RuntimeError, match="refusing to remove non-socket"):
        harness._remove_stale_socket(path, process_stopped=True)
    assert path.exists()


def test_parent_summary_does_not_rewrite_root_owned_native_evidence(tmp_path):
    evidence = tmp_path / "native-integration.json"
    evidence_bytes = b'{"commands":["captured socket response"]}\n'
    evidence.write_bytes(evidence_bytes)
    result = {"native_sequence": {"native_socket_contract_pass": True}}

    summary = harness._write_parent_summary(tmp_path, result)

    assert summary.is_file()
    assert json.loads(summary.read_text(encoding="utf-8")) == result
    assert evidence.read_bytes() == evidence_bytes


def test_child_identity_rejects_wrong_namespace():
    with pytest.raises(RuntimeError, match="private network namespace"):
        harness._validate_child_identity(
            namespace_pids=[120, 121],
            harness_pid=120,
            pidfile_text="121\n",
            executable="/usr/bin/suricata",
            argv=["/usr/bin/suricata", "-c", "/tmp/test/suricata.yaml"],
            expected_executable="/usr/bin/suricata",
            expected_argv=["/usr/bin/suricata", "-c", "/tmp/test/suricata.yaml"],
            actual_namespace="host",
            expected_namespace="g5r4n-aabbccdd",
        )


def test_native_socket_parser_accepts_suricata_ok_response():
    assert harness._parse_socket_response(
        '{"return":"OK","message":[{"rules_loaded":0,"rules_failed":0,"rules_skipped":0}]}'
    ) == [{"rules_loaded": 0, "rules_failed": 0, "rules_skipped": 0}]


def test_native_socket_parser_rejects_non_ok_response():
    with pytest.raises(RuntimeError, match="incomplete response"):
        harness._parse_socket_response('{"return":"NOK","message":[]}')


def test_native_socket_parser_rejects_invalid_json():
    with pytest.raises(RuntimeError, match="invalid JSON"):
        harness._parse_socket_response("not json")

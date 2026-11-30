# G5R4 final engineering status

## Verdict

The exact frozen candidate and replay evidence remain integrity-verified. The six PCAPs contain 821 packets, estimating 10.947 seconds for 12 replays at 150 packets/second. No PCAP replay was performed.

The existing VM1 installation provides Suricata 8.0.3 RELEASE with AF_PACKET and UNIX socket support. Its binary SHA256 is `6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27`; `/usr/bin/suricatasc` SHA256 is `1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123`. Read-only checks confirmed production YAML/rules hashes and service/timer state match the pinned safety baseline. Namespace tools and scratch capacity are available.

The hash-verified final archive records ten exact-candidate empty → candidate → empty cycles. Initial and rollback stats were 0/0/0; every candidate stats response was 1/0/0; all ten failed-rules responses were empty. Suricata exited 0, stopped, removed its PID file and Unix socket automatically; the loopback-only/no-route namespace was removed. Production hashes, service states and process inventory matched before and after. Native socket, exact candidate, rollback, cleanup and overall native integration PASS. This isolated ruleset test does not constitute G5 runtime acceptance.

The offline observer freshness policy, full 15-second observation windows, correlation, rollback/deadline controls, and frozen artifacts are preserved. The archive contains measured native reload timings, but not a full activation-path measurement. The 300-second budget remains UNVERIFIED, and runtime acceptance remains NOT_RUN. The historical production ruleset failure remains unattributed because its original diagnostics were not recovered.

## Current verification and remote state

- Original VM1 harness baseline: `38efd55528a1e2edee365db624d4bb7b75b91f72`.
- First pushed VM1 harness commit: `4cb2ca5225d954540613ff08222fb71b9a81e008`.
- PR #5: OPEN/DRAFT; do not merge.
- Previous full offline suite for the prior observer revision: 778 passed, 51 skipped.
- Current focused VM1 isolation regressions: 21 passed.
- Current full offline suite: 784 passed, 51 skipped (`PYTHONPATH=src python -m pytest -q`, executed with PowerShell environment syntax).
- `python -m compileall -q backend src scripts tests`: PASS.
- `git diff --check`: PASS; Git reports only its LF-to-CRLF working-copy normalization warnings.
- `artifacts/feature_schema.json` is a pre-existing zero-byte artifact; it was not changed.
- Recovered exact evidence and runtime outputs remain outside Git. No private key, model binary, PCAP, or private native runtime evidence is committed.

## Required flags

```text
G5R4_RULESET_LOADING_FIXED=TRUE
G5R4_EXACT_CANDIDATE_NATIVE_LOAD=TRUE
G5R4_NATIVE_SOCKET_CONTRACT_PASS=TRUE
G5R4_NATIVE_CLEANUP_PASS=TRUE
G5R4_OBSERVER_FIXED=TRUE
G5R4_ROLLBACK_TESTED=TRUE
G5R4_NATIVE_ROLLBACK_PASS=TRUE
G5R4_OFFLINE_TESTS_PASS=TRUE
G5R4_NATIVE_INTEGRATION_PASS=TRUE
G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED
G5R4_300S_BUDGET_FEASIBLE=UNVERIFIED
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

Native socket, exact-candidate, rollback, cleanup and integration `TRUE` values are supported by the hash-verified archive. The 300-second activation budget remains UNVERIFIED because full startup, validation, privilege-drop, ACL-cleanup, and signing durations are not established. Runtime acceptance is NOT_RUN. PR #5 remains OPEN/DRAFT and has not been merged.

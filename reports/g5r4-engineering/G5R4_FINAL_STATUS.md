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

## 2026-12-01 outer-deadline redesign and audit recovery

### Code and test status

The implementation now enforces a 900-second maximum authorization lifetime in the frozen authorization verifier, lifecycle authorization gate, and outer monotonic deadline. Historical v1 signed authorization remains readable; new v2 frozen authorization can bind the canonical SHA256, attempt ID, and complete execution budget. The approval and operator entry points require a recalculable manifest, and the operator checks remaining time after the runtime-key prompt before lifecycle side effects.

The deterministic budget module uses the six frozen packet counts (224, 48, 225, 48, 228, 48), a 150 packet/second rate plus five seconds per replay, six full 15-second observations in each phase, and a per-probe baseline wait of `min(effective stats.interval, 15s)`. Socket commands now have startup/calibration 2s and candidate/rollback/shutdown 5s ceilings; the three-sample calibration has an 18s cumulative deadline. ACL subprocess calls are capped at 2s, and `plan_acl_operations` reports operation and cleanup ceilings from its supplied path plan.

Latest focused regression run: **158 passed, 4 skipped**. Latest full offline run: **824 passed, 55 skipped**. `python -m compileall -q backend src scripts tests` and `git diff --check` passed. No live Suricata, PCAP replay, VM, authorization, nonce, or runtime attempt was used.

### Reconciled blockers

The exact local Owner private-key path checked was `C:\Users\ASUS-PRO\AppData\Local\SuricataAI\keys\g5-owner-9103005\owner.pem`. It exists (302 bytes; owner `LAPTOP-E1MCJHCB\ASUS-PRO`; ACL grants that account FullControl). The paired `owner.pub.pem` file exists (113 bytes; same recorded modification time). Neither public-key contents nor private-key bytes were read or hashed, so keypair matching remains unverified. Therefore the keypair is not verified.

The bounded local repository evidence still contains no original persistent `owner-once.jsonl` ledger. The current manifest's 41-record audit digest and the earlier 30-record digest beginning `dd2a9190` cannot be reconciled without either raw ledger. No ledger was created, regenerated, changed, or substituted. Audit continuity remains blocked.

### Timing assessment (budgets, not measurements)

The six PCAPs contain 821 packets. The replay ceiling for one cohort is `821/150 + 6*5 = 35.473s`; for active and post-rollback cohorts it is **70.947s**. Full observations total **180s**. Baseline acquisition contributes up to `12*min(effective stats.interval, 15s)` and cannot be finalized without the actual effective isolated configuration. The exact ACL operation count also remains unavailable because the runtime-derived effective configuration/path set was not available for a read-only calculation.

For scale only, with an 8s stats interval and an illustrative 34-operation ACL plan (not an observed runtime plan), active probes are 173.473s, post-rollback probes 173.473s, ACL work 68s, all fixed phases plus the 120s safety margin yield a complete budget of **797.947s**, and the post-signing threshold is **857.947s**. With a 15s stats interval and the same illustrative ACL plan, the 900s admission gate rejects the budget. These scenarios are not an actual admission result.

The active-window ceiling is **248.473s** under the hard 15s baseline cap: 10s candidate reload/verification + 215.473s for six active probes + 8s for the two active-rules ACL replacements + 15s mandatory rollback/verification. This leaves **51.527s** within the 300s cap. This is a calculated bound, not a measured runtime pass.

```text
OWNER_KEYPAIR_PASS=BLOCKED
AUDIT_CONTINUITY_PASS=BLOCKED
G5R4_300S_ACTIVATION_FEASIBLE=TRUE
OUTER_15M_EXPIRY_FEASIBLE=FALSE
G5R4_AUTHORIZATION_CREATED=FALSE
G5R4_RUNTIME_ATTEMPT_STARTED=FALSE
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

PR #5 remains OPEN/DRAFT/UNMERGED. This reconciliation does not authorize signing or execution.

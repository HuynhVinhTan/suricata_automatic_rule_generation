# G5R4 test and evidence matrix

## Previously recorded offline verification at HEAD `29233144696f388a9daa662fb8c2474fda0ad25b`

| Area | Command / evidence | Result |
|---|---|---:|
| Complete offline test suite | `PYTHONPATH=src python -m pytest -q` | **763 passed, 51 skipped** |
| Python compilation | `python -m compileall -q backend src scripts tests` | **PASS** |
| Whitespace validation | `git diff --check` | **PASS** before report updates |
| Tracked JSON/YAML parsing | Python `json.loads` / `yaml.safe_load` over tracked `.json`, `.yaml`, `.yml` files | **40/41 valid**; `artifacts/feature_schema.json` is a pre-existing zero-byte file and is not valid JSON |
| Exact-head PR CI | `gh pr checks 5` | **3 PASS**: capture-boundary, dataset-and-lifecycle, unit-handoff |
| VM identity checks | Strict-host-key, batch, public-key-only SSH to configured aliases | **PASS** for VM1, VM2, VM3 |
| Candidate / attestation / rule hashes | Recovered exact files from VM1 and computed SHA256 locally | **PASS** all pinned hashes |
| PCAP hashes / packet counts | Recovered six exact manifest PCAPs and parsed classic PCAP record counts locally | **PASS** hashes; 224, 48, 225, 48, 228, 48 packets |
| Model and calibration | Read-only VM3 SHA256 scan against attested hashes | **PASS** both hashes matched |
| Source provenance | Previously verified OISF signature and archive SHA256 | **PASS** provenance only |
| Offline dependency availability | Installed packages, apt archive cache, optional offline directory | **BLOCKED** all 14 direct build packages absent; offline directory unset |
| Native Suricata reload | `scripts/test_native_suricata803_ruleset_reload.py` | **NOT RUN**; no binary/dependencies |

## Observer and deadline regression contracts

| Case | Offline suite status |
|---|---|
| Effective `stats.interval` and maximum-age policy | Covered |
| Fresh, stale, missing, and future pre-replay stats records | Covered |
| Counter reset / timestamp regression rejection | Covered |
| First probe and fresh previous-probe baseline reuse | Covered |
| First and subsequent rollback probes | Covered |
| Full 15-second observation window | Covered by offline contract; not shortened |
| PCAP/EVE tuple and flow-ID correlation | Covered offline; native runtime not executed |
| Separate monotonic activation and signed-expiry deadlines | Covered |
| Candidate reload admission and measured rollback reserve | Covered |
| Cleanup and signing bounded by outer expiry | Covered |

## Native integration and runtime

| Required native stage | Result |
|---|---|
| Suricata 8.0.3 build with AF_PACKET and UNIX socket | BLOCKED; required local packages unavailable |
| Empty active.rules start and native `ruleset-stats` 0/0/0 | PASS in ten cycles |
| Exact candidate replacement and blocking native reload | PASS; approved SHA loaded exactly one rule in all ten cycles |
| Raw native socket response | Captured from actual `suricatasc`, archived outside Git |
| Empty ruleset rollback reload and 0/0/0 | PASS in all ten cycles |
| Native reload timing | Captured; rollback reserve R=5 seconds |
| Automated process/socket cleanup | Process exited and PID file removed; stale socket path remained, so overall integration FAIL |
| PCAP replay against any VM | NOT RUN |
| Runtime authorization, attempt, signing, or deployment | NOT RUN |

The WSL build stop reason was concrete: no compiler/Cargo or installed direct build dependencies; none of the 14 packages in Suricata 8.0.3's documented minimal Ubuntu build set were present in `/var/cache/apt/archives`, and no offline package directory was configured. Native VM1 execution is now complete for the isolated ruleset cycles; no WSL dependency search or install was repeated.

## Current VM1 native gate

| Area | Current evidence | Result |
|---|---|---|
| Installed binary | `/usr/bin/suricata` 8.0.3 RELEASE; SHA256 `6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27`; AF_PACKET and UNIX socket enabled | PREFLIGHT PASS |
| Socket client | `/usr/bin/suricatasc`; SHA256 `1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123` | PREFLIGHT PASS |
| Python / namespace dependencies | Python 3.14.4, PyYAML, `ip`, `unshare`, `nsenter`, `lsns`; harness uses standard library | PREFLIGHT PASS |
| Disk | `/tmp` tmpfs, approximately 1.3 GiB free | PREFLIGHT PASS |
| Production guard baseline | Config/rules hashes match pinned values; service, timer and sender-unit states match; main PID identified | PREFLIGHT PASS |
| Test namespace / scratch | No preexisting G5R4 namespace or scratch directory | PREFLIGHT PASS |
| Owner permission | Explicit approval for exact candidate and isolated VM1 test received | PASS |
| Namespace setup/teardown | `g5r4n-7eba1bf9`; only `lo`, empty IPv4/IPv6 route lists; no PIDs at deletion; namespace delete exit 0 | PASS |
| Native empty → candidate → empty cycles | Ten cycles on actual Suricata 8.0.3; initial and rollback 0/0/0, candidate 1/0/0 in every cycle; all 82 socket commands exited 0 | PASS |
| Candidate byte identity | Candidate file SHA256 `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49` | PASS |
| Failed-rules responses | Ten actual `ruleset-failed-rules` responses; every parsed result was empty | PASS |
| Raw socket response capture | 82 actual native `suricatasc` command records in the hash-verified evidence archive outside Git | PASS |
| Native reload timing | Ten candidate min/median/max `0.011492304/0.012624344/0.541808229s`; ten rollback `0.012685095/0.014262220/0.032096534s`; reserve R=5s | PASS |
| Process shutdown and PID cleanup | Suricata exited 0; process stopped; PID file removed | PASS |
| Automatic Unix socket cleanup | Evidence records `socket_removed=true` after process exit | PASS |
| Parent summary write | Parent summary preserved separately from root-owned native sequence; both JSON files are in the archive | PASS |
| Namespace cleanup | No namespace PIDs remained; deletion exited 0; no test namespace in final inventory | PASS |
| Production invariants | Before/after config/rules hashes and service states identical; production process inventory unchanged | PASS |
| PCAP replay, runtime authorization, signed attempt | Prohibited in this stage / not performed | NOT RUN |

## Updated harness regression coverage

The focused `tests/test_native_suricata803_vm1_isolation.py` covers explicit owner scope, candidate hash approval, synthetic-only scope isolation, workdir guard, loopback-only/no-route topology, exact binary/path/hash and child PID/argv/namespace identity, post-cleanup production inventory, fail-closed native socket parsing, process-group/session behavior, stale socket removal, and separate parent summary output. The archive independently verifies the native cleanup result.

| Verification | Command | Current result |
|---|---|---:|
| Focused VM1 harness regression suite | `python -m pytest -q tests/test_native_suricata803_vm1_isolation.py` | **21 passed** |
| Full offline suite | PowerShell `$env:PYTHONPATH='src'` then `python -m pytest -q` | **784 passed, 51 skipped** |
| Compilation | `python -m compileall -q backend src scripts tests` | **PASS** |
| Whitespace | `git diff --check` | **PASS**; only Git LF/CRLF normalization warnings |

The send timer schedule is checked dynamically immediately before namespace creation, and the native test fails closed if it overlaps the bounded test and teardown window. No timer state is changed.

## Current gate flags

```text
G5R4_NATIVE_SOCKET_CONTRACT_PASS=TRUE
G5R4_EXACT_CANDIDATE_NATIVE_LOAD=TRUE
G5R4_NATIVE_ROLLBACK_PASS=TRUE
G5R4_NATIVE_CLEANUP_PASS=TRUE
G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED
G5R4_300S_BUDGET_FEASIBLE=UNVERIFIED
G5R4_NATIVE_INTEGRATION_PASS=TRUE
G5R4_OFFLINE_TESTS_PASS=TRUE (784 passed, 51 skipped)
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

## Addendum — g5r8p1 evidence reconciliation and offline timestamp regression (2026-12-02)

Owner-supplied live results: all 12/12 independent probe observations passed (active 6/6, rollback 6/6), with 24/24 expected/matched flows per probe. A1/A2/A3 each yielded 8 candidate alerts; N1/N2/N3 yielded 0; all six post-rollback probes yielded 0. Isolated activation and mandatory rollback were verified in 103.8049576 seconds (<300 seconds). Cleanup, child termination, runtime artifact removal, and equal production before/after snapshots were verified. Audit chain: 53/53; SHA256 `8696f97a3d0a268edd7cff2e3be294edfa2bc1bd7c98ce169384c6ccff36d3d6`.

Signed runtime evidence is unavailable: the verifier rejected the producer's valid chronology because it required observation to begin before replay. Failure report SHA256: `45ae7ad8c3efa9bbe3fcbfe8290d8aa27cd36efce6b84f49e42484c11bd565a6`. Runtime diagnostic SHA256: `36766cca6bb01a760616b684ca2024934b9f87fa6a5e5544b04731a208f531b5`.

The offline regression now covers valid `replay start <= replay end = observation start <= observation end` in both active and rollback phases, and rejects observation starting before replay ends, observation ending before it starts, and replay ending before it starts. Runtime signature verification tests remain in place.

Post-fix offline results: frozen-candidate bridge **11 passed**; G5 probe observer **17 passed**; G5R4 hardening/active-ruleset/preflight **83 passed**; full pytest **867 passed, 55 skipped**; `compileall` passed. These are offline source results only. Current status: `G5R4_PREFLIGHT_PASS=TRUE (owner-reported)`; `G5R4_AUTHORIZATION_CREATED=TRUE`; `G5R4_RUNTIME_ATTEMPT_STARTED=TRUE`; `G5R4_ROLLBACK_PASS=TRUE`; `G5R4_PRODUCTION_UNCHANGED=TRUE`; `G5R4_RUNTIME_SIGNATURE_PASS=FALSE`; `G5R4_RUNTIME_ACCEPTANCE=UNSIGNED_UNVERIFIED`. Historical live activation and rollback are verified from the supplied operational evidence; signed runtime acceptance remains unsigned/unverified. No `G5R4_PASS` is asserted, and historical entries/hashes remain intact.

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

## Final admission integrity regressions (2026-12-01)

| Requirement | Regression evidence |
|---|---|
| Required v2 SHA256 identities, exact probe cohort/counts, exact ACL plan including target digest, and independent manifest recalculation | `test_g5_runtime_budget.py`, `test_g5_frozen_candidate_bridge.py`, `test_g5_privilege_separation.py` |
| Effective YAML hash, stats interval, ACL plan, six PCAP hashes/counts, replay identity and label/order binding | `test_isolated_runtime_preflight.py`, `test_prepare_frozen_g5_budget.py` |
| Same-byte hash and PCAP packet count | `test_prepare_frozen_g5_budget.py` |
| Stage A failure before namespace or lifecycle mutation | `test_failed_stage_a_admission_precedes_namespace_and_lifecycle` |
| Cleanup claims reflect actual namespace/artifact state | `test_isolated_runtime_preflight.py` |
| 60-second syntax phase/subprocess timeout and no activation after timeout | `test_g5_activation_deadlines.py` |
| Combined 35-second shutdown and outer deadline clamp | `test_g5_activation_deadlines.py` |
| Signed 300-second phase with baseline and rollback reserve | `test_g5_activation_deadlines.py`, `test_g5r4_active_ruleset_regression.py` |
| Read-only CLI output and exclusive no-overwrite creation | `test_prepare_frozen_g5_budget.py` |

The documented six PCAP counts are 224, 48, 225, 48, 228, 48 (821 total). The conservative 12-replay timeout estimate is 35.473 seconds, all twelve observation windows total 180 seconds, and the active-phase ceiling including worst-case baseline acquisition, candidate reload, ACL replacement and mandatory rollback is 248.473 seconds. This estimate retains the 300-second cap and every 15-second observation.

Final focused G5 verification: **196 passed, 4 skipped**. Final full offline verification: **846 passed, 55 skipped**. `python -m compileall -q backend src scripts tests`, `git diff --check`, and the new CLI `--help` invocation passed. No JSON or YAML source files were changed; manifest canonical JSON and YAML input parsing are exercised by the new tests.

The read-only preparation command is `PYTHONPATH=src python scripts/prepare_frozen_g5_budget.py --candidate <candidate.json> --replay-attestation <replay.json> --replay-public <replay.pub.pem> --isolated-yaml <isolated.yaml> --isolated-root <isolated-root> --attempt-id <attempt-id> --probe N1=<N1.pcap> --probe A1=<A1.pcap> --probe N2=<N2.pcap> --probe A2=<A2.pcap> --probe N3=<N3.pcap> --probe A3=<A3.pcap> --output <new-budget.json>`. The six exact files, their hashes and actual packet counts are required; output is exclusive and outside the runtime root. No concrete manifest was generated in this code-only task.

```text
G5R4_BUDGET_MANIFEST_PASS=TRUE
G5R4_CONFIG_BINDING_PASS=TRUE
G5R4_PCAP_BUDGET_BINDING_PASS=TRUE
G5R4_PRE_MUTATION_ADMISSION_PASS=TRUE
G5R4_FAILURE_CLEANUP_PASS=TRUE
G5R4_300S_ACTIVATION_FEASIBLE=TRUE
OUTER_15M_EXPIRY_FEASIBLE=FALSE
OWNER_KEYPAIR_PASS=BLOCKED
AUDIT_CONTINUITY_PASS=BLOCKED
G5R4_AUTHORIZATION_CREATED=FALSE
G5R4_RUNTIME_ATTEMPT_STARTED=FALSE
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

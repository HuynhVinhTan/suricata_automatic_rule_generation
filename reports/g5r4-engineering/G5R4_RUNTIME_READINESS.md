# G5R4 runtime readiness

## Verdict

**The hash-verified final archive proves the corrected isolated native Suricata 8.0.3 test completed ten exact-candidate load and rollback cycles, including automatic socket cleanup and production integrity checks. Native integration PASS; G5 runtime acceptance remains NOT_RUN.** PR #5 remains OPEN/DRAFT. No runtime authorization, nonce, or attempt was created.

Earlier evidence recovery copied the exact candidate/manifest/rule/PCAP evidence; no PCAP was replayed. The final native evidence archive was extracted only to a new temporary directory and was not altered. No production configuration or rules were changed. Before/after production hashes, service states, and process inventory match.

## Exact evidence integrity

| Artifact | SHA256 | Verification |
|---|---|---|
| Candidate JSON | `5a2c3e2b6c65eb056b08d047a897690eaef252c4715f5f94952c630a7eac8161` | MATCH |
| Replay attestation | `73a81eb8ef2c99a324ce1f720125d8b1f12eef50c0cd6b390efc5defc78f4989` | MATCH |
| Candidate rule bytes, SID 9103005 | `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49` | MATCH |
| Model | `206dadafc8d6cd96e21d838a52211d9b06d4a6ec541ea5c9a9ae8a6724ffbf5d` | VM3 MATCH |
| Calibration | `da3b310aa6d0492f80a7e00138bf922a4ae287e380f847327760c63f0217a7d9` | VM3 MATCH |

| Frozen PCAP | SHA256 | Packets |
|---|---|---:|
| `capture-20261124T084151Z-3f1cd58c154c2528.pcap` | `58ad0bd5150c5fa7c56ea9c9531fda2e2240b84c0c1b0bc083bd0f311b5c4c0e` | 224 |
| `capture-20261124T084302Z-5a0b32ad74afadb8.pcap` | `490016e1e33b07c10f4035eb0425d6e2427f814fd9da6ea9694dfd020c00b07e` | 48 |
| `capture-20261124T084417Z-bd88394699af2c08.pcap` | `7af0d4524dec3c08c2bce4787cb329c568e3cac3e46e6d9e39e766814936dcdf` | 225 |
| `capture-20261124T084647Z-127d1bad4c6ca17c.pcap` | `f089f8c93c0b31fedfc0a3f09b4f91bcbb9bc060c64ba475c79767fecd47c5c5` | 48 |
| `capture-20261124T090352Z-287e0018439fa23a.pcap` | `85075147568ba52ebcae87c70727910d3839c22b34e56da976c843e25a8acf12` | 228 |
| `capture-20261124T090513Z-2b3262e5b0271900.pcap` | `fd739e5f145a5608a2dc35c65749e86cd2f066c70211a6d0b943b7c08e7f9058` | 48 |

The six PCAPs total 821 packets. Active plus rollback replays total 1,642 packets, estimated at **10.947 seconds** for all 12 replays at 150 pps. This is a rate-based estimate, not a measured `tcpreplay` duration.

## Existing VM1 native integration environment

The WSL build is blocked by missing offline packages; the mission explicitly directs use of the existing VM1 installation instead. No further WSL dependency search or installation was done.

| Component | Read-only preflight result |
|---|---|
| Host | `tanhv`, Ubuntu; `ens33 192.168.10.10/24`; verified key-only SSH alias `suricata-vm1` |
| Suricata | `/usr/bin/suricata`, 8.0.3 RELEASE, SHA256 `6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27` |
| Build | AF_PACKET and UNIX socket enabled; identity recorded from installed binary, no WSL-source provenance asserted |
| suricatasc | `/usr/bin/suricatasc`, SHA256 `1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123` |
| Python | 3.14.4; PyYAML present; pytest and `netids` absent; runner is standard-library only |
| Isolation tools | `/usr/sbin/ip`, `unshare`, `nsenter`, `lsns`; iproute2 6.19.0 and util-linux 2.41.3 |
| Scratch space | `/tmp` tmpfs, approximately 1.3 GiB free |
| Production YAML | SHA256 `6224bc7d0bc04d97c4282f54a71e0736341341aa82c530fe22aed3da28814d72`, matches pinned baseline |
| Production rules | SHA256 `30d7a02cd85f7f7544231a91008a20dedbb15ff0e11ca388ac07aa8d564bf36b`, matches pinned baseline |
| Service state | `suricata.service=active`; `suricata-ai-send.timer=active`; `suricata-ai-send.service=inactive`; production PID 1587 |
| Namespace/process inventory | No named test namespace or G5R4 scratch directory; existing production Suricata process identified |

The harness uses a fresh `/tmp/g5r4-native-integration-*` work directory and generated netns with only loopback and no routes. It separates config/rules/socket/PID/logs, checks the exact child executable/argv/PID/netns, bounds subprocesses, and checks process, socket, PID file, namespace and production state on cleanup. It refuses to run if the send timer falls inside its test-plus-cleanup window. The exact VM binary paths and SHA256 values are pinned in the runner.

The verified archive is `%TEMP%\g5r4-helper-optionb-evidence-20261201\native-evidence.zip` (SHA256 `435577def5d1e384c7cbfb884e4eaece325bdd5d02700419ab97a66ea0a6916f`); ZIP integrity passed. The ten-cycle run used namespace `g5r4n-7eba1bf9`, with only loopback and no IPv4/IPv6 routes. Initial stats were 0/0/0; every exact candidate SHA256 `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49` loaded 1/0/0; each rollback returned 0/0/0; all ten failed-rules responses were empty. All 82 native socket commands succeeded. Suricata exited 0; process, PID file, and Unix socket were removed; namespace deletion succeeded with no remaining PIDs. Production config/rules hashes, service states, and process inventory were unchanged. Native socket, exact-load, rollback, cleanup, and integration flags PASS. This test did not perform PCAP replay or G5 runtime acceptance.

## Deadline budget

The signed activation cap remains **300 seconds**. Six active and six post-rollback observations each remain a full 15 seconds, for **180 seconds** total. The six frozen PCAPs contain 224, 48, 225, 48, 228, and 48 packets (821 total); active plus rollback replays send 1,642 packets. The runtime command is configured as `tcpreplay --pps=150`, so estimated replay time is `1,642/150 = 10.947s`. This is a rate-based estimate, not measured replay duration; no PCAP was replayed.

The observer reads `stats.interval` from the effective runtime YAML on each probe and uses a freshness limit of twice that interval. It selects the latest complete valid pre-replay stats record, rejects stale/future records and counter/timestamp regressions, and reuses a successful post-replay sample while it is still fresh. It waits up to 15 seconds only when no fresh baseline exists. The initial baseline is therefore 0–15 seconds, not an unconditional 15 seconds per probe. Subsequent probes normally reuse the prior sample; a stale phase-transition sample may require one more 15-second wait. The archive does not record the effective runtime stats interval, so reuse at all remaining probe boundaries is a modeled condition.

| Budget view | Calculation | Result |
|---|---|---|
| Minimum theoretical duration | `12 × 15s observations + 1,642 packets / 150 pps` | **190.947s**, before baseline wait and operational overhead |
| Expected measured subtotal | `180s + 10.947s replay estimate + 0.012624s candidate median + 0.014262s rollback median + 0–15s initial baseline` | **190.974–205.974s**, before unmeasured full-path overhead; subsequent fresh baselines add no wait |
| Conservative freshness/reload subtotal | `180s + 10.947s + 2 × 15s possible baseline waits + 0.541808s candidate max + 0.032097s rollback max + R=5s` | **226.521s**; assumes all other cached samples remain fresh under `2 × stats.interval` |
| Rollback reserve | `R=max(5s, 3 × 0.032096534s measured rollback maximum)` | **5s** |
| Measured isolated-test timing | Native harness child total `2.237781s`; shutdown socket command `0.006757s`; namespace add/up/delete `0.020176/0.008692/0.008911s` | Measured for the isolated ten-cycle harness only; not a full runtime startup or activation measurement |
| Remaining modeled margin | `300s − 226.521s` | **73.479s** for all unmeasured startup, syntax-validation, privilege-drop, readiness, ACL cleanup, and signing work; feasibility remains **UNVERIFIED** |
| Failure-path authorization budget | Outer deadline is signed authorization expiry, historically 900 seconds | Remaining time clamps subprocesses, ACL work, shutdown, and result signing; not a 300-second allowance |

Candidate syntax was accepted by Suricata's successful native candidate reload, but the archive contains no separate `suricata -T` duration. Startup, privilege drop, socket readiness, ACL cleanup, signing, and complete G5 activation duration were not measured as a single path. If more than the modeled two baseline acquisitions become stale, the added waits may consume the remaining margin; runtime admission must enforce the 300-second cap. Therefore **do not claim 300-second feasibility** and do not prepare or sign a runtime authorization from this evidence.
## Required flags

```text
G5R4_RULESET_LOADING_FIXED=TRUE
G5R4_EXACT_CANDIDATE_NATIVE_LOAD=TRUE
G5R4_NATIVE_SOCKET_CONTRACT_PASS=TRUE
G5R4_NATIVE_CLEANUP_PASS=TRUE
G5R4_OBSERVER_FIXED=TRUE
G5R4_ROLLBACK_TESTED=TRUE
G5R4_OFFLINE_TESTS_PASS=TRUE
G5R4_NATIVE_INTEGRATION_PASS=TRUE
G5R4_NATIVE_ROLLBACK_PASS=TRUE
G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED
G5R4_300S_BUDGET_FEASIBLE=UNVERIFIED
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

## Addendum — operational evidence and signed-evidence status (2026-12-02)

For the single owner-authorized attempt `g5r8p1`, supplied operational evidence verifies isolated activation and mandatory rollback. All 12/12 independent observations passed: active and rollback observations passed 6/6 each, with 24/24 expected/matched flows for every probe. Attack alerts were 8 each for A1/A2/A3; normal alerts were 0 for N1/N2/N3; post-rollback candidate alerts were 0 for all six probes. Activation duration was 103.8049576 seconds, below 300 seconds. Cleanup, child termination, runtime-artifact removal, production before/after equality, and audit chain verification (53/53) were reported. Audit SHA256: `8696f97a3d0a268edd7cff2e3be294edfa2bc1bd7c98ce169384c6ccff36d3d6`.

The runtime evidence file was not created because final verification rejected a timestamp-contract mismatch. The producer records replay end equal to observation start; the validator had required observation start before replay. Failure report SHA256: `45ae7ad8c3efa9bbe3fcbfe8290d8aa27cd36efce6b84f49e42484c11bd565a6`. Runtime diagnostic SHA256: `36766cca6bb01a760616b684ca2024934b9f87fa6a5e5544b04731a208f531b5`.

The offline verifier now accepts `replay_started_at <= replay_ended_at <= observation_started_at <= observation_ended_at`, including equality at the boundary. The runtime producer is unchanged. Offline tests and compileall passed after the correction (bridge 11, observer 17, G5R4/preflight 83, full suite 867 passed and 55 skipped). This source correction does not retroactively create or sign runtime evidence.

**Readiness remains split:** the supplied evidence verifies live isolated activation and rollback; signed runtime acceptance remains unavailable and unverified. Current status: `G5R4_PREFLIGHT_PASS=TRUE (owner-reported)`; `G5R4_AUTHORIZATION_CREATED=TRUE`; `G5R4_RUNTIME_ATTEMPT_STARTED=TRUE`; `G5R4_ROLLBACK_PASS=TRUE`; `G5R4_PRODUCTION_UNCHANGED=TRUE`; `G5R4_RUNTIME_SIGNATURE_PASS=FALSE`; `G5R4_RUNTIME_ACCEPTANCE=UNSIGNED_UNVERIFIED`. Do not report `G5R4_PASS`. Production deployment remains prohibited.

Final offline verification: focused G5 set **196 passed, 4 skipped** and full suite **846 passed, 55 skipped**. Compileall, diff whitespace check, and CLI help passed.

## Offline verification

Focused VM1 isolation regressions: **21 passed**. Full offline suite: **784 passed, 51 skipped** (`PYTHONPATH=src python -m pytest -q`). `python -m compileall -q backend src scripts tests` and `git diff --check` both passed. These checks do not change the 300-second feasibility status or constitute runtime acceptance.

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

## Final admission integrity gate (2026-12-01)

The final source patch defines `g5_frozen_execution_budget_v2`. It requires candidate/replay/attempt identities, effective YAML SHA256 and stats interval, exact six labelled probe hashes and packet counts, calculated per-probe replay timeouts, full 15-second observation windows, baseline ceilings, exact derived ACL operation counts and an ordered target/permission SHA256, active and post-rollback budgets, and a separate 120-second safety margin. Manifest verification rebuilds the entire object. New frozen runtime authorization requires the budget binding; historical authorization v1 remains verifiable for compatibility.

The operator's Stage A is read-only and derives the future effective YAML from the supplied template and exact attempt ID. It verifies all six PCAP hashes against the replay attestation and computes counts from the exact bytes whose hash it checked. It compares effective config hash, effective stats interval and complete ACL plan to the signed manifest before namespace creation, ACL mutation or lifecycle approval. Stage B materializes and checks the admitted config and ACL plan, then records lifecycle approval. No concrete input-specific config hash or ACL count is asserted here because this code-only task did not generate a manifest from the frozen inputs.

Preparation command and required inputs:

```text
PYTHONPATH=src python scripts/prepare_frozen_g5_budget.py --candidate <candidate.json> --replay-attestation <replay.json> --replay-public <replay.pub.pem> --isolated-yaml <isolated.yaml> --isolated-root <isolated-root> --attempt-id <attempt-id> --probe N1=<N1.pcap> --probe A1=<A1.pcap> --probe N2=<N2.pcap> --probe A2=<A2.pcap> --probe N3=<N3.pcap> --probe A3=<A3.pcap> --output <new-budget.json>
```

The output parent must exist; output must be new and outside the isolated root. The command only reads candidate, replay, public key, config and six PCAP inputs and writes the canonical manifest exclusively. It does not create runtime directories, ACLs, namespaces, processes, or VM connections.

Syntax validation now has an explicit 60-second hard ceiling constrained by the outer authorization deadline. Shutdown and process termination share a 35-second phase deadline; socket and graceful/terminate/kill waits use only the remaining phase time. The final 120-second safety margin stays outside execution time but inside outer authorization admission.

For the documented 821 packets (224/48/225/48/228/48), all twelve replay timeout estimates total 35.473 seconds at 150 packets/s plus five seconds per replay. The twelve complete observation windows total 180 seconds. A conservative active estimate including maximum baseline freshness, candidate reload, active ACL replacements and required rollback is 248.473 seconds, leaving 51.527 seconds under the fixed cap. Probe admission reserves each remaining baseline ceiling; a fresh EVE sample may finish that step sooner. The full 15-minute admission can reject a worst-case interval/path plan; the exact values must come from the prepared manifest. The previously recorded Owner-keypair and audit-ledger blockers remain unresolved. No Owner authorization, nonce, attempt, runtime, Suricata process, or PCAP replay was used.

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

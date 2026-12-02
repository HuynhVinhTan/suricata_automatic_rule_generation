# G5R4 fix report

## Implemented and inspected

- Kept the signed `max_activation_seconds` cap at 300 seconds and mapped signed authorization expiry once to an independent monotonic outer deadline.
- Started the activation clock before candidate reload and ended it only after verified empty ruleset stats. Six active probes, mandatory rollback, and rollback verification remain inside that clock; six post-rollback probes remain inside the outer authorization expiry.
- Added three-sample native empty reload/stat verification calibration and a rollback reserve of `max(5 seconds, 3 × maximum measured sample)`. The runtime stops admission of active probes when the remaining activation plan and reserve no longer fit.
- Bounded ACL commands, subprocesses, process shutdown waits, and signed result work by the remaining outer deadline.
- Updated signed runtime result validation for separate attempt/activation elapsed values, activation timestamp order, the unchanged 300-second cap, and remaining authorization time tied to signed expiry.
- Added a disposable Suricata 8.0.3 native ruleset reload harness that records actual socket output and timings. The approved native execution completed ten exact-candidate empty → candidate → empty cycles; actual stats showed 0/0/0, 1/0/0, then 0/0/0, with no failed rules.
- Enforced EVE timestamp validation and stats freshness using the effective configured interval, with fresh previous-probe baseline reuse, monotonic counters, a complete 15-second observation window, and PCAP/EVE tuple and flow-ID correlation.

## Verification at this HEAD

- Focused VM1 isolation regressions: **21 passed**.
- Full offline suite: **784 passed, 51 skipped** (`PYTHONPATH=src python -m pytest -q`).
- `python -m compileall -q backend src scripts tests`: **PASS**.
- `git diff --check`: **PASS** (Git emitted only line-ending normalization warnings).
- Exact-head GitHub CI is recorded after the scoped report update is pushed.

The production observation window remains 15 seconds. Offline flags describe implementation contracts only.

## Recovered frozen evidence

The candidate JSON SHA256 is `5a2c3e2b6c65eb056b08d047a897690eaef252c4715f5f94952c630a7eac8161`; it identifies SID `9103005` and candidate ID `bfd6891a14dd3e648737e0a43d20f602d160085cefc92aa5f7fcfa8d32e0f1f6`. The replay attestation SHA256 is `73a81eb8ef2c99a324ce1f720125d8b1f12eef50c0cd6b390efc5defc78f4989`. Exact rule bytes SHA256 is `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49`. Six original manifest PCAP hashes and counts are recorded in `G5R4_RUNTIME_READINESS.md`. All were recovered from VM1 and matched; they were not replayed.

## Native and runtime limits

The WSL build path lacked compiler/Rust dependencies and Docker Desktop's Linux engine was unavailable. This did not prevent the later isolated test on the existing VM1 Suricata 8.0.3 installation. The archive-backed native run and its actual socket transcript are recorded in `G5R4_ROOT_CAUSE_REPORT.md` and `G5R4_RUNTIME_READINESS.md`; no software was installed for the test.

No VM configuration or production rules were modified. Production hashes, service states, and process inventory were read before and after the isolated native run and matched. No runtime authorization, nonce, runtime attempt, signing, activation, or deployment occurred. The historical production runtime failure remains unattributed because its original diagnostics were not recovered.

## VM1 native gate update

The new gate uses the existing VM1 installation instead of continuing the blocked WSL build. Read-only preflight verified `/usr/bin/suricata` 8.0.3 RELEASE (SHA256 `6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27`) and `/usr/bin/suricatasc` (SHA256 `1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123`), plus AF_PACKET/UNIX socket support, namespace tools, production hashes, and service/timer state. No WSL package search or installation continued.

The revised harness is standard-library-only, pins executable paths and hashes, and records approval for the exact candidate SHA. The final archive-backed run completed ten cycles and passed the native socket contract, exact candidate load, rollback, process termination, PID-file removal, automatic socket removal, namespace removal, and production integrity checks. Candidate reload-plus-stats min/median/max was `0.011492304/0.012624344/0.541808229s`; rollback reload-plus-stats was `0.012685095/0.014262220/0.032096534s`. Overall native integration is PASS. This native ruleset test is not G5 runtime acceptance; no PCAP replay, runtime authorization, nonce, signing, or production activation occurred. The separately fixed socket and parent-summary cleanup paths are supported by this archive and offline regression tests.

## Final native evidence flags

```text
G5R4_NATIVE_SOCKET_CONTRACT_PASS=TRUE
G5R4_EXACT_CANDIDATE_NATIVE_LOAD=TRUE
G5R4_NATIVE_ROLLBACK_PASS=TRUE
G5R4_NATIVE_CLEANUP_PASS=TRUE
G5R4_NATIVE_INTEGRATION_PASS=TRUE
G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

## Addendum — runtime evidence timestamp correction (2026-12-02)

The owner-reported `g5r8p1` live evidence verifies isolated activation and mandatory rollback: all 12/12 independent probe observations passed (6/6 active, 6/6 rollback), with 24/24 expected/matched flows per probe. Attacks A1/A2/A3 produced 8 candidate alerts each; normals N1/N2/N3 and all six post-rollback probes produced zero candidate alerts. Activation took 103.8049576 seconds (<300 seconds). Cleanup, child termination, runtime-artifact removal, and equal production before/after snapshots were verified. Audit verification was 53/53; SHA256 `8696f97a3d0a268edd7cff2e3be294edfa2bc1bd7c98ce169384c6ccff36d3d6`.

Final verification could not produce a signed runtime evidence file: the verifier's timestamp order contradicted the unchanged producer, which sets observation start equal to replay end. The failure report SHA256 is `45ae7ad8c3efa9bbe3fcbfe8290d8aa27cd36efce6b84f49e42484c11bd565a6`; runtime diagnostic SHA256 is `36766cca6bb01a760616b684ca2024934b9f87fa6a5e5544b04731a208f531b5`.

The source fix changes only `verify_frozen_runtime_result` to require `replay_started_at <= replay_ended_at <= observation_started_at <= observation_ended_at`, allowing equality at the boundary. The producer and unrelated security, flow-correlation, signature, rollback, cleanup, deadline, and production-integrity checks are unchanged. Synthetic fixtures and rejection cases were updated accordingly.

Offline verification after the correction: frozen-candidate bridge 11 passed; probe observer 17 passed; G5R4/preflight regressions 83 passed; full suite 867 passed, 55 skipped; `compileall` passed. Current status: `G5R4_PREFLIGHT_PASS=TRUE (owner-reported)`; `G5R4_AUTHORIZATION_CREATED=TRUE`; `G5R4_RUNTIME_ATTEMPT_STARTED=TRUE`; `G5R4_ROLLBACK_PASS=TRUE`; `G5R4_PRODUCTION_UNCHANGED=TRUE`; `G5R4_RUNTIME_SIGNATURE_PASS=FALSE`; `G5R4_RUNTIME_ACCEPTANCE=UNSIGNED_UNVERIFIED`. Live activation/rollback are recorded as verified from owner-supplied evidence; signed runtime acceptance remains unavailable and unverified. No `G5R4_PASS` is claimed, and historical report content and evidence hashes above are preserved.

Final verification: focused G5 set **196 passed, 4 skipped**; full offline suite **846 passed, 55 skipped**. Compileall, diff whitespace check, and the preparation CLI help path passed.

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

## 2026-12-01 final admission integrity patch

Implemented strict v2 budget-manifest reconstruction, effective-config and stats-interval binding, exact six-probe replay/hash/packet-count binding, derived ACL-plan binding including ordered target/permission SHA256, and the distinct outer authorization/safety margin. Historical owner authorization v1 can still be verified, but the G5 frozen runtime requires the new budget-bound authorization. Packet parsing hashes the exact byte buffer counted.

The operator performs read-only Stage A planning before namespace creation and lifecycle approval. Stage B materializes and verifies the pre-admitted config and ACL plan before lifecycle state changes. Failed construction now reports cleanup from observed namespace and artifact state rather than assuming cleanup succeeded. Syntax validation has a 60-second phase/subprocess ceiling; shutdown and child termination share a 35-second phase deadline.

Read-only manifest command:

```text
PYTHONPATH=src python scripts/prepare_frozen_g5_budget.py --candidate <candidate.json> --replay-attestation <replay.json> --replay-public <replay.pub.pem> --isolated-yaml <isolated.yaml> --isolated-root <isolated-root> --attempt-id <attempt-id> --probe N1=<N1.pcap> --probe A1=<A1.pcap> --probe N2=<N2.pcap> --probe A2=<A2.pcap> --probe N3=<N3.pcap> --probe A3=<A3.pcap> --output <new-budget.json>
```

All six hash-matching PCAPs and the listed candidate, replay attestation/public key, and isolated config are required. The output parent must already exist, output must not exist, and output must be outside the isolated root. The command creates no attempt directory, runtime config, ACL change, process, or VM connection. This task did not generate a concrete manifest from frozen inputs.

The documented 821 packets imply 35.473 seconds for twelve replay timeouts. Twelve full 15-second observations and the maximum freshness waits are retained. Conservative active admission is 248.473 seconds including candidate reload, ACL replacements, and mandatory rollback, 51.527 seconds below the fixed 300-second cap. At the maximum 15-second stats cadence, the modeled full outer work plus 120-second margin and 60-second post-signing reserve exceeds 900 seconds; admission remains fail-closed on exact supplied inputs. The exact config SHA, interval, and ACL counts are recorded by the prepared manifest only, so this report does not invent a concrete runtime plan.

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

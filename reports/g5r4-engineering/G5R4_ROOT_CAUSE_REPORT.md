# G5R4 root cause and native integration report

## Root cause finding

The historical failed attempt's `runtime-failure.json`, `runtime-diagnostics.jsonl`, effective isolated runtime YAML, and native socket transcript were not recovered. The original production `active.rules` failure remains unattributed. Recovering and hash-verifying the exact frozen candidate and replay evidence does not prove the historical failure cause.

## Current source and evidence

- Starting HEAD for this gate: `38efd55528a1e2edee365db624d4bb7b75b91f72`; PR #5 remains OPEN/DRAFT.
- Exact candidate JSON SHA256: `5a2c3e2b6c65eb056b08d047a897690eaef252c4715f5f94952c630a7eac8161`.
- Replay attestation SHA256: `73a81eb8ef2c99a324ce1f720125d8b1f12eef50c0cd6b390efc5defc78f4989`.
- Candidate rule SHA256, SID 9103005: `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49`.
- The six private frozen PCAPs total 821 packets (224, 48, 225, 48, 228, 48). At 150 packets/second, 12 active and rollback replays are estimated at 10.947 seconds. They were not replayed or added to Git.
- The recovered private evidence remains outside Git in `%TEMP%\\g5r4-frozen-evidence-audit`.

## VM1 read-only native preflight

- Host identity: `tanhv`, Ubuntu, `ens33` at `192.168.10.10/24`; SSH used the verified `suricata-vm1` alias and key-only authentication.
- `/usr/bin/suricata`: Suricata `8.0.3 RELEASE`; SHA256 `6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27`.
- Build reports AF_PACKET and UNIX socket support enabled. This is the installed VM binary identity; no WSL source provenance is claimed.
- `/usr/bin/suricatasc`: SHA256 `1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123`.
- Python 3.14.4 and PyYAML are installed; pytest and `netids` are absent. The revised harness uses only Python's standard library.
- `/usr/sbin/ip`, `unshare`, `nsenter`, and `lsns` are present (iproute2 6.19.0, util-linux 2.41.3). `/tmp` is tmpfs with about 1.3 GiB free.
- Production YAML SHA256 `6224bc7d0bc04d97c4282f54a71e0736341341aa82c530fe22aed3da28814d72` and rules SHA256 `30d7a02cd85f7f7544231a91008a20dedbb15ff0e11ca388ac07aa8d564bf36b` match the runner's pinned baseline.
- `suricata.service=active`, `suricata-ai-send.timer=active`, `suricata-ai-send.service=inactive`; the existing production daemon is PID 1587. No named network namespaces or G5R4 temporary directories were present at preflight.
- The timer schedule is checked again before a future test; the runner refuses to start inside the test-plus-teardown exclusion window. It will not disable the timer.
- During this read-only preflight, there was no package installation, production change, namespace creation, temporary Suricata process, socket query, PCAP replay, authorization, or runtime attempt. Owner approval was obtained later; the authorized attempt and its namespace cleanup are recorded below.

## Approved VM1 attempt and harness root cause

Owner approval was received for the native test including exact candidate SHA256 `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49`.

At `2026-11-30T16:31:20Z`, the runner verified the production baseline and created disposable namespace `g5r4n-53fe7032`. Its topology snapshot showed only `lo` with `127.0.0.1/8` and `::1/128`, and empty IPv4/IPv6 route tables. The runner then failed before Suricata startup: the nested `sudo -n ip netns exec ...` child exited 1 with stderr `sudo: interactive authentication is required`. No temporary Suricata process, Unix socket, native ruleset-stats response, candidate reload, rollback reload, or timing sample was produced.

The outer process deleted the namespace successfully. Its before/after checks show production PID 1587, service states, YAML/rules hashes, and named namespace inventory unchanged. No namespace or runner process remains, and the VM staging inputs plus empty test directory were removed after the failure summary was copied to local temporary storage outside Git.

The private failure summary is `%TEMP%\g5r4-native-attempt-4cb2ca5\native-integration-summary.json` (SHA256 `b94ebc09a30f3e60b063cd8b30b7ed4312bc604777807d857230fc8e299476ba`). It contains the failed nested-sudo command and successful namespace cleanup evidence; it contains no native socket response.

The harness root cause was the namespace child being launched with `start_new_session=True`. The child invoked `sudo -n` from a new session and could not use SSH terminal-bound authentication. The runner now uses a separate process group while retaining the caller's session (`os.setpgrp` via `preexec_fn`); the approved rerun confirmed this correction.

## Corrected native rerun

The one approved corrected rerun started at `2026-11-30T17:00:15Z` with Suricata binary SHA256 `6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27`, `suricatasc` SHA256 `1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123`, and exact candidate rule SHA256 `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49`. The namespace was `g5r4n-2d7dd1d5`; its captured topology contained only loopback and no IPv4/IPv6 routes. No traffic was generated or replayed; the Suricata shutdown log reports 0 packets and 0 drops.

The actual UNIX-socket transcript contains 82 successful commands: initial empty `ruleset-stats`, ten candidate reload/stat/failure checks, ten empty rollback reloads with two stats checks each, reload-time queries, and shutdown. The initial response was `{"message":[{"id":0,"rules_loaded":0,"rules_failed":0,"rules_skipped":0}],"return":"OK"}`. In all ten cycles the candidate response was 1 loaded/0 failed/0 skipped, `ruleset-failed-rules` was empty, and both rollback stats responses were 0/0/0. Therefore the native socket contract, exact candidate native load, and native ruleset rollback all passed.

Measured candidate reload-plus-stats timings across 10 samples: minimum 0.011196 s, median 0.015648 s, maximum 1.133256 s. Empty rollback reload-plus-two-stats timings: minimum 0.013115 s, median 0.015011 s, maximum 0.028191 s. For the existing reserve formula, `R=max(5s, 3 × max rollback sample)=5s`; this yields `265.473s` against the current conservative activation admission subtotal and a modeled margin of `34.527s`. End-to-end startup, validation, observation, and runtime acceptance were not measured, so 300-second feasibility remains UNVERIFIED.

This earlier attempt failed its mandatory cleanup gate: Suricata exited with code 0 and its PID file was removed, but the UNIX socket pathname remained (`socket_removed=false`). The outer summary was also not written because the parent tried to overwrite the root-owned inner `native-integration.json`. This was a historical failure; the later archive-backed corrected run below verifies both cleanup fixes natively.

## Final archive-backed native result

The corrected run evidence was reconciled from `%TEMP%\g5r4-helper-optionb-evidence-20261201\native-evidence.zip`. The archive SHA256 is `435577def5d1e384c7cbfb884e4eaece325bdd5d02700419ab97a66ea0a6916f`; ZIP integrity validation passed. It contains the raw `native-integration.json` and parent `native-integration-summary.json`. The archive was extracted read-only to a new dedicated temporary directory for inspection; the archive itself was not modified.

The recorded run completed at `2026-12-01T00:41:51+07:00` in namespace `g5r4n-7eba1bf9`, on Suricata 8.0.3 RELEASE (binary SHA256 `6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27`) and `suricatasc` SHA256 `1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123`. The snapshot contains only `lo`, with empty IPv4 and IPv6 route lists. All 82 recorded native socket commands exited successfully. Initial ruleset stats were 0 loaded/0 failed/0 skipped; all ten candidate cycle hashes matched `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49` and each candidate response was 1/0/0; all ten rollback and rollback-verification stats were 0/0/0. Each of the ten `ruleset-failed-rules` responses was empty.

Cleanup evidence records Suricata exit code 0, process stopped, PID file removed, and `socket_removed=true`. The namespace had no remaining PIDs, deletion exited 0, and no test namespace remained in the final inventory. Before/after production config SHA256 was `6224bc7d0bc04d97c4282f54a71e0736341341aa82c530fe22aed3da28814d72`; rules SHA256 was `30d7a02cd85f7f7544231a91008a20dedbb15ff0e11ca388ac07aa8d564bf36b`. Service states remained `suricata.service=active`, `suricata-ai-send.timer=active`, and `suricata-ai-send.service=inactive`; production process inventory was unchanged. These observations substantiate native socket, exact-candidate, rollback, cleanup, and overall isolated native integration PASS. They do not constitute G5 runtime acceptance.

This archive has ten candidate reload-plus-stats samples (min/median/max `0.011492304/0.012624344/0.541808229s`) and ten empty rollback reload-plus-stats samples (`0.012685095/0.014262220/0.032096534s`). The maximum rollback sample gives `R=max(5s,3×0.032096534s)=5s`. The complete isolated native harness child took `2.237780534s`; the shutdown socket command took `0.006757s`; namespace add, loopback-up, and delete commands took `0.020176s`, `0.008692s`, and `0.008911s`. These are measured test timings, not a measured production activation path. No separate `suricata -T`, runtime privilege-drop, ACL cleanup, signing, or complete G5 activation timing is present.

For budget context, the six frozen PCAP counts are 224, 48, 225, 48, 228, and 48 (821 total). The runtime command is configured for `tcpreplay --pps=150`; 12 replays therefore estimate `1,642/150=10.947s`, but no replay duration was measured because PCAP replay was not performed. Twelve full 15-second windows cost 180s. The observer reads the effective stats interval, uses a maximum baseline age of twice that interval, reuses a fresh prior post-replay sample, and waits up to 15s only when a fresh baseline is unavailable. A modeled two-wait path (initial baseline plus a stale phase-transition baseline), measured reload maxima, and the 5s reserve total `226.521s` before unmeasured startup/syntax/privilege/socket-readiness/ACL/signing work. The remaining modeled margin is `73.479s`, not proof of feasibility. The effective runtime stats interval and all those end-to-end overhead measurements are absent from this archive, so 300-second feasibility remains UNVERIFIED.

After preserving the private archive, the leftover namespace, socket and test directories were removed. Final read-only checks found no test namespace or test process; production PID 1587, service states and pinned YAML/rules hashes were unchanged. The private evidence archive is `%TEMP%\g5r4-native-attempt-98325f1\native-evidence.tgz` (SHA256 `590ab8eb5d559da0fb5411f773b30a810762b63eb7ce9bb97c4ffe6cb0c027de`) and remains outside Git.

## Native harness review

`scripts/test_native_suricata803_ruleset_reload.py` is a disposable, explicitly approved-scope runner. Before any namespace mutation it requires noninteractive sudo, matching production hashes/service states, a safe timer window, and a clean process/namespace inventory. It creates a fresh `/tmp/g5r4-native-integration-*` directory and one generated network namespace with only loopback and no routes. It keeps config, rule, Unix socket, PID, and logs under that directory, and checks the exact Suricata process PID, executable, argv, and namespace.

The harness pins the read-only preflighted `/usr/bin/suricata` and `/usr/bin/suricatasc` SHA256 identities. It requires an explicit Owner-approved scope; exact-candidate mode additionally requires approval naming the exact rule SHA256. Synthetic-only approval cannot test or claim the exact candidate. Commands and total sequence are bounded; cleanup and production-state checks are recorded. The final archive-backed run passed the native socket contract, exact candidate load, rollback, automatic cleanup, namespace removal, and production integrity checks. No further native run is authorized or needed for this evidence reconciliation.

## Offline observer and deadline implementation

The observer reads the effective stats interval, applies the freshness limit, rejects stale/future stats and counter regression, reuses a fresh successful prior-probe baseline, and waits only when a valid fresh baseline is unavailable. It preserves the full 15-second observation window and PCAP/EVE tuple plus flow-ID correlation. Active and rollback probes remain bounded by the existing 300-second activation cap and outer signed authorization expiry.

## Required flags at this gate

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

## Addendum — runtime evidence timestamp contract (2026-12-02)

The owner-reported `g5r8p1` execution verified isolated activation and mandatory rollback. All 12/12 independent probe observations passed: active probes 6/6 and rollback probes 6/6, with 24/24 expected/matched flows for every probe. A1/A2/A3 each produced 8 candidate alerts, N1/N2/N3 produced zero, and all six post-rollback probes produced zero candidate alerts. Activation took 103.8049576 seconds, below the 300-second limit. Cleanup, child-process termination, runtime-artifact removal, and equal production before/after snapshots were verified. The audit chain verified 53/53 records; audit SHA256 is `8696f97a3d0a268edd7cff2e3be294edfa2bc1bd7c98ce169384c6ccff36d3d6`.

The signed runtime evidence file is absent. Final verification rejected the result because the producer records `replay_started_at <= replay_ended_at = observation_started_at <= observation_ended_at`, while `verify_frozen_runtime_result` required observation to start before replay. The failure report SHA256 is `45ae7ad8c3efa9bbe3fcbfe8290d8aa27cd36efce6b84f49e42484c11bd565a6`; the runtime diagnostic SHA256 is `36766cca6bb01a760616b684ca2024934b9f87fa6a5e5544b04731a208f531b5`.

The verifier now enforces `replay_started_at <= replay_ended_at <= observation_started_at <= observation_ended_at`; equality at the replay/observation boundary is valid. The runtime producer was not changed. This identifies the inconsistent verifier invariant as the cause of the unavailable signature, without changing any other acceptance checks.

## Offline correction status

At baseline `b8f1e4e9feba6d82af0be100f963300ee2eafcd0`, regression fixtures were updated to use the producer's observation chronology. Tests reject observation overlapping replay, observation ending before it starts, and replay ending before it starts, while valid chronology is covered for active and rollback probes. Offline verification passed: bridge 11/11; probe observer 17/17; G5R4/preflight regressions 83/83; full pytest 867 passed, 55 skipped; `compileall` passed.

The historical live activation and rollback remain verified from the supplied operational evidence. Current status: `G5R4_PREFLIGHT_PASS=TRUE (owner-reported)`; `G5R4_AUTHORIZATION_CREATED=TRUE`; `G5R4_RUNTIME_ATTEMPT_STARTED=TRUE`; `G5R4_ROLLBACK_PASS=TRUE`; `G5R4_PRODUCTION_UNCHANGED=TRUE`; `G5R4_RUNTIME_SIGNATURE_PASS=FALSE`; `G5R4_RUNTIME_ACCEPTANCE=UNSIGNED_UNVERIFIED`. Signed runtime acceptance remains unavailable because no signed evidence file exists. No `G5R4_PASS` is claimed, and no historical evidence or hash was modified.

Final verification: focused G5 set **196 passed, 4 skipped**; full offline suite **846 passed, 55 skipped**. Compileall, diff whitespace check, and the preparation CLI help path passed.

The native socket, exact-candidate, rollback, cleanup, and integration flags are supported by the corrected archive. End-to-end 300-second feasibility remains UNVERIFIED and runtime acceptance remains NOT_RUN. No authorization or signed runtime attempt was created.

Current offline verification: focused VM1 isolation regressions **21 passed**; full suite **784 passed, 51 skipped**; compileall and `git diff --check` passed.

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

The new `g5_frozen_execution_budget_v2` manifest is recalculated from mandatory candidate SHA256, replay-attestation SHA256, attempt ID, effective isolated YAML SHA256, effective `stats.interval`, exact six-case cohort (case and label), hash-pinned PCAP packet counts and replay timeouts, full observation and baseline ceilings, ACL operation counts plus the ordered target/permission SHA256, activation phases, and a separate 120-second final safety margin. Historical owner-authorization v1 verification remains available; the frozen runtime accepts only new authorization bound to a valid v2 manifest.

Stage A now calculates the future effective YAML in memory and checks the config hash, stats interval, all six replay hashes and packet counts, and exact ACL plan before attempt namespace creation. Packet count validation checks the SHA256 of the same bytes it parses. Stage B materializes that exact plan, verifies it against the admission result, and only then records lifecycle approval. A Stage A rejection has a regression test proving that no attempt namespace or lifecycle is created. The preparation command is `PYTHONPATH=src python scripts/prepare_frozen_g5_budget.py --candidate <candidate.json> --replay-attestation <replay.json> --replay-public <replay.pub.pem> --isolated-yaml <isolated.yaml> --isolated-root <isolated-root> --attempt-id <attempt-id> --probe N1=<N1.pcap> --probe A1=<A1.pcap> --probe N2=<N2.pcap> --probe A2=<A2.pcap> --probe N3=<N3.pcap> --probe A3=<A3.pcap> --output <new-budget.json>`. All six inputs are required; the output must be new and outside the isolated root. It performs no attempt, ACL, process, or VM operation.

`suricata -T` is capped by a 60-second phase and subprocess timeout, further clamped to the signed outer deadline. Shutdown, including socket and child termination waits, shares one 35-second phase deadline. ACL cleanup remains separately bounded. The 120-second safety margin is outside the complete execution duration and inside the outer authorization reserve.

The six documented PCAPs total 821 packets: N1/A1/N2/A2/N3/A3 = 224/48/225/48/228/48. At 150 packets/s plus five seconds per replay, all twelve replays have a 35.473-second estimate; the twelve full observation windows remain 180 seconds. With the maximum 15-second baseline per probe, active admission is bounded at 248.473 seconds including candidate reload, active ACL replacement allowance, and mandatory rollback, leaving 51.527 seconds under the 300-second cap. Remaining-probe admission reserves each signed per-probe baseline ceiling; fresh runtime samples may complete the baseline step sooner. This is a conservative calculation, not a live runtime measurement. The exact effective config hash, stats interval, and ACL plan are derived by the read-only preparation command from the supplied inputs; no new concrete manifest was generated in this code-only task. The 900-second outer authorization gate may reject a maximum-interval/full-operation budget, and runtime admission must use the exact derived values.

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

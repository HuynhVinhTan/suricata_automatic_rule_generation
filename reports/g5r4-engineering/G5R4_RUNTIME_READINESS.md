# G5R4 runtime readiness

## Verdict

**Exact frozen evidence is recovered and integrity-verified. The one Owner-approved native run completed ten exact-candidate load and rollback cycles on VM1 Suricata 8.0.3. Native stats and rule checks passed, but overall integration failed because Suricata left its Unix socket path after shutdown. Runtime acceptance is NOT_RUN.** PR #5 remains OPEN/DRAFT. No runtime authorization, nonce, or attempt was created.

VM1 preflight used the verified key-only SSH alias. After explicit Owner approval, the test uploaded temporary runner/rule files, created and removed one isolated namespace, then removed all remote staging and test files. Earlier evidence recovery copied the exact candidate/manifest/rule/PCAP evidence from VM1; VM3 was queried read-only for model/calibration hashes and VM2 received an identity check. No PCAP was replayed, no VM configuration or rules were changed, and production state remained unchanged.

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

Owner approved exact candidate rule SHA256 `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49`. The corrected runner created a loopback-only namespace with no routes and executed ten complete empty → candidate → empty cycles using actual Suricata 8.0.3 and `suricatasc`. Initial and rollback stats were 0 loaded/0 failed/0 skipped; candidate stats were 1/0/0, with empty failed-rules responses. Actual native responses and logs are preserved in the local archive outside Git. Candidate reload plus stats timings: min 0.011195882s, median 0.0156483045s, max 1.133255527s. Empty rollback reload plus two stats checks: min 0.013114683s, median 0.0150108065s, max 0.028190583s. Suricata exited with code 0 but left its socket pathname, so mandatory automated cleanup reported `socket_removed=false` and overall native integration is FALSE. The namespace was removed; after archiving evidence, isolated remote test/staging directories were manually removed and production hashes, units, PID and process inventory were rechecked unchanged. Offline code now removes only a verified stale Unix socket after the daemon stops and writes parent summary separately; those fixes were not rerun natively.

## Deadline budget

The signed activation cap remains 300 seconds. Six active and six rollback observations require **180 seconds** total. The 12 PCAP replays add an estimated **10.947 seconds**. A fresh stats record can make baseline acquisition immediate; if a new sample is needed, the current code waits up to 15 seconds for a probe baseline. It reuses a recent successful post-replay stats sample for the next probe, but a second wait can be necessary when a phase transition leaves that sample stale under the actual configured stats interval.

| Budget view | Calculation | Result |
|---|---|---|
| Minimum theoretical complete probe work | `180s observations + 10.947s replays` | **190.947s**, plus syntax/startup/privilege-drop/socket/reload/shutdown/ACL/signing work (unmeasured) |
| Initial active baseline | Fresh complete sample reusable: `0s`; otherwise current acquisition timeout `≤15s` | **0–15s**, enforced by freshness |
| First rollback baseline | Reuse last successful active sample if still within freshness; otherwise acquire fresh record | **0–15s** additional; actual interval/config unavailable |
| Measured native reload work | Ten candidate reload+stats samples and ten empty rollback reload+two stats samples | Candidate min/median/max `0.0112/0.0156/1.1333s`; rollback `0.0131/0.0150/0.0282s` |
| Rollback reserve | `R=max(5s, 3 × maximum measured empty rollback sample)` | **5s** |
| Conservative successful activation admission | `90s active observations + ≤15s initial baseline + 5.473s active replays + 150s candidate reload/active stats timeout ceilings + R` | `260.473s + 5s = 265.473s` |
| 300-second modeled margin | `300 − 265.473s` | **34.527s**; full end-to-end feasibility remains **UNVERIFIED** because syntax/startup/privilege-drop/socket-readiness/shutdown/ACL cleanup/signing were not timed as one full activation path |
| Failure-path authorization budget | Outer deadline is signed authorization expiry, historically a 900-second validity interval | Remaining time clamps all subprocesses, ACL work, shutdown, and result signing; not a 300-second allowance |

The rollback reserve is measured from actual native samples, but the 300-second admission budget has **not** been demonstrated end-to-end. The native test did not time a complete activation path, including syntax validation, isolated startup, privilege drop, socket readiness, cleanup, ACL work and signing. The modeled 34.527-second margin is not proof those remaining steps fit. Therefore **do not prepare or sign a new runtime authorization**; the budget flag remains UNVERIFIED.

## Required flags

```text
G5R4_RULESET_LOADING_FIXED=TRUE
G5R4_EXACT_CANDIDATE_NATIVE_LOAD=TRUE
G5R4_NATIVE_SOCKET_CONTRACT_PASS=TRUE
G5R4_OBSERVER_FIXED=TRUE
G5R4_ROLLBACK_TESTED=TRUE
G5R4_OFFLINE_TESTS_PASS=TRUE
G5R4_NATIVE_INTEGRATION_PASS=FALSE
G5R4_NATIVE_ROLLBACK_PASS=TRUE
G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED
G5R4_300S_BUDGET_FEASIBLE=UNVERIFIED
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

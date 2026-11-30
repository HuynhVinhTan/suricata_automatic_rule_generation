# G5R4 runtime readiness

## Verdict

**Exact frozen evidence is recovered and integrity-verified. Native Suricata integration is blocked by unavailable offline build dependencies. Runtime acceptance is NOT_RUN.** PR #5 remains OPEN/DRAFT. No Owner authorization, nonce, or attempt was created.

The only remote actions were key-only identity checks, read-only hash inventory, and copying the exact candidate/manifest/rule/PCAP evidence from VM1. VM3 was queried read-only for model/calibration hashes. VM2 received only an identity check. No PCAP was replayed, no VM configuration or rules were changed, and no production state was modified.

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

## WSL/native integration gate

WSL is Ubuntu 24.04.4 amd64 on WSL2, with 952 GiB free. The verified source archive is already present and has SHA256 `3d9a7b803b97c11e060f3349b179beaafd6f96b8c8a95085d9fdc08c822817d9`; its OISF signature was verified previously. Its archive was unpacked into a disposable WSL source directory, and `configure --help` confirmed options for AF_PACKET and UNIX socket support. No configure, compile, install, daemon, or native socket command was run.

The official Suricata minimal Ubuntu build dependency set and local APT candidate versions are:

| Package | APT candidate | Installed / cached `.deb` |
|---|---|---|
| `autoconf` | `2.71-3` | no / no |
| `automake` | `1:1.16.5-1.3ubuntu1` | no / no |
| `build-essential` | `12.10ubuntu1` | no / no |
| `cargo` | `1.75.0+dfsg0ubuntu1-0ubuntu7.4` | no / no |
| `cbindgen` | `0.26.0-3` | no / no |
| `libjansson-dev` | `2.14-2build2` | no / no |
| `libpcap-dev` | `1.10.4-4.1ubuntu3.2` | no / no |
| `libpcre2-dev` | `10.42-4ubuntu2.2` | no / no |
| `libtool` | `2.4.7-7build1` | no / no |
| `libyaml-dev` | `0.2.5-1build1` | no / no |
| `make` | `4.3-4.1build2` | no / no |
| `pkg-config` | `1.8.1-2build1` | no / no |
| `rustc` | `1.75.0+dfsg0ubuntu1-0ubuntu7.4` | no / no |
| `zlib1g-dev` | `1:1.3.dfsg-3.1ubuntu2.3` | no / no |

APT metadata reports candidates, but these are not local `.deb` files; the configured `SURICATA_OFFLINE_DEB_DIR` is absent. The cache has 31 unrelated `.deb` files. `sudo -n true` reports `sudo: a password is required`; the visible Ubuntu terminal has been reopened. No network access, `apt update`, download, or install was attempted. **Stop condition: required offline dependencies are unavailable.**

Docker Desktop's Linux engine and the default Docker engine are not running. No installed Suricata or suricatasc binary was found in Windows or WSL. The native reload harness has not executed. There is no actual raw native socket response, reload duration, rollback measurement, or exact-candidate native load evidence.

## Deadline budget

The signed activation cap remains 300 seconds. Six active and six rollback observations require **180 seconds** total. The 12 PCAP replays add an estimated **10.947 seconds**. A fresh stats record can make baseline acquisition immediate; if a new sample is needed, the current code waits up to 15 seconds for a probe baseline. It reuses a recent successful post-replay stats sample for the next probe, but a second wait can be necessary when a phase transition leaves that sample stale under the actual configured stats interval.

| Budget view | Calculation | Result |
|---|---|---|
| Minimum theoretical complete probe work | `180s observations + 10.947s replays` | **190.947s**, plus syntax/startup/privilege-drop/socket/reload/shutdown/ACL/signing work (unmeasured) |
| Initial active baseline | Fresh complete sample reusable: `0s`; otherwise current acquisition timeout `≤15s` | **0–15s**, enforced by freshness |
| First rollback baseline | Reuse last successful active sample if still within freshness; otherwise acquire fresh record | **0–15s** additional; actual interval/config unavailable |
| Expected complete successful path | Probe subtotal `190.947s`, baseline wait(s), six active/rollback reloads, validation, startup, privilege drop, socket readiness, cleanup and signing | **UNVERIFIED**; no native timings |
| Conservative successful activation admission | `90s active observations + ≤15s initial baseline + 5.473s active replays + 150s candidate reload/active stats timeout ceilings + R` | `260.473s + R`; `R=max(5s, 3 × maximum measured empty reload plus two stats verifications)` |
| 300-second activation margin | `300 − (260.473 + R)` | `39.527s − R`; feasible under the current admission model only if measured `R ≤39.527s` (maximum empty reload/stat sample `≤13.176s` when the 3× factor dominates) |
| Failure-path authorization budget | Outer deadline is signed authorization expiry, historically a 900-second validity interval | Remaining time clamps all subprocesses, ACL work, shutdown, and result signing; not a 300-second allowance |

The 300-second admission budget has **not** been demonstrated because native rollback timing is unavailable. The full attempt also includes three empty reload calibration samples (each with reload and two stats checks), up to 120 seconds for syntax validation, isolated startup, privilege drop, socket readiness, candidate/rollback operations, six post-rollback observations, cleanup, and signing. Those successful-path timings have not been measured. Therefore **do not prepare or sign a new runtime authorization**; the budget flag remains UNVERIFIED.

## Required flags

```text
G5R4_RULESET_LOADING_FIXED=TRUE
G5R4_EXACT_CANDIDATE_NATIVE_LOAD=BLOCKED
G5R4_NATIVE_SOCKET_CONTRACT_PASS=BLOCKED
G5R4_OBSERVER_FIXED=TRUE
G5R4_ROLLBACK_TESTED=TRUE
G5R4_OFFLINE_TESTS_PASS=TRUE
G5R4_NATIVE_INTEGRATION_PASS=BLOCKED
G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED
G5R4_300S_BUDGET_FEASIBLE=UNVERIFIED
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

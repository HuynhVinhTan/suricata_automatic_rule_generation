# G5R4 root cause and activation deadline report

## Evidence boundary

The historical `runtime-failure.json`, `runtime-diagnostics.jsonl`, effective runtime YAML, native socket transcript, frozen candidate, and frozen PCAPs are unavailable in this checkout. The historical active.rules failure therefore remains un-attributed; this work does not claim to prove its original cause.

The existing WSL2 distro is Ubuntu 24.04.4, amd64, kernel `6.18.33.2-microsoft-standard-WSL2`, with 952 GiB free. Its installed image has `curl`, `gpg`, and `sha256sum`, but no `gcc` or `cargo`; no Suricata or suricatasc binary is installed. The sudo prompt was reopened for Owner authentication, but `sudo -n true` still reports `sudo: a password is required`. No packages were installed. Docker was not retried. Windows networking was not changed.

The official Suricata 8.0.3 source tarball and detached signature are in the disposable WSL path `/tmp/g5r4-suricata-8.0.3-native/source`. The signature verified as a good signature for OISF key fingerprint `B36F DAF2 607E 10E8 FFA8 9E5E 2BA9 C98C CDF1 E93A`. Source SHA256: `3d9a7b803b97c11e060f3349b179beaafd6f96b8c8a95085d9fdc08c822817d9`. No configure, build, installation, daemon start, or native socket command was run.

The expected candidate SHA256 `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49` was not found among the eight `.rules` files in the known worktrees. There are no `.pcap` or `.pcapng` files in those worktrees. Prior local investigation also recorded no match for the six frozen PCAP hashes among 1,177 scanned PCAP files. No native socket output exists.

## Ruleset loading

The isolated runtime enforces an empty 0/0/0 baseline, atomically writes the candidate, runs blocking `ruleset-reload-rules`, and checks exact loaded/failed/skipped counts. Failed count/schema checks retain the observed stats in diagnostics. Offline tests exercise candidate load and empty rollback with labeled synthetic responses. The native integration harness now records exact command stdout/stderr, exit status, raw response, parsed response, durations, daemon log hash, ten reload cycles, and both rollback stats verifications per timing sample. It refuses to reuse its evidence directory and uses only its supplied binary, isolated config/rules/socket/logs, and loopback.

The harness has not run because there is no native binary and WSL cannot install dependencies until sudo authentication succeeds. Exact candidate native load and the native socket contract are therefore BLOCKED. Synthetic tests are not native evidence.

## EVE observer freshness

`_pcap_probe_impl` reads the effective stats interval, chooses the latest complete valid pre-replay stats record, rejects stale/future/malformed samples, and waits only when it lacks a fresh baseline. A fresh successful post-replay stats sample is reused for the next probe. Counter monotonicity, the complete 15-second observation window, PCAP/EVE tuple correlation, and flow-ID correlation remain enforced. Offline regression cases cover stale/missing/future data, counter reset, first/subsequent active probes, and first/subsequent rollback probes.

`G5R4_OBSERVER_FIXED=TRUE` describes the offline-tested implementation; it is not live-runtime acceptance.

## Two-clock deadline repair

The signed Owner cap remains `max_activation_seconds=300`; the authorization schema is unchanged. The outer attempt deadline is mapped once from signed `expires_at` to monotonic time at attempt start. It bounds preflight, syntax validation, isolated startup, both phases of probes, cleanup commands/process waits, and result signing. ACL commands and process waits now use the remaining outer budget.

The candidate activation clock starts immediately before the candidate `ruleset-reload-rules` command and ends only after empty ruleset stats verify 0/0/0. It includes candidate reload, six active probes, mandatory rollback reload, and empty verification. Six post-rollback probes happen after that clock ends and remain bounded by the outer authorization expiry. If the active plan cannot fit with a measured rollback reserve, no new active probe starts; rollback is still attempted and an overrun cannot pass verification.

The runtime calibrates three native empty reload plus two stats-verification samples. Its rollback reserve is `max(5 seconds, 3 × maximum measured sample)`. The signed result distinguishes total monotonic attempt elapsed time from activation elapsed time; the verifier binds stated remaining authorization time to the signed expiry and enforces activation timestamp order and the 300-second limit.

Candidate reload and active ruleset verification admission each use the 75-second Suricata socket-command timeout ceiling, not an empty-ruleset timing sample. The actual candidate reload duration is inside the activation clock; native harness timing evidence is unavailable in this work.

## Runtime budget

Activation duration is `90 seconds of six active observations + initial baseline wait (0–15 seconds) + active replay packets/150 pps + candidate reload + active stats verification + empty rollback reload/stats`. A fresh prior stats record can eliminate the baseline wait. Runtime admission charges two socket-command timeout ceilings for candidate reload and active stats verification, and adds the measured rollback reserve. Exact frozen PCAP packet counts and native timings are unavailable, so `G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED`.

Total attempt duration includes up to 120 seconds for syntax validation, startup/privilege-drop/socket readiness, empty reload calibration, the activation phase (at most 300 seconds), six post-rollback observations (90 seconds), all twelve replay durations, cleanup, and signed result generation. The signed authorization validity interval is 15 minutes. Without packet counts and native phase timings, no expected or conservative successful-path total can be substantiated. No authorization or runtime attempt was created.

| Requested estimate | Formula / status |
|---|---|
| Minimum theoretical activation | `90s + P_active/150 + candidate reload minimum + active stats verification minimum + empty rollback reload/stats minimum`; baseline is 0–15 seconds and can be zero when a fresh sample is reusable. Inputs unavailable. |
| Expected activation | UNVERIFIED; packet counts and native timings unavailable. |
| Conservative activation admission | `255s + P_active/150 + rollback_reserve`, where 255 seconds includes 90 seconds observation, 15 seconds maximum initial baseline, and two 75-second command ceilings for candidate reload and active verification; `rollback_reserve=max(5s,3×maximum measured empty reload plus two stats checks)`. Packet count and native reserve are unavailable. |
| Activation safety margin | `45s − P_active/150 − rollback_reserve`; UNVERIFIED. |
| Complete attempt | Fixed observation subtotal is 180 seconds; include `P_all/150`, at most 120 seconds syntax validation, startup, calibration, reload, cleanup and signing. Expected and conservative successful-path values remain UNVERIFIED. |
| Failure timeout / outer margin | The signed expiry is 900 seconds from issuance; remaining margin is `900s − (120s + up to 15s initial baseline + 180s observations + P_all/150 + startup/calibration/reload/cleanup/signing)`, UNVERIFIED. Per-command cleanup and process waits are bounded by remaining monotonic authorization time. |

## Root-cause verdict and flags

```text
G5R4_RULESET_LOADING_FIXED=TRUE
G5R4_EXACT_CANDIDATE_NATIVE_LOAD=BLOCKED
G5R4_NATIVE_SOCKET_CONTRACT_PASS=BLOCKED
G5R4_OBSERVER_FIXED=TRUE
G5R4_ROLLBACK_TESTED=TRUE
G5R4_OFFLINE_TESTS_PASS=TRUE
G5R4_NATIVE_INTEGRATION_PASS=BLOCKED
G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

`G5R4_RULESET_LOADING_FIXED` and `G5R4_ROLLBACK_TESTED` describe the offline implementation contract only. The historical incident cause and native 8.0.3 behavior remain unverified. The exact blocker is the unauthenticated WSL sudo session plus missing compiler dependencies; no VM or production action was taken.

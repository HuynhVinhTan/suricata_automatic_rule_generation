# G5R4 runtime readiness

## Status

**Engineering changes and offline tests are complete. Native integration is blocked; runtime acceptance was not run.** No VM was connected, and no authorization or runtime attempt was created.

WSL identity: Ubuntu 24.04.4, amd64, kernel `6.18.33.2-microsoft-standard-WSL2`, 952 GiB free. Official Suricata 8.0.3 source and `.sig` were downloaded into `/tmp/g5r4-suricata-8.0.3-native/source`; GPG reported a good signature from OISF key fingerprint `B36F DAF2 607E 10E8 FFA8 9E5E 2BA9 C98C CDF1 E93A`. Source SHA256: `3d9a7b803b97c11e060f3349b179beaafd6f96b8c8a95085d9fdc08c822817d9`.

The distro lacks `gcc` and `cargo`. The visible sudo prompt was reopened, but `sudo -n true` still reports a password is required, so dependency installation and compilation did not occur. No Windows networking changes were made. Docker was not retried. No native Suricata or suricatasc binary ran and there is no raw native socket response.

## Two-clock readiness

- The signed outer attempt deadline is derived once from Owner `expires_at` and enforced with monotonic time through validation, startup, activation, rollback, post-rollback probes, ACL/process cleanup, and signed result generation.
- The fixed 300-second activation clock begins immediately before candidate `ruleset-reload-rules` and ends only after empty ruleset counts verify 0/0/0.
- Six active observations remain 15 seconds each. One fresh baseline can be reused; if unavailable, acquisition remains bounded at 15 seconds. Six post-rollback observations are outside the activation clock and remain inside outer expiry.
- Three native empty reload-plus-verification samples produce a reserve of `max(5 seconds, 3 × maximum sample)`. The runtime stops starting active probes when the remaining plan plus reserve no longer fits, then attempts rollback.
- Candidate reload and active stats verification are each conservatively charged the 75-second socket-command timeout ceiling. The empty reload samples determine rollback reserve only; they are not claimed as candidate-load timing measurements.
- The signed result verifier checks separate attempt/activation elapsed fields, the unchanged 300-second cap, activation timestamp ordering, and consistency between stated remaining time and signed expiry.

## 300-second budget

The activation duration is bounded by:

`90s active observation + 0–15s initial baseline + active PCAP packets/150 pps + candidate reload + empty rollback reload/stats`

The admission test additionally reserves the measured rollback allowance. Exact packet counts and native timing values are unavailable, so **`G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED`**. This is not a measured NO-GO or a feasibility claim.

| Budget item | Current estimate |
|---|---|
| Minimum theoretical activation | `90s + P_active/150 + T_candidate_reload,min + T_active_stats,min + T_empty_rollback,min`; baseline wait is zero if a fresh prior sample can be reused. `P_active` and native reload times are unavailable. |
| Expected activation | Unverified; no exact PCAP packet counts or native reload timing samples. |
| Conservative successful activation admission | `255s + P_active/150 + rollback_reserve`; 255s includes 90s observations, a 15s maximum one-time baseline wait, and two 75s command ceilings for candidate reload and active stats verification. `rollback_reserve=max(5s, 3 × maximum measured empty reload plus two stats checks)`. Inputs are unavailable. |
| Safety margin against 300 seconds | `45s − P_active/150 − rollback_reserve`; unverified because packet count and native rollback samples are unavailable. Runtime refuses to start an active probe when the remaining plan plus reserve no longer fits. |
| Minimum theoretical complete attempt | `180s observations + P_all/150 + syntax/startup/calibration/reload/cleanup/signing work`; fresh stats reuse avoids multiplying the 15-second baseline wait across probes. `P_all` is unavailable. |
| Expected / conservative successful complete attempt | Unverified. A component ceiling subtotal is `120s syntax + 15s initial baseline + 180s observation = 315s`, plus `P_all/150`, startup, calibration, reload, cleanup, and signing. This subtotal spans both activation and post-rollback probes; it is not an activation-window estimate. |
| Failure-path timeout budget | Signed authorization lifetime is 900 seconds from issuance; the outer monotonic deadline clamps subprocess work, ACL operations, shutdown waits, and result generation to remaining validity. Activation remains capped at 300 seconds. |
| Outer-expiry margin | `900s − (120s syntax + 15s initial baseline + 180s observations + P_all/150 + startup/calibration/reload/cleanup/signing)`. Unverified without the missing packet counts and native timings. |

The complete attempt also includes syntax validation (up to 120 seconds), isolated startup, privilege drop, socket readiness, empty reload calibration, six 15-second post-rollback observations, all twelve packet replays, ACL/process cleanup, and signed result generation. The Owner authorization validity interval is 15 minutes. Packet counts and native timing samples are unavailable, so minimum/expected/conservative successful-path duration and expiry margin cannot be stated as measured values. The hard outer deadline remains the signed expiry; there is no authorization extension.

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
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

The `TRUE` implementation flags refer to offline-tested code/contracts only. Neither native behavior nor runtime acceptance is established.

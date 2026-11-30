# G5R4 final engineering status

## Verdict

Frozen evidence integrity is established: the exact candidate JSON, replay attestation, rule bytes, six original PCAPs, model, and calibration match their pinned hashes. PCAP counts are **224, 48, 225, 48, 228, and 48** (821 total), estimating **10.947 seconds** for 12 replays at 150 pps.

The observer freshness, two-clock deadline, rollback reserve, cleanup bounds, and signed-result validation remain implemented and offline-tested. The 300-second activation cap and full 15-second observation window are unchanged. At this HEAD, the complete suite passed **763 tests, 51 skipped**; compileall and diff-check passed. All three current PR CI jobs passed.

Native integration is **BLOCKED**. WSL has no compiler/Cargo and lacks all 14 documented direct build packages in its installed set and package cache; there is no owner offline `.deb` directory. A visible WSL terminal is open, and `sudo -n true` still needs Owner authentication. Since dependencies are unavailable offline, no build was attempted. Docker engines are not running and there is no installed Suricata/suricatasc binary. No raw native socket output or native reload timing exists. The 300-second budget remains **UNVERIFIED** because rollback and startup/reload timing data is absent.

VM1, VM2, and VM3 identity checks used key-only SSH with strict host validation. VM1 was used read-only to recover exact pinned evidence; VM3 was used read-only to confirm model/calibration hashes. No VM was changed and no PCAP replay occurred. No authorization, nonce, or runtime attempt was created; Owner signing and deployment were not performed.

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

The `TRUE` implementation and rollback flags describe offline-tested behavior only. Exact candidate native acceptance and runtime acceptance have not been established. PR #5 remains OPEN/DRAFT and has not been merged.

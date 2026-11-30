# G5R4 final engineering status

## Verdict

The two-clock deadline repair, outer-expiry cleanup bounds, observer freshness policy, native test harness, and offline regression coverage are implemented. The signed 300-second cap and 15-second production observation window are unchanged.

The full offline suite passed: **763 passed, 51 skipped**. Focused deadline, lifecycle/reload/rollback, signed-result, observer, preflight, and ACL tests passed: **167 passed, 4 skipped**. Python compilation and `git diff --check` passed.

The official Suricata 8.0.3 source signature verified and source SHA256 was recorded. Native integration remains BLOCKED because WSL lacks `gcc` and `cargo`, and sudo authentication has not completed. No native binary, raw socket response, native timing sample, or exact candidate native-load evidence exists. The exact candidate file and frozen PCAPs were not present in the known worktrees. Activation feasibility is UNVERIFIED without packet counts and native timings.

No VM was contacted, no PCAP was replayed, no runtime attempt or authorization was created, no production file was changed, and Owner signing was not performed. Unrelated untracked work was preserved. PR #5 has not been merged.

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

The implementation and rollback `TRUE` flags are explicitly offline-only. The gate remains open for authenticated WSL dependency installation, native build/reload evidence, exact candidate/PCAP recovery, and exact-head PR CI verification.
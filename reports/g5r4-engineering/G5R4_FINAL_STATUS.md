# G5R4 final engineering status

## Verdict

The observer freshness policy and offline regression coverage are implemented. The complete offline suite and static checks pass. Native Suricata 8.0.3 integration is blocked by the local environment, and runtime acceptance was not run. The conservative successful-path budget exceeds 300 seconds before replay and other lifecycle work, so this work does not clear the runtime authorization gate. The cap remains unchanged.

## Required flags

```text
G5R4_RULESET_LOADING_FIXED=FALSE
G5R4_OBSERVER_FIXED=TRUE
G5R4_ROLLBACK_TESTED=TRUE
G5R4_OFFLINE_TESTS_PASS=TRUE
G5R4_NATIVE_INTEGRATION_PASS=BLOCKED
G5R4_300S_BUDGET_FEASIBLE=FALSE
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

`G5R4_RULESET_LOADING_FIXED=FALSE` means exact native 8.0.3 behavior and the historical root cause remain unverified, despite offline ruleset/diagnostics tests. `G5R4_OBSERVER_FIXED=TRUE` and `G5R4_ROLLBACK_TESTED=TRUE` describe offline implementation and tests only; they do not imply native acceptance.

## Evidence

- Focused tests: 180 passed, 4 skipped.
- Full offline suite: 742 passed, 51 skipped in 154.85 seconds.
- `compileall`: PASS.
- `git diff --check`: PASS.
- Native integration: BLOCKED. No `suricata`, `suricatasc`, or `tcpreplay` executable was available; WSL Ubuntu had no Suricata tools and Docker engine was unavailable. No software was installed.
- Native socket response: none; no native binary was executed.
- PCAPs: six frozen hashes were not found in the local project/worktree PCAP scan; exact packet counts and replay durations are unavailable.
- Conservative budget: at least 315 seconds before replay and lifecycle work (120-second syntax validation bound + 15-second baseline bound + 180-second required observation). Actual expected runtime is unverified; no new authorization or runtime attempt is cleared.
- No VM connection, old SSH authentication retry, authorization/nonce reuse, runtime attempt, VM replay, production deployment, or Owner signing occurred.
- PR #5 remains OPEN/DRAFT. No merge was performed.

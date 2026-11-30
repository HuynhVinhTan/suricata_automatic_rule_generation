# G5R4 root cause report

## Scope and evidence boundary

The requested historical files (`runtime-failure.json`, `runtime-diagnostics.jsonl`, `suricata.log`, historical effective `suricata.yaml`, active/candidate rules, and socket transcript) are not present in this checkout or the preserved `suricata-ai-g5-runtime-67a4edd.tar`. `reports/g5r4-observer-baseline.md` also records those runtime artifacts as unavailable. Therefore the historical zero-rule event cannot be attributed to a specific path, ACL, replacement, reload, or parser defect from primary evidence. The reported warning alone is insufficient: the runtime deliberately starts with a comment-only empty `active.rules`, so a zero-rules warning during that baseline is expected.

No native Suricata 8.0.3 binary or `suricatasc` executable is installed in this environment (`shutil.which` returned `None` for both). No VM/runtime operation was performed.

## Problem A — active ruleset verification

### Confirmed current code behavior

- `generate_effective_suricata_configuration` sets `default-rule-path` to the active rules directory and `rule-files` to exactly `active.rules`; `validate_isolated_configuration` resolves and checks that path.
- `_start` atomically writes the empty comment ruleset before starting Suricata and refuses readiness unless `ruleset-stats` reports zero loaded, failed, and skipped rules.
- `_activate_impl` verifies the staged candidate digest, replaces `active.rules`, requests `ruleset-reload-rules`, then requires one loaded rule and zero failures/skips. `_verify_active_impl` checks the active file digest and repeats runtime count verification before probes.
- The current adapter expects a `message` array containing `rules_loaded`, `rules_failed`, and `rules_skipped`. Tests in this change use clearly labeled synthetic JSON matching that expected shape; no captured native response was preserved to authenticate the exact 8.0.3 response structure.

### Confirmed defect and change

`_rules_loaded` previously returned only a boolean for a well-formed but unexpected count. For example, `rules_loaded: 0` when one candidate was expected discarded Suricata’s actual counts, leaving activation diagnostics with only a generic failure. The new regression test reproduced this omission. The method now records the expected count and observed stats response on count, failed/skipped, or schema mismatches, and rejects booleans/negative values as malformed counts.

This is a confirmed diagnostics defect, not proof of the historical G5R4 load failure’s cause. `G5R4_RULESET_LOADING_FIXED=FALSE` until the missing failure evidence is reconciled and a native 8.0.3 load/reload/rollback run succeeds.

## Problem B — EVE observer

### Historical claim

The supplied summary says flow events appeared at shutdown rather than during the observation period. Historical EVE/log artifacts are unavailable here, so that exact runtime sequence cannot be independently confirmed.

### Confirmed current defect and change

During code review, a newly appended EVE alert with no timestamp was silently ignored by the observer. A synthetic Normal-probe reproduction passed even though that record named candidate SID 9103005. The observer now requires a valid timezone-aware timestamp for every record in its alert/flow/stats-only EVE stream. The new regression proves an undated candidate alert cannot produce a Normal pass.

The existing code and regression suite also enforce fresh EVE offsets, PCAP tuple/flow-ID correlation, candidate-alert association, monotonic counter deltas, full 15-second observation windows, five-second TCP flow timeouts, and rejection of partial JSONL records. These are offline code-level results; no live probe was run.

## Deadline finding

The operator grants 300 seconds. Six active plus six rollback observations each run a full 15-second observation: **180 seconds**. If a fresh baseline waits for the next stats record at the configured 8-second cadence, an average wait estimate is about 4 seconds × 12 = **48 seconds**, bringing the estimate to **228 seconds before PCAP replay and all setup/cleanup**. Even using the cadence maximum gives 180 + 96 = **276 seconds before those costs**. Baseline acquisition can wait up to 15 seconds, giving a 360-second bound for baseline plus observations alone. Validation can take up to 120 seconds, startup identity/socket readiness up to 25 seconds, and reload commands up to 75 seconds; PCAP replay and cleanup add more. The global deadline therefore cannot guarantee completion, and worst-case completion is impossible under 300 seconds.

The 8-second cadence is in the tracked production YAML; the actual historical isolated effective configuration and replay durations were not preserved. The estimate is explicit about this assumption and is not a measured runtime result. Do not reduce the observation window or silently increase the authorization cap. A future design needs a separately approved, longer time budget or a deterministic cohort-batching design that retains per-case evidence and observation requirements.

## Root-cause verdict

| Finding | Verdict | Remaining uncertainty |
|---|---|---|
| Historical active.rules failure | Not confirmed | Exact historical config, bytes, ACLs, socket response, and logs unavailable |
| Current ruleset diagnostics | Confirmed defect, fixed | Requires native Suricata 8.0.3 integration to validate live behavior |
| Historical delayed-flow failure | Not independently confirmed | Historical EVE and timing records unavailable |
| Undated-alert false pass | Confirmed defect, fixed | Live EVE behavior remains untested |
| 300-second complete-cohort budget | Infeasible at worst case | Real replay timings and isolated stats cadence unavailable |

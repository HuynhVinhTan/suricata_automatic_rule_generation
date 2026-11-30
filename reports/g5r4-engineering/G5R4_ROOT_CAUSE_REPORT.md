# G5R4 root cause and deadline report

## Evidence boundary

The historical `runtime-failure.json`, `runtime-diagnostics.jsonl`, `suricata.log`, effective runtime YAML, native socket transcript, and original frozen candidate/PCAP files are unavailable in this checkout and the preserved archive. The prior baseline report records the same gap. The historical zero-rule event therefore cannot be attributed to a specific parser, ACL, replacement, reload, or configuration defect.

No native Suricata 8.0.3 process ran in this work. The host has no `suricata`, `suricatasc`, or `tcpreplay` executable. WSL lists Ubuntu-24.04 and docker-desktop, but no Suricata tools are installed in Ubuntu. Docker CLI is present, but its engine pipe is unavailable, so container/image inventory could not be read. No software was installed and Windows networking was not changed. There is consequently no raw native socket response to record; synthetic test fixtures are not native evidence.

## Ruleset loading

Code review confirmed the isolated runtime starts with a comment-only empty `active.rules`, checks for 0/0/0 ruleset counts, atomically writes the candidate bytes, issues `ruleset-reload-rules`, and checks exact loaded/failed/skipped counts. A previous diagnostics gap was fixed: `_rules_loaded` now records the expected count and observed response when counts/schema differ, and rejects booleans and negative counts. Offline tests exercise these paths with labeled synthetic responses only.

`G5R4_RULESET_LOADING_FIXED=FALSE` because the requested exact Suricata 8.0.3 native empty → candidate → empty sequence and historical evidence reconciliation remain unavailable. No claim of native load or rollback is made.

## EVE observer and freshness

The observer previously scanned EVE from byte zero and could select an old stats record. It now reads the interval from the effective isolated YAML, rejects invalid/missing intervals, rejects future timestamps, selects the latest complete valid pre-replay sample, and accepts it only when no older than two configured stats intervals. The generated isolated YAML makes Suricata 8.0.3's documented 8-second default explicit when the template does not set an interval; an explicit template interval is preserved. The two-interval freshness limit permits one missed stats tick.

When a probe succeeds, its latest successful post-replay stats timestamp, counters, and EVE byte offset become the next probe baseline if still fresh. A stale cached sample is retained as the monotonic comparison point while the observer waits for a fresh record. Missing or stale samples wait only within the existing 15-second baseline bound. The complete 15-second observation window, counter monotonicity, PCAP/EVE tuple and flow-ID correlation, and candidate alert checks remain enforced. Regression tests cover fresh, stale, missing, future, counter reset, first and subsequent probes, and first/subsequent rollback probes.

`G5R4_OBSERVER_FIXED=TRUE` describes the tested offline contract. It does not claim live acceptance.

## 300-second budget

There are six active and six rollback probes. The required observation time is fixed at **12 × 15 = 180 seconds**. The six frozen PCAPs were unavailable: 1,177 local `.pcap`/`.pcapng` files were SHA256-scanned across the known project/worktree roots, with no match for the six frozen hashes. Let `P` be the sum of packet counts in the six frozen PCAPs. At 150 packets/second, all 12 replays take an estimated **2P/150 seconds**. Packet counts and measured replay durations are therefore unknown.

One initial baseline acquisition is needed. Subsequent probes can reuse a fresh successful post-replay stats record; a 15-second wait is not charged to every probe. The initial freshness wait is bounded at 15 seconds. The isolated stats interval is explicitly 8 seconds by default, and sample freshness is limited to 16 seconds. A fresh pre-replay sample may already exist by the time probes begin, but no live timing was measured.

| Budget component | Available bound or estimate |
|---|---:|
| Minimum theoretical, before lifecycle overhead | `180 + 2P/150` seconds; true minimum is higher by startup/validation/reload/shutdown/ACL work |
| Expected duration | Unverified; frozen PCAP packet counts and native phase timings are unavailable |
| Conservative successful-path subtotal using configured maxima | 120s syntax validation + 15s initial baseline wait + 180s observation = **315s**, before replay, Suricata startup, privilege drop, socket readiness, candidate/rollback reload, shutdown, and ACL cleanup |
| Replay estimate at 150 pps | `2P/150` seconds for all 12 runs; `P` unavailable |
| Failure-path timeout | 300s lifecycle deadline, plus cleanup: up to 20s child wait/termination and ACL rollback/verification at up to 60s per changed ACL entry; the ACL item count depends on runtime outputs/references |
| Margin against 300s under conservative successful-path bounds | **At least −15s**, before all uncounted lifecycle work; replay further reduces margin |

The lifecycle deadline clamps subprocess/replay work, but ACL rollback/verification has per-command 30-second timeouts and is not clamped to the lifecycle deadline. A successful 300-second run is therefore not conservatively budgetable. **Do not authorize or start an acceptance attempt under this budget.** The cap remains unchanged. Since packet counts and native timing are missing, this is a conservative no-go, not a claim about measured typical duration.

## Root-cause verdict

| Finding | Verdict | Evidence still needed |
|---|---|---|
| Historical active.rules failure | Unconfirmed | Historical config/rules/ACLs/logs/socket response |
| Current ruleset diagnostics gap | Fixed offline | Native 8.0.3 response and reload sequence |
| Historical delayed-flow sequence | Unconfirmed | Historical EVE and timing records |
| Stale EVE baseline risk | Fixed offline | Native 8.0.3 runtime observation |
| 300-second conservative budget | Infeasible | A newly approved larger cap or redesign retaining every required observation; frozen PCAP counts and measured phase times are also needed |

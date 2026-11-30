# G5R4 runtime readiness

## Status

**BLOCKED — no native integration or runtime acceptance was performed.** The host is Windows and neither `suricata` nor `suricatasc` is installed. The historical failure report, diagnostics, EVE, Suricata log, active/candidate rules, and actual runtime socket response were not preserved in this checkout/archive. VM access is explicitly out of scope for this engineering phase.

No VM connection, deployment, startup smoke, PCAP replay, authorization, activation, or rollback was attempted. The terminal G5R4 namespace, authorization, and nonce were not reused.

## Proposed separate acceptance plan

- Fresh attempt ID proposal: `g5r5-20261130-codex-0c77477-01`.
- This is a plan identifier only; its namespace was not created.
- Use a new isolated root and newly signed Owner authorization tied to the exact candidate, replay attestation, host, loopback interface, source hashes, and approved deadline. Do not reuse the G5R4 authorization or nonce.
- Before execution, reconcile the original `runtime-failure.json`, `runtime-diagnostics.jsonl`, `suricata.log`, effective YAML, active/candidate rules, reload output and stats response. Keep copies immutable and hash them.
- Run the native Suricata 8.0.3 active.rules empty-start, candidate reload, exact-count verification and rollback harness in a disposable isolated Linux environment first. Capture `suricata -V`, effective config digest/path resolution, file hash/owner/mode/ACL, socket command JSON and runtime counts.
- Resolve the 300-second budget before signing authorization. Six active and six rollback 15-second observation windows consume 180 seconds alone; stats wait, replay, startup, validation, reload and cleanup leave no worst-case margin. Preserve each 15-second observation. Obtain a separately approved longer cap or implement and test cohort batching; do not alter the 300-second cap silently.
- After native integration and deadline approval, request fresh explicit Owner authorization. This report does not authorize execution.

## Frozen inputs

No frozen candidate, candidate ID, candidate rule bytes, replay attestation, six PCAP hashes, model, calibration, threshold, production YAML/rules or public-key pins were changed by this code-only work.

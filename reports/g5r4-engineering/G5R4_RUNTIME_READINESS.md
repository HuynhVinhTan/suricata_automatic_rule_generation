# G5R4 runtime readiness

## Status

**BLOCKED — native integration and runtime acceptance were not run.** The host has no installed `suricata`, `suricatasc`, or `tcpreplay` binaries. WSL Ubuntu-24.04 exists but has no Suricata executables; Docker CLI cannot reach its engine (`//./pipe/docker_engine` is unavailable). No existing Linux container/image inventory was accessible. No software was installed, Windows networking was not changed, and there was no VM connection, authentication attempt, runtime attempt, or PCAP replay.

No native socket response exists to record. The historical runtime failure artifacts and exact frozen candidate and PCAP bytes are also unavailable. The six PCAP hashes did not match any of 1,177 local PCAP/PCAPNG files scanned across the known project and worktree roots.

## Observer readiness

The generated isolated configuration explicitly sets `stats.interval: 8` seconds when the template omits it, matching the documented Suricata 8.0.3 default. A supplied interval is preserved. `_pcap_probe_impl` reads this effective interval and limits stats freshness to two intervals. It chooses the latest complete valid pre-replay record, rejects stale/future/malformed samples, waits up to the existing 15-second baseline bound only when needed, and reuses a successful post-replay stats sample for the next probe while fresh. Counter monotonicity, the full 15-second window, and tuple/flow-ID correlation remain required.

Offline regression tests pass; native behavior remains unverified.

## 300-second readiness gate

Twelve full observation windows require 180 seconds. The exact replay estimate is unavailable because the six frozen PCAPs are not present; at 150 pps it is `2P/150` seconds for `P` packets across the six files, replayed twice. Fresh prior/post-probe stats can be reused, so do not multiply a 15-second baseline wait by twelve.

The configured conservative successful-path subtotal already exceeds the cap: syntax validation up to 120 seconds, initial baseline wait up to 15 seconds, and 180 seconds of required observation total 315 seconds before replay or any startup, privilege drop, socket readiness, reload, shutdown, or ACL work. The expected duration is unverified without exact PCAPs and native timing. ACL cleanup/verification has 30-second per-command timeouts outside the lifecycle deadline, so cleanup can overrun the nominal 300 seconds. **No new Owner authorization or runtime attempt should proceed under this budget.** The authorization cap has not been changed.

## Next prerequisites

1. Restore immutable historical failure artifacts and the exact frozen candidate and six PCAP files.
2. Provide an already-installed disposable Linux environment with exact Suricata 8.0.3, `suricatasc`, and `tcpreplay`, or arrange that environment without changing Windows networking.
3. Run and capture the isolated native empty/candidate/empty reload sequence, including raw sanitized socket responses and exact file hashes.
4. Resolve the 300-second budget using actual packet counts and measured timings while retaining all twelve 15-second observations; do not change the cap in code.
5. Only after these gates, obtain a newly signed Owner authorization for a separate attempt. This report does not authorize execution.

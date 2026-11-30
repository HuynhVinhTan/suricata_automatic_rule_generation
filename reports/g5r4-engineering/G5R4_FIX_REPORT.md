# G5R4 fix report

## Implemented

- Kept the signed Owner `max_activation_seconds` at 300 and introduced a distinct monotonic outer deadline mapped from signed authorization expiry.
- Started the activation clock immediately before candidate reload and ended it after native empty-ruleset verification; post-rollback probes remain outside activation time but within authorization expiry.
- Added three-sample empty rollback reload plus two-stats calibration, a 3× maximum reserve with a 5-second floor, and per-probe checks that preserve enough time for mandatory rollback.
- Bound ACL commands and child-process shutdown waits by the remaining outer deadline. Expiry or cleanup failure cannot yield an accepted result.
- Updated the signed runtime result schema and verifier to distinguish attempt and activation elapsed time, enforce the 300-second cap, validate activation timestamp order, and tie reported authorization time to signed expiry.
- Added a disposable WSL-native Suricata 8.0.3 harness. It validates exact version/build identity, uses isolated loopback configuration and ten reload cycles, records raw native command output and timing, and labels synthetic fallback separately from exact candidate loading.
- Kept observer freshness checks and the complete observation/correlation requirements intact.

## Verification

The full offline suite passed: **763 passed, 51 skipped**. The focused deadline, activation/reload/rollback, signed-result, observer, preflight, and privilege-separation set passed **167 passed, 4 skipped**. `compileall` and `git diff --check` passed. Reports were refreshed after the final implementation and test run.

The full suite exposed a 30 ms test-only observation timeout that made a delayed-alert test timing-sensitive. That test now uses 200 ms; the production observation window remains 15 seconds.

## Native evidence and limits

The official source archive signature verified against the OISF release key fingerprint `B36F DAF2 607E 10E8 FFA8 9E5E 2BA9 C98C CDF1 E93A`. Archive SHA256 is `3d9a7b803b97c11e060f3349b179beaafd6f96b8c8a95085d9fdc08c822817d9`.

The native build and socket sequence did not run. WSL has no `gcc` or `cargo`; `sudo -n true` still requires interactive authentication. The expected exact candidate bytes are unavailable. No actual stdout/stderr/socket response is claimed, and no native parser fixture was fabricated. The native harness syntax and --help path passed; its Suricata execution path remains unexecuted.

No VM was contacted, no PCAP was replayed, and no Owner authorization, nonce, runtime attempt, production rules, or production configuration was used or changed.
# G5R4 root cause and native integration report

## Root cause finding

The historical failed attempt's `runtime-failure.json`, `runtime-diagnostics.jsonl`, effective isolated runtime YAML, and native socket transcript were not recovered. The original production `active.rules` failure remains unattributed. Recovering and hash-verifying the exact frozen candidate and replay evidence does not prove the historical failure cause.

## Current source and evidence

- Starting HEAD for this gate: `38efd55528a1e2edee365db624d4bb7b75b91f72`; PR #5 remains OPEN/DRAFT.
- Exact candidate JSON SHA256: `5a2c3e2b6c65eb056b08d047a897690eaef252c4715f5f94952c630a7eac8161`.
- Replay attestation SHA256: `73a81eb8ef2c99a324ce1f720125d8b1f12eef50c0cd6b390efc5defc78f4989`.
- Candidate rule SHA256, SID 9103005: `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49`.
- The six private frozen PCAPs total 821 packets (224, 48, 225, 48, 228, 48). At 150 packets/second, 12 active and rollback replays are estimated at 10.947 seconds. They were not replayed or added to Git.
- The recovered private evidence remains outside Git in `%TEMP%\\g5r4-frozen-evidence-audit`.

## VM1 read-only native preflight

- Host identity: `tanhv`, Ubuntu, `ens33` at `192.168.10.10/24`; SSH used the verified `suricata-vm1` alias and key-only authentication.
- `/usr/bin/suricata`: Suricata `8.0.3 RELEASE`; SHA256 `6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27`.
- Build reports AF_PACKET and UNIX socket support enabled. This is the installed VM binary identity; no WSL source provenance is claimed.
- `/usr/bin/suricatasc`: SHA256 `1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123`.
- Python 3.14.4 and PyYAML are installed; pytest and `netids` are absent. The revised harness uses only Python's standard library.
- `/usr/sbin/ip`, `unshare`, `nsenter`, and `lsns` are present (iproute2 6.19.0, util-linux 2.41.3). `/tmp` is tmpfs with about 1.3 GiB free.
- Production YAML SHA256 `6224bc7d0bc04d97c4282f54a71e0736341341aa82c530fe22aed3da28814d72` and rules SHA256 `30d7a02cd85f7f7544231a91008a20dedbb15ff0e11ca388ac07aa8d564bf36b` match the runner's pinned baseline.
- `suricata.service=active`, `suricata-ai-send.timer=active`, `suricata-ai-send.service=inactive`; the existing production daemon is PID 1587. No named network namespaces or G5R4 temporary directories were present at preflight.
- The timer schedule is checked again before a future test; the runner refuses to start inside the test-plus-teardown exclusion window. It will not disable the timer.
- No package installation, production change, namespace creation, temporary Suricata process, socket query, PCAP replay, authorization, or runtime attempt occurred. The approval gate remains unmet.

## Native harness review

`scripts/test_native_suricata803_ruleset_reload.py` is a disposable, explicitly approved-scope runner. Before any namespace mutation it requires noninteractive sudo, matching production hashes/service states, a safe timer window, and a clean process/namespace inventory. It creates a fresh `/tmp/g5r4-native-integration-*` directory and one generated network namespace with only loopback and no routes. It keeps config, rule, Unix socket, PID, and logs under that directory, and checks the exact Suricata process PID, executable, argv, and namespace.

The harness now pins the read-only preflighted `/usr/bin/suricata` and `/usr/bin/suricatasc` SHA256 identities. It requires an explicit Owner-approved scope; exact-candidate mode additionally requires approval naming the exact rule SHA256. Synthetic-only approval cannot test or claim the exact candidate. Commands and total sequence are bounded; cleanup and production-state checks are recorded. No real socket output or native timing exists because the Owner has not approved this run.

## Offline observer and deadline implementation

The observer reads the effective stats interval, applies the freshness limit, rejects stale/future stats and counter regression, reuses a fresh successful prior-probe baseline, and waits only when a valid fresh baseline is unavailable. It preserves the full 15-second observation window and PCAP/EVE tuple plus flow-ID correlation. Active and rollback probes remain bounded by the existing 300-second activation cap and outer signed authorization expiry.

## Required flags at this gate

```text
G5R4_RULESET_LOADING_FIXED=TRUE
G5R4_EXACT_CANDIDATE_NATIVE_LOAD=BLOCKED
G5R4_NATIVE_SOCKET_CONTRACT_PASS=BLOCKED
G5R4_OBSERVER_FIXED=TRUE
G5R4_ROLLBACK_TESTED=TRUE
G5R4_NATIVE_ROLLBACK_PASS=BLOCKED
G5R4_OFFLINE_TESTS_PASS=TRUE
G5R4_NATIVE_INTEGRATION_PASS=BLOCKED
G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED
G5R4_300S_BUDGET_FEASIBLE=UNVERIFIED
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

Offline flags refer only to code and regression contracts. Native socket behavior, exact candidate native loading, native rollback, measured end-to-end activation feasibility, and runtime acceptance remain unestablished. Do not create a new authorization or signed runtime attempt.

Current offline verification: focused VM1 isolation regressions **17 passed**; full suite **780 passed, 51 skipped**; compileall and `git diff --check` passed.

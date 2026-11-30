# G5R4 fix report

## Implemented and inspected

- Kept the signed `max_activation_seconds` cap at 300 seconds and mapped signed authorization expiry once to an independent monotonic outer deadline.
- Started the activation clock before candidate reload and ended it only after verified empty ruleset stats. Six active probes, mandatory rollback, and rollback verification remain inside that clock; six post-rollback probes remain inside the outer authorization expiry.
- Added three-sample native empty reload/stat verification calibration and a rollback reserve of `max(5 seconds, 3 × maximum measured sample)`. The runtime stops admission of active probes when the remaining activation plan and reserve no longer fit.
- Bounded ACL commands, subprocesses, process shutdown waits, and signed result work by the remaining outer deadline.
- Updated signed runtime result validation for separate attempt/activation elapsed values, activation timestamp order, the unchanged 300-second cap, and remaining authorization time tied to signed expiry.
- Added a disposable Suricata 8.0.3 native ruleset reload harness that records actual socket output and timings when run. It has not been executed; no synthetic fixture is reported as native output.
- Enforced EVE timestamp validation and stats freshness using the effective configured interval, with fresh previous-probe baseline reuse, monotonic counters, a complete 15-second observation window, and PCAP/EVE tuple and flow-ID correlation.

## Verification at this HEAD

- `PYTHONPATH=src python -m pytest -q`: **763 passed, 51 skipped**.
- `python -m compileall -q backend src scripts tests`: **PASS**.
- `git diff --check`: **PASS** before this report refresh.
- Exact-head GitHub CI: `capture-boundary`, `dataset-and-lifecycle`, and `unit-handoff` **PASS**.

The production observation window remains 15 seconds. Offline flags describe implementation contracts only.

## Recovered frozen evidence

The candidate JSON SHA256 is `5a2c3e2b6c65eb056b08d047a897690eaef252c4715f5f94952c630a7eac8161`; it identifies SID `9103005` and candidate ID `bfd6891a14dd3e648737e0a43d20f602d160085cefc92aa5f7fcfa8d32e0f1f6`. The replay attestation SHA256 is `73a81eb8ef2c99a324ce1f720125d8b1f12eef50c0cd6b390efc5defc78f4989`. Exact rule bytes SHA256 is `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49`. Six original manifest PCAP hashes and counts are recorded in `G5R4_RUNTIME_READINESS.md`. All were recovered from VM1 and matched; they were not replayed.

## Native and runtime limits

WSL has no compiler, Rust/Cargo, or documented Suricata build dependencies in its installed packages or apt archive cache. The optional offline `.deb` directory is not configured. `sudo -n true` requires Owner authentication; the visible WSL session was opened. No package installation, source build, Suricata execution, or socket command was attempted because the required offline packages are unavailable. Docker Desktop's Linux engine is not running, and no installed native Suricata/suricatasc binary is available.

No VM configuration or rules were modified. No production state was inspected or changed for runtime. No Owner authorization, nonce, or attempt was created. No signing, activation, or deployment occurred. The historical runtime failure remains unattributed pending its original failure diagnostics.

## VM1 native gate update

The new gate uses the existing VM1 installation instead of continuing the blocked WSL build. Read-only preflight verified `/usr/bin/suricata` 8.0.3 RELEASE (SHA256 `6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27`) and `/usr/bin/suricatasc` (SHA256 `1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123`), plus AF_PACKET/UNIX socket support, namespace tools, production hashes, and service/timer state. No WSL package search or installation continued.

The revised harness is standard-library-only, pins those executable paths and hashes, requires explicit Owner approval, and refuses to test an exact candidate unless approval names SHA256 `171c1405ad7019feebf588039a1479ceb70a3596b607e1ff122bb87667babb49`. It requires a fresh `/tmp` directory and creates a private namespace with only loopback and no routes. It validates and records production state around the test and refuses a timer overlap. Owner approved the exact candidate test; the attempt created and removed the isolated namespace but stopped before Suricata startup because the nested sudo child failed with `sudo: interactive authentication is required`. The reason was `start_new_session=True` on the child harness process. This is now changed to a separate process group that retains the caller's session, with focused regression coverage. The correction has not been re-run natively; socket contract, exact candidate load, rollback, and timing remain BLOCKED/UNVERIFIED, and runtime acceptance is NOT_RUN.

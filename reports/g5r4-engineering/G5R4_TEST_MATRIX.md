# G5R4 test matrix

## Executed verification

| Area | Command | Result |
|---|---|---:|
| Focused activation, reload/rollback, preflight, result-signature, observer, privilege/ACL tests | `PYTHONPATH=src python -m pytest -q tests/test_g5_activation_deadlines.py tests/test_g5r4_active_ruleset_regression.py tests/test_isolated_runtime_preflight.py tests/test_g5_frozen_candidate_bridge.py tests/test_g5_probe_observer_hardening.py tests/test_g5_privilege_separation.py` | **167 passed, 4 skipped** |
| Complete offline suite | `PYTHONPATH=src python -m pytest -q` | **763 passed, 51 skipped** |
| Python syntax compilation | `python -m compileall -q backend src scripts tests` | **PASS** |
| Whitespace validation | `git diff --check` | **PASS** |
| Operator and native harness CLI help | `python scripts/operate_frozen_rst_once.py --help`; `python scripts/test_native_suricata803_ruleset_reload.py --help` | **PASS**; help only, no runtime action |
| Official 8.0.3 source signature | OISF detached signature checked with isolated GPG home and pinned full fingerprint | **PASS**; source provenance only |
| Standalone JSON/YAML fixtures under `tests/` | `rg --files tests` filtered for `.json`, `.yaml`, `.yml` | **None present**; test-generated/synthetic structures are covered by pytest |

## Deadline and observer cases

| Case | Result |
|---|---|
| 120-second syntax validation does not start activation clock | PASS offline |
| Candidate reload starts activation clock | PASS offline |
| Active probes consume monotonic activation time | PASS offline |
| Mandatory rollback and empty stats end activation clock | PASS offline |
| Post-rollback probes run after activation clock ends | PASS offline |
| Authorization expiry maps once to outer monotonic deadline; expired auth rejected | PASS offline |
| Wall-clock change does not extend activation deadline | PASS offline |
| Probe admission preserves measured rollback reserve | PASS offline |
| Activation overrun records failure; no signed PASS | PASS offline |
| ACL subprocess and process-shutdown waits are bounded by outer deadline | PASS offline |
| EVE fresh/stale/missing/future sample, counter reset, first/subsequent probe baselines | PASS offline |
| Full 15-second production window and tuple/flow-ID correlation | PASS offline contract tests; native runtime not run |

## Ruleset/native cases

| Case | Result |
|---|---|
| Empty baseline, exact candidate count, reload failure evidence, rollback stats contract | PASS using synthetic socket fixtures only |
| Native actual Suricata 8.0.3 empty → candidate → empty reload | BLOCKED; no native binary built or executed |
| Native `suricatasc` raw output/parser fixture | BLOCKED; no actual CLI output captured; no fixture fabricated |
| Exact candidate SHA256 and SID 9103005 native load | BLOCKED; exact bytes unavailable |
| Native rollback timing samples and socket/process cleanup evidence | BLOCKED; native daemon not started |
| Twelve frozen PCAP packet counts/replay durations | UNAVAILABLE; no frozen PCAPs in known worktrees |
| Runtime acceptance / VM activity | NOT RUN by instruction |

The source tarball signature verification is a source provenance check, not native integration. Synthetic and offline results are not represented as native evidence.

# G5R4 test matrix

## Executed suites

| Area | Test command / files | Result |
|---|---|---|
| Active ruleset/socket regression | `tests/test_g5r4_active_ruleset_regression.py` | Included in final focused and full runs; synthetic socket fixtures |
| Isolated runtime and startup readiness | `tests/test_isolated_runtime_preflight.py`, `tests/test_g5_native_readiness.py` | PASS |
| Frozen candidate bridge and evidence | `tests/test_g5_frozen_candidate_bridge.py`, `tests/test_rst_evidence.py` | PASS |
| Privilege separation and ACLs | `tests/test_g5_privilege_separation.py` | PASS; POSIX `/proc` case skipped on Windows |
| EVE observer | `tests/test_g5_probe_observer_hardening.py` | 12 passed in focused run |
| Lifecycle and rollback | `tests/test_rule_lifecycle.py`, `tests/test_rule_lifecycle_integration.py` | PASS |
| All focused areas above | `PYTHONPATH=src python -m pytest -q` with the nine focused files | **174 passed, 4 skipped** |
| Full offline suite | `PYTHONPATH=src python -m pytest -q` | **736 passed, 51 skipped in 171.10 seconds** |
| Syntax compilation | `python -m compileall -q backend src scripts tests` | PASS |
| Whitespace | `git diff --check` | PASS |
| YAML/JSON used by the run | Python `yaml.safe_load` across tracked configs/infrastructure YAML; JSON parse of both final-closeout manifests | PASS |

## Active ruleset cases

| Case | Expected behavior | Result |
|---|---|---|
| Empty ruleset baseline | 0 loaded, failed, skipped | PASS in synthetic Suricata 8.0.3-shaped response fixture |
| Candidate installation | Exact file digest and 1/0/0 counts | PASS in synthetic socket harness |
| Reload failure | Reject activation and preserve failure diagnostic | PASS; rollback then verifies empty ruleset in harness |
| Rollback | Empty file and 0/0/0 runtime count | PASS in synthetic harness and lifecycle tests |
| Malformed socket JSON | Raise and fail closed | PASS |
| Permission-denied socket command | Raise and retain explicit diagnostic | PASS |
| Wrong count (zero or multiple) | Refuse exact-one activation | PASS |
| Native 8.0.3 daemon/socket integration | Exercise actual binary, filesystem ownership, ACL, service identity and reload | BLOCKED: no `suricata` or `suricatasc` binary in this Windows environment |

## Observer and lifecycle cases

Fresh offsets, stale timestamps, delayed records, alert/flow tuple and flow-ID correlation, partial JSONL, counter resets, missing flow proof, probe-specific alerts, mandatory rollback after failed verification, empty post-rollback state, child cleanup, ACL transaction rollback, path confinement, socket length and production snapshot checks are covered by the focused suites. Offline fakes do not substitute for native runtime evidence.

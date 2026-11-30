# G5R4 test matrix

## Executed verification

| Area | Command/files | Result |
|---|---|---:|
| Focused lifecycle, ruleset, native-readiness, evidence, ACL, and observer regression set | `PYTHONPATH=src python -m pytest -q` over the nine G5R4-focused test files | **180 passed, 4 skipped** |
| Complete offline suite | `PYTHONPATH=src python -m pytest -q` | **742 passed, 51 skipped in 154.85 seconds** |
| Python syntax compilation | `python -m compileall -q backend src scripts tests` | PASS |
| Whitespace validation | `git diff --check` | PASS |

## Observer cases

| Case | Expected behavior | Result |
|---|---|---|
| Effective stats interval | Generated isolated YAML writes Suricata 8.0.3's 8-second default; runtime reads effective YAML | PASS offline |
| Fresh prior stats | Latest complete valid pre-replay record within 2 intervals is used | PASS |
| Stale prior stats | Wait for a fresh record within the existing 15-second baseline bound | PASS |
| Missing pre-replay stats | Fail closed after bounded wait | PASS |
| Future timestamp | Reject pre-replay and observation records | PASS |
| Counter reset | Reject regressing stats counters | PASS |
| First probe | Acquire a valid baseline and keep full 15-second observation | PASS offline |
| Subsequent probe | Reuse the latest successful post-replay stats sample when fresh | PASS |
| First rollback probe | Reuse fresh successful active-probe baseline if within freshness window | PASS |
| Subsequent rollback probes | Reuse the latest successful rollback-probe stats sample | PASS |
| PCAP/EVE correlation | Preserve complete tuple and flow-ID correlation | PASS offline |

## Ruleset and native integration

| Case | Result |
|---|---|
| Empty baseline 0/0/0, exact candidate 1/0/0, then empty rollback 0/0/0 | PASS with synthetic socket fixtures only |
| Wrong counts, malformed response, reload failure diagnostics | PASS offline |
| Native Suricata 8.0.3 empty → candidate → empty reload | **BLOCKED**: no installed Suricata/suricatasc; Docker engine unavailable; no captured native response |
| Full active and rollback PCAP replay cohort | **NOT RUN**: no VM/runtime activity and frozen PCAP files unavailable |

The native integration status does not derive from the synthetic fixtures. No native output is claimed.

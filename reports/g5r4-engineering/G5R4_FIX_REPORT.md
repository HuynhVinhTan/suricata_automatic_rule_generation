# G5R4 fix report

## Changes

1. `src/netids/isolated_suricata_runtime.py`: `_rules_loaded` validates each count as a nonnegative integer and records `expected_rules_loaded` plus the observed `ruleset-stats` message when verification fails. It still fails closed.
2. `src/netids/isolated_suricata_runtime.py`: `_pcap_probe_impl` now rejects EVE records without a valid timestamp instead of silently ignoring an undatable alert/flow event.
3. `tests/test_g5r4_active_ruleset_regression.py`: added synthetic Suricata socket-protocol tests for empty baseline, exact candidate installation, exact count, reload failure, diagnostic preservation, empty rollback, malformed response, permission errors, and wrong counts. These fixtures are hand-authored and are not claimed to be captured native responses.
4. `tests/test_g5_probe_observer_hardening.py`: added a reproduction for an undated candidate alert on a Normal probe.
5. `tests/test_isolated_runtime_preflight.py`: updated the isolated `_rules_loaded` unit fixture to accept the new diagnostic side effect.

## Reproduced defects and proof

- Before the ruleset diagnostic change, the new test failed because no diagnostic retained the observed `rules_loaded: 0` response when one was expected. After the change, the regression suite passes.
- Before the observer change, the new Normal-probe regression returned `True` with an undated candidate alert in EVE. After timestamp validation, it fails closed with `EVE timestamp is missing`.
- The synthetic load-path test exercises the real activation, verification, rollback, and post-rollback methods, with only the Suricata process/socket boundary replaced by a labeled JSON fixture. It confirms exact candidate file SHA256, one loaded rule, zero failed/skipped rules, and zero loaded rules after rollback.

## Scope protections

No frozen candidate bytes, candidate ID, replay attestation, PCAP, model, calibration, threshold, public-key pin, production YAML, or production rules were modified. No owner authorization, nonce, attempt namespace, VM, Suricata production service, PCAP replay, activation, or rollback operation was used. No private data was added to the patch.

## Limits

The historical runtime failure evidence is absent and a native Suricata 8.0.3 binary is unavailable locally. These fixes improve a confirmed diagnostics gap and a reproducible observer false-pass path; they do not prove that the historical active.rules failure has been corrected or that runtime acceptance passes.

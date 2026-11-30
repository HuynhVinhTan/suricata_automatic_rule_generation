# G5R4 failure regression tests

The native historical artifacts were unavailable, so these tests guard reproducible current-code failure modes using clearly labeled synthetic Suricata socket responses. They are not captured native Suricata output.

## Ruleset failure guards

`tests/test_g5r4_active_ruleset_regression.py` exercises the production runtime methods against a deterministic `suricatasc` JSON fixture and temporary rules files:

- Empty startup ruleset returns exactly 0 loaded, 0 failed, 0 skipped.
- Candidate rules are written with the exact expected SHA256; reload stats report exactly one loaded rule and no failed/skipped rules.
- Reload failure returns activation failure and retains the synthetic failure detail; rollback reloads the empty ruleset and verifies 0/0/0.
- Malformed JSON and permission-denied command results raise instead of returning a false success.
- Missing stats fields, zero/multiple rules, negative/non-integer/boolean counters, and non-array response shapes are rejected.
- A count mismatch diagnostic preserves the expected count and observed response.

## Observer failure guard

`tests/test_g5_probe_observer_hardening.py::test_alert_without_timestamp_cannot_be_silently_ignored_on_normal_probe` reproduces a Normal-probe false pass when an undated candidate alert is appended alongside otherwise sufficient flow/counter evidence. It now fails closed with `EVE timestamp is missing`.

## Run

```powershell
$env:PYTHONPATH='src'
python -m pytest -q tests/test_g5r4_active_ruleset_regression.py tests/test_g5_probe_observer_hardening.py
```

Final focused result: **174 passed, 4 skipped** across the full required focused file set. The final full offline result is recorded in `G5R4_TEST_MATRIX.md`. Native daemon/socket integration remains blocked because the binaries are unavailable.

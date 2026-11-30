# G5R4 test and evidence matrix

## Verification performed at HEAD `29233144696f388a9daa662fb8c2474fda0ad25b`

| Area | Command / evidence | Result |
|---|---|---:|
| Complete offline test suite | `PYTHONPATH=src python -m pytest -q` | **763 passed, 51 skipped** |
| Python compilation | `python -m compileall -q backend src scripts tests` | **PASS** |
| Whitespace validation | `git diff --check` | **PASS** before report updates |
| Tracked JSON/YAML parsing | Python `json.loads` / `yaml.safe_load` over tracked `.json`, `.yaml`, `.yml` files | **40/41 valid**; `artifacts/feature_schema.json` is a pre-existing zero-byte file and is not valid JSON |
| Exact-head PR CI | `gh pr checks 5` | **3 PASS**: capture-boundary, dataset-and-lifecycle, unit-handoff |
| VM identity checks | Strict-host-key, batch, public-key-only SSH to configured aliases | **PASS** for VM1, VM2, VM3 |
| Candidate / attestation / rule hashes | Recovered exact files from VM1 and computed SHA256 locally | **PASS** all pinned hashes |
| PCAP hashes / packet counts | Recovered six exact manifest PCAPs and parsed classic PCAP record counts locally | **PASS** hashes; 224, 48, 225, 48, 228, 48 packets |
| Model and calibration | Read-only VM3 SHA256 scan against attested hashes | **PASS** both hashes matched |
| Source provenance | Previously verified OISF signature and archive SHA256 | **PASS** provenance only |
| Offline dependency availability | Installed packages, apt archive cache, optional offline directory | **BLOCKED** all 14 direct build packages absent; offline directory unset |
| Native Suricata reload | `scripts/test_native_suricata803_ruleset_reload.py` | **NOT RUN**; no binary/dependencies |

## Observer and deadline regression contracts

| Case | Offline suite status |
|---|---|
| Effective `stats.interval` and maximum-age policy | Covered |
| Fresh, stale, missing, and future pre-replay stats records | Covered |
| Counter reset / timestamp regression rejection | Covered |
| First probe and fresh previous-probe baseline reuse | Covered |
| First and subsequent rollback probes | Covered |
| Full 15-second observation window | Covered by offline contract; not shortened |
| PCAP/EVE tuple and flow-ID correlation | Covered offline; native runtime not executed |
| Separate monotonic activation and signed-expiry deadlines | Covered |
| Candidate reload admission and measured rollback reserve | Covered |
| Cleanup and signing bounded by outer expiry | Covered |

## Native integration and runtime

| Required native stage | Result |
|---|---|
| Suricata 8.0.3 build with AF_PACKET and UNIX socket | BLOCKED; required local packages unavailable |
| Empty active.rules start and native `ruleset-stats` 0/0/0 | NOT RUN |
| Exact candidate replacement and blocking native reload | NOT RUN; rule hash is verified locally, native load is not |
| Raw native socket response | NONE; no native command executed |
| Empty ruleset rollback reload and 0/0/0 | NOT RUN natively; offline tests only |
| Native reload timing samples and process/socket cleanup | NONE |
| PCAP replay against any VM | NOT RUN |
| Runtime authorization, attempt, signing, or deployment | NOT RUN |

The native stop reason is concrete: WSL has no compiler/Cargo or installed direct build dependencies; none of the 14 packages in Suricata 8.0.3's documented minimal Ubuntu build set are present in `/var/cache/apt/archives`, and no offline package directory is configured. No network fetch or incomplete build was attempted.

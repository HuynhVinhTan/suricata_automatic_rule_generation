# G5R4 test and evidence matrix

## Previously recorded offline verification at HEAD `29233144696f388a9daa662fb8c2474fda0ad25b`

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

The WSL build stop reason was concrete: no compiler/Cargo or installed direct build dependencies; none of the 14 packages in Suricata 8.0.3's documented minimal Ubuntu build set were present in `/var/cache/apt/archives`, and no offline package directory was configured. The new mission supersedes that path and directs use of installed VM1 Suricata; no WSL dependency search or install was repeated.

## Current VM1 native gate

| Area | Current evidence | Result |
|---|---|---|
| Installed binary | `/usr/bin/suricata` 8.0.3 RELEASE; SHA256 `6ebe94439533bedac44ec8dc6ab634a061ca4d874101252364f4d7907187ca27`; AF_PACKET and UNIX socket enabled | PREFLIGHT PASS |
| Socket client | `/usr/bin/suricatasc`; SHA256 `1ae6d602353547ed9bcaa9316fdb15f085ba2a507d5770016f6ff435d4841123` | PREFLIGHT PASS |
| Python / namespace dependencies | Python 3.14.4, PyYAML, `ip`, `unshare`, `nsenter`, `lsns`; harness uses standard library | PREFLIGHT PASS |
| Disk | `/tmp` tmpfs, approximately 1.3 GiB free | PREFLIGHT PASS |
| Production guard baseline | Config/rules hashes match pinned values; service, timer and sender-unit states match; main PID identified | PREFLIGHT PASS |
| Test namespace / scratch | No preexisting G5R4 namespace or scratch directory | PREFLIGHT PASS |
| Owner permission | Explicit approval for exact candidate and isolated VM1 test received | PASS |
| Namespace setup/teardown | `g5r4n-53fe7032`; loopback only, no IPv4/IPv6 routes; delete command exit 0; no namespace remains | PASS |
| Child harness invocation | `sudo -n ip netns exec ...` exited 1 with `sudo: interactive authentication is required` | BLOCKED before Suricata startup |
| Production invariants | YAML/rules hashes, unit states, production PID 1587, and named namespace inventory match before/after | PASS |
| Native `ruleset-stats`, reloads and raw socket response | Suricata child never started; no `suricatasc` command executed | NOT RUN |
| Exact candidate native load | SHA is pinned in runner, but native reload awaits explicit approval that names this SHA | BLOCKED |
| Native rollback/timing | No native reload samples yet | BLOCKED |
| PCAP replay, runtime authorization, signed attempt | Prohibited in this stage / not performed | NOT RUN |

## Updated harness regression coverage

The focused `tests/test_native_suricata803_vm1_isolation.py` covers explicit owner scope, candidate hash approval, synthetic-only scope isolation, workdir guard, loopback-only/no-route topology, exact binary/path/hash and child PID/argv/namespace identity, post-cleanup production inventory, fail-closed native socket parsing, and child process group/session behavior. **18 passed.** The approved native attempt exercised namespace setup and cleanup but stopped before Suricata startup.

| Verification | Command | Current result |
|---|---|---:|
| Full offline suite | PowerShell `$env:PYTHONPATH='src'` then `python -m pytest -q` | **781 passed, 51 skipped** |
| Compilation | `python -m compileall -q backend src scripts tests` | **PASS** |
| Whitespace | `git diff --check` | **PASS**; only Git LF/CRLF normalization warnings |

The send timer schedule is checked dynamically immediately before namespace creation, and the native test fails closed if it overlaps the bounded test and teardown window. No timer state is changed.

## Current gate flags

```text
G5R4_NATIVE_SOCKET_CONTRACT_PASS=BLOCKED
G5R4_EXACT_CANDIDATE_NATIVE_LOAD=BLOCKED
G5R4_NATIVE_ROLLBACK_PASS=BLOCKED
G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED
G5R4_OFFLINE_TESTS_PASS=TRUE (781 passed, 51 skipped)
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

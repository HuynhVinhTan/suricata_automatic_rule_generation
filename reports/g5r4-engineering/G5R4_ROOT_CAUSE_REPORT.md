# G5R4 root cause and runtime evidence report

## Root cause finding

The historical failed attempt's `runtime-failure.json`, `runtime-diagnostics.jsonl`, effective isolated runtime YAML, and native socket transcript were not recovered. The original production `active.rules` failure therefore remains unattributed. The exact frozen candidate and replay evidence have now been recovered and hash-verified, but this does not prove the historical failure cause.

## Current evidence and environment

- Source HEAD: `29233144696f388a9daa662fb8c2474fda0ad25b`.
- PR #5: OPEN/DRAFT; exact-head CI checks `capture-boundary`, `dataset-and-lifecycle`, and `unit-handoff` passed.
- SSH key-only identity checks passed with strict host verification for VM1 (`tanhv`, Ubuntu, `ens33 192.168.10.10/24`), VM2 (`kali`, Kali, `eth1 192.168.10.20/24`), and VM3 (`tanhv`, Ubuntu, `ens33 192.168.10.30/24`).
- VM1 supplied the candidate, replay attestation, rule bytes, and all six PCAPs. Candidate, replay attestation, candidate rule, and each PCAP matched their pinned SHA256 values. No PCAP was replayed.
- VM3 contains files matching attested model SHA256 `206dadafc8d6cd96e21d838a52211d9b06d4a6ec541ea5c9a9ae8a6724ffbf5d` and calibration SHA256 `da3b310aa6d0492f80a7e00138bf922a4ae287e380f847327760c63f0217a7d9`; no files were modified.
- WSL is Ubuntu 24.04.4 amd64 on WSL2 kernel `6.18.33.2-microsoft-standard-WSL2`, with 952 GiB free. Verified Suricata 8.0.3 source SHA256 remains `3d9a7b803b97c11e060f3349b179beaafd6f96b8c8a95085d9fdc08c822817d9` and its OISF detached signature verified previously.
- Docker contexts exist, but neither the default nor Docker Desktop Linux engine is running. No installed Windows/WSL `suricata` or `suricatasc` binary was found.

## Native integration blocker

WSL has no `gcc`, `make`, Rust/Cargo, or Suricata build dependencies. The source's documented minimal Ubuntu dependency set is `autoconf automake build-essential cargo cbindgen libjansson-dev libpcap-dev libpcre2-dev libtool libyaml-dev make pkg-config rustc zlib1g-dev`. The apt cache contains 31 packages, none of these direct build packages; `SURICATA_OFFLINE_DEB_DIR` is unset. `sudo -n true` fails with `sudo: a password is required`. No `apt update`, network download, package installation, configure, build, daemon start, or native socket query was run. The visible WSL terminal was reopened for Owner-controlled authentication, but there is no usable offline dependency set to install.

Accordingly, the native empty → exact candidate → empty sequence did not execute. No raw native socket response, native reload timing sample, or native candidate-load result exists. The correct native and runtime verdict remains BLOCKED / NOT_RUN.

## Offline fixes verified

The implementation now reads the configured stats interval, enforces a two-interval freshness limit, rejects future or stale stats and counter regressions, reuses a fresh prior-probe stats record, and waits only when a fresh complete baseline is unavailable. The 15-second observation interval and PCAP/EVE tuple and flow-ID correlation remain intact. Offline regression coverage includes first/subsequent active and rollback probes.

The runtime keeps the signed 300-second activation cap separate from the outer signed-authorization expiry deadline. The activation clock covers candidate reload through verified empty rollback. The outer monotonic deadline bounds preflight, validation, active and rollback probes, ACL/process cleanup, and signing. These are offline-tested implementation claims, not native acceptance.

## Required flags

```text
G5R4_RULESET_LOADING_FIXED=TRUE
G5R4_EXACT_CANDIDATE_NATIVE_LOAD=BLOCKED
G5R4_NATIVE_SOCKET_CONTRACT_PASS=BLOCKED
G5R4_OBSERVER_FIXED=TRUE
G5R4_ROLLBACK_TESTED=TRUE
G5R4_OFFLINE_TESTS_PASS=TRUE
G5R4_NATIVE_INTEGRATION_PASS=BLOCKED
G5R4_300S_ACTIVATION_FEASIBLE=UNVERIFIED
G5R4_300S_BUDGET_FEASIBLE=UNVERIFIED
G5R4_RUNTIME_ACCEPTANCE=NOT_RUN
```

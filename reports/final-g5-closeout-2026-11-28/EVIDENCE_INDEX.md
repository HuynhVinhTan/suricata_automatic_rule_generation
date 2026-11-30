# Evidence index

This index identifies four separate evidence sources. Codex made no VM connection in the final closeout. VM1/VM3 integrity and native readiness values below were supplied by the Owner; the readiness report bytes were not available for direct local verification.

| Claim | Source and evidence | Verification scope | Status |
|---|---|---|---|
| Required source identity | Worktree `D:\suricata-ai-project-worktrees\g5r4-observer-repair`, HEAD `36608fcdc354b6ee3113b51314ee02bd8dc5e57d` | Local `git rev-parse`; branch/status/worktree inventory | PASS |
| SSH wrappers | `tools/vm-access/Connect-SuricataVM1.ps1`, VM2, VM3 | Local SHA256 and PowerShell parser; hashes match mission pins | PASS |
| VM access outcome | VM1 wrapper output: `Permission denied (publickey,password)` | One prior required wrapper attempt; no direct alternate connection | FAILED; campaign stopped |
| Candidate identity and signature | Candidate ID `bfd6891a14dd3e648737e0a43d20f602d160085cefc92aa5f7fcfa8d32e0f1f6`; JSON SHA256 `5a2c3e2b6c65eb056b08d047a897690eaef252c4715f5f94952c630a7eac8161` | Earlier local verification and Owner-supplied VM verification | PASS, local/historical and Owner-supplied |
| Replay identity and signature | Replay SHA256 `73a81eb8ef2c99a324ce1f720125d8b1f12eef50c0cd6b390efc5defc78f4989` | Earlier local signature check and Owner-supplied VM verification | PASS, local/historical and Owner-supplied |
| Replay, Owner, and runtime role pins | SHA256s `f22a5ba024a571f170ce22a4a8d688a18f5a7e57736d4f0321408792ea4dbacd`, `cb5e2c3613d110125bf573b6790407a27469c0c7c2154380764e39be25c4434e`, `89e49c2118c93fdba2c339d1ae95c7553fd7bbd122738283b3d4643326646a6b6` | Owner reports all three pins passed | PASS, Owner-supplied |
| Runtime keypair | Runtime public fingerprint `35050afe9d85194fff5c889601ff8a3cab35b717e2edc42e1bac69bc6abd0c44` | Owner reports private/public keypair matched; private bytes were not read | PASS, Owner-supplied |
| Six frozen PCAPs | N1 `58ad0bd5150c5fa7c56ea9c9531fda2e2240b84c0c1b0bc083bd0f311b5c4c0e`; A1 `490016e1e33b07c10f4035eb0425d6e2427f814fd9da6ea9694dfd020c00b07e`; N2 `7af0d4524dec3c08c2bce4787cb329c568e3cac3e46e6d9e39e766814936dcdf`; A2 `f089f8c93c0b31fedfc0a3f09b4f91bcbb9bc060c64ba475c79767fecd47c5`; N3 `85075147568ba52ebcae87c70727910d3839c22b34e56da976c843e25a8acf12`; A3 `fd739e5f145a5608a2dc35c65749e86cd2f066c70211a6d0b943b7c08e7f9058` | Owner reports all six exact VM-side SHA256 checks passed; cases remain bound by signed replay | PASS, Owner-supplied |
| Model artifact | Expected SHA256 `206dadafc8d6cd96e21d838a52211d9b06d4a6ec541ea5c9a9ae8a6724ffbf5d` | Owner reports VM3 model hash matched; no local model binary was read or loaded | PASS, Owner-supplied |
| Calibration configuration | SHA256 `da3b310aa6d0492f80a7e00138bf922a4ae287e380f847327760c63f0217a7d9` | Local configuration digest matched frozen metadata in prior offline verification; Owner reports VM hash matched | PASS, local and Owner-supplied |
| Native readiness | Suricata 8.0.3; report SHA256 `3e2f456ecc74f1cec81a9f2f34cf331d4c1812c780105025f3c8ca8de37324c8` | Owner supplied passing result. Report bytes not present for local hash verification. Non-live readiness is distinct from startup smoke and runtime acceptance. | PASS, Owner-supplied |
| Production YAML and rules | YAML SHA256 `6224bc7d0bc04d97c4282f54a71e0736341341aa82c530fe22aed3da28814d72`; rules SHA256 `30d7a02cd85f7f7544231a91008a20dedbb15ff0e11ca388ac07aa8d564bf36b` | Owner reports both matched production baseline | PASS, Owner-supplied |
| Production services | `suricata.service=active`; `suricata-ai-send.timer=active`; `suricata-ai-send.service=inactive` | Owner reports production service state remained unchanged | PASS, Owner-supplied |
| Frozen six-case holdout | Signed result TP=3, FP=0, FN=0, TN=3; standalone IF/AE TP=3, FP=3, FN=0, TN=0 | Prior local frozen verifier and source closeout evidence | PASS within six-session offline cohort only |
| Observer repair | `src/netids/isolated_suricata_runtime.py`; native readiness and observer tests | Prior offline suite and exact-head CI | Code-level evidence; no new runtime probes |
| Full offline test suite | `PYTHONPATH=src python -m pytest -q` | Final closeout local rerun: 723 passed, 51 skipped in 207.05 seconds (`PYTHONPATH=src python -m pytest -q`). | Offline only |
| Exact-head GitHub Actions | [Run 46088096651](https://github.com/HuynhVinhTan/suricata_automatic_rule_generation/actions/runs/46088096651) on `36608fcdc354b6ee3113b51314ee02bd8dc5e57d` | Queried read-only; `unit-handoff`, `capture-boundary`, `dataset-and-lifecycle` all success | PASS; offline CI |
| Final local compile and diff hygiene | `python -m compileall -q backend src scripts tests`; `git diff --check` | Run after local documentation and artifact QA | PASS |
| Pull request | [PR #5](https://github.com/HuynhVinhTan/suricata_automatic_rule_generation/pull/5) | Queried read-only at closeout | OPEN/DRAFT |
| Fresh authorization, startup smoke, runtime, rollback, runtime signature | None | No authorization signed; final SSH failure stopped the path before startup smoke/runtime | NOT ACHIEVED |

## Source references

- `FINAL_ACCEPTANCE.md` is the authoritative task matrix and final flags.
- `FROZEN_INPUT_MANIFEST.json` contains candidate, replay, six-case, role-key, model, and Owner-supplied final evidence fields.
- `RELEASE_MANIFEST.json` identifies the older 67a4edd archive and records that the required 36608f archive was not produced after the runtime workflow stopped.
- `G6_LATENCY_REPORT.md` and `G6_LATENCY_TABLE.csv` separate measured historical stages from stages without a measured runtime trace.
- `DEMO_RUNBOOK.md` is the safety-bounded offline presentation procedure.

No raw PCAP, model binary, private key, owner authorization, nonce, or private runtime evidence was added to Git.
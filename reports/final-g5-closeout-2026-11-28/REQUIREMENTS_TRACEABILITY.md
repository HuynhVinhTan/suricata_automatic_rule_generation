# Requirements traceability

## Research and system scope

| Requirement | Implementation and evidence | Result | Limitation |
|---|---|---|---|
| Detect behavior beyond static signatures | Three-VM research workflow combines packet capture, frozen ML evidence, protocol evidence, Suricata candidate validation, and human review. | Implemented for bounded laboratory workflows | Not a production accuracy claim. |
| Dataset preparation and quality controls | Existing CTU, UNSW, and CIC audits and `docs/unresolved-requirements-2026-11-11.md`. | Prior offline work preserved | CIC adapter/training remains blocked by source quality issues; largest CTU contradiction audit remains resource-limited. |
| Three-VM roles | VM1 Suricata/production monitoring; VM2 controlled lab source and handoff role; VM3 frozen model worker, review, and ELK evidence. | Architecture documented | This final closeout did not connect to any VM. |
| Frozen PCAP identity | Signed six-case candidate/replay cohort; Owner reports all six exact SHA256 checks passed on VM1. | PASS, Owner-supplied | PCAP bytes were not downloaded or rehashed locally in the final closeout. |
| Model and calibration provenance | Model expected SHA256 `206dadafc8d6cd96e21d838a52211d9b06d4a6ec541ea5c9a9ae8a6724ffbf5d`; calibration SHA256 `da3b310aa6d0492f80a7e00138bf922a4ae287e380f847327760c63f0217a7d9`. | Owner reports both VM hashes matched; calibration digest also matched local frozen metadata. | Model binary and raw calibration-decision evidence are not part of the local closeout. |
| Independent model evaluation | Frozen six-case cohort contains three Attack and three Normal sessions. Hybrid reports TP=3, FP=0, FN=0, TN=3. | PASS for this frozen cohort | Small controlled sample; no production generalization claim. |
| Standalone IF/AE separation | Historical report gives TP=3, FP=3, FN=0, TN=0. | Not achieved | Normal sessions were false positives under standalone model consensus. |
| Hybrid protocol evidence | Python Hybrid aggregates unique ports, RST/RST-ACK, handshake evidence, and frozen model output. | Implemented for bounded historical evidence | No continuously running EVE-to-ML production worker. |
| Candidate generation and provenance | Candidate SID 9103005 and ID `bfd6891a14dd3e648737e0a43d20f602d160085cefc92aa5f7fcfa8d32e0f1f6`; signed replay bound to cohort and rule. | PASS as review-only evidence | `approved=false`, `deployable=false`, `deployed=false`. |
| Human review and approval | Separate owner authorization, pinned public roles, expiry, nonce, and rollback requirements. | Fail-closed workflow exists | No fresh authorization was signed or transferred. |
| Native Suricata readiness | Owner reports a passing Suricata 8.0.3 readiness report, SHA256 `3e2f456ecc74f1cec81a9f2f34cf331d4c1812c780105025f3c8ca8de37324c8`. | PASS, Owner-supplied non-live readiness | Report bytes were not directly inspected by Codex. Startup-only smoke was not run. |
| Observer correctness | Isolated observer requires exact flow tuples/IDs, candidate alert correlation, EVE stats liveness, and bounded deadlines; effective config enables alert/flow/stats and five-second TCP timeouts. | Local code/test and exact-head CI passed | No new live six-PCAP probe telemetry. |
| Production safety | Owner reports production YAML and rules hashes matched baseline and production service state was unchanged. | PASS, Owner-supplied VM evidence | Codex did not independently recheck production files or services. |
| EVE and ELK visibility | Historical VM1/VM3 EVE-to-ELK integration evidence in `docs/engineering-requirement-gap-matrix-2026-11-13.md`. | Historical integration evidence | Current ELK availability was not checked. |
| Continuous EVE-to-ML operation | Existing reports distinguish production EVE-to-ELK from continuous ML inference. | Not implemented | Do not present as an operational capability. |
| Runtime activation and rollback | `scripts/operate_frozen_rst_once.py` implements one-shot, isolation, rollback, audit, deadline, and production-snapshot gates. | Code exists; G5R4 remains terminal FAILED. | No new authorization, attempt, activation, rollback, post-rollback probes, or signed runtime evidence. |
| G6 latency | Historical within-process stage values and same-host 607-record EVE-to-ledger distribution are reported separately. | Report prepared | No complete current T0–T11 runtime trace. |

## Data and research limits

- **CTU-13:** preserved dataset audits exist. The largest duplicate/contradiction audit was previously blocked by available disk.
- **CIC-IDS2017:** source quality issues include duplicate headers and non-finite rates. No adapter or new training was introduced for closeout.
- **Emerging Threats:** the comparison uses a copied ruleset with SHA256 `30d7a02cd85f7f7544231a91008a20dedbb15ff0e11ca388ac07aa8d564bf36b`; it does not recover the unavailable historical snapshot.
- **Thesis scope:** the original thesis or signed approval document was not in the authorized local workspace. This matrix follows repository evidence and Owner instructions.

## Claims to avoid

Do not claim production deployment, continuous EVE-driven ML inference, production accuracy, live G5 activation, live rollback acceptance, successful startup smoke, or passing G5 runtime signature. The Owner-supplied native readiness result is not runtime acceptance. Do not describe the historical G4 holdout as the G5R4 runtime attempt.
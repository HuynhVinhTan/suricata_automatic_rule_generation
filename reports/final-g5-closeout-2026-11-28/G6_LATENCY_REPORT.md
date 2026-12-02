# Báo cáo độ trễ G6

## Phạm vi đo

Các số đo thời gian dưới đây đến từ evidence pipeline lịch sử. Chúng không tạo thành trace T0–T11 xuyên hệ thống và không đo runtime G5. Các bước native readiness, startup smoke, active probes, rollback và cleanup có trạng thái riêng; không quy đổi chúng thành latency khi không có timestamp đáng tin cậy.

Owner báo VM1 đã đạt native Suricata 8.0.3 readiness với report SHA256 `3e2f456ecc74f1cec81a9f2f34cf331d4c1812c780105025f3c8ca8de37324c8`. Thời lượng không được cung cấp. Startup-only smoke và runtime acceptance không chạy sau lỗi SSH VM1. Readiness PASS không cho biết latency activation hoặc rollback.

## Số đo có nguồn

| Stage | Source | Boundary | Unit | Samples | Result |
|---|---|---|---|---:|---:|
| Feature extraction | `docs/new-ml-rule-lineage-and-latency-2026-11-12.md`, lineage `lineage-new-generated-20261112-04` | Monotonic trong process | ms | 1 | 113.483 |
| IF/AE inference | Cùng lineage trace | Monotonic trong process | ms | 1 | 1,602.986 |
| RST/Hybrid decision hẹp | Cùng lineage trace | Một decision call hẹp, không phải toàn Hybrid | ms | 1 | 0.023 |
| Candidate generation/write | Cùng lineage trace | Monotonic trong process | ms | 1 | 7.559 |
| Artifact/hash validation | Cùng lineage trace | Validation local | ms | 1 | 0.187 |
| EVE timestamp đến ledger commit | `docs/final-showcase-packet-evidence-2026-11-13.md` | Cùng host VM3, 607 records | seconds | 607 | min 31.033256; median 235.973714; P95 303.697609; max 358.519941 |
| Native Suricata readiness | Owner-supplied final readiness report | Kết quả validation; không có duration | Not timed | 1 | PASS, report SHA256 `3e2f456ecc74f1cec81a9f2f34cf331d4c1812c780105025f3c8ca8de37324c8` |

Giá trị 0.023 ms không phải thời gian tính đầy đủ của Hybrid. Trace được công bố không có tất cả thời gian riêng của port diversity, handshake, Hybrid evidence và decision.

## Giai đoạn chưa đo

`G6_LATENCY_TABLE.csv` giữ từng stage và phân biệt `MEASURED_HISTORICAL`, `PASS_OWNER_SUPPLIED` và `NOT_MEASURED`. Capture, sealing, handoff, queue, current worker trace, startup smoke, active probes, rollback, cleanup, production comparison và thời gian chờ Owner chưa có trace G5 có thể xác minh. Native readiness có kết quả pass nhưng không có duration, vì vậy nó không phải measurement latency.

Không cộng các stage độc lập với phân bố EVE-to-ledger. EVE-to-ledger không phải activation latency. Không dùng giới hạn runtime 300 giây làm số đo. Không có kết quả xác nhận toàn bộ 12 cửa sổ active/rollback có thể hoàn tất trong deadline.

## G5R8P1 — Hash-Verified Unsigned Operational Timing Evidence

Dated 2026-12-02. This supplement records the single G5R8P1 operational attempt from Owner-supplied terminal evidence. It does not revise historical measurements above. The two source hashes were verified with `sudo sha256sum` on VM1 before read-only file output was supplied:

- Failure report `/home/tanhv/suricata-rule-review/isolated-lifecycle-9103005/attempts/g5r8p1/failure/sid9103005-runtime-failure.json`, SHA256 `45ae7ad8c3efa9bbe3fcbfe8290d8aa27cd36efce6b84f49e42484c11bd565a6`.
- Runtime diagnostics `/home/tanhv/suricata-rule-review/isolated-lifecycle-9103005/attempts/g5r8p1/logs/runtime-diagnostics.jsonl`, SHA256 `36766cca6bb01a760616b684ca2024934b9f87fa6a5e5544b04731a208f531b5`.

**Provenance limitation:** the parent failure record is unsigned and has `latency_trace_binding=unsigned_failure_record_field`. Its embedded trace run ID is `g4-rst-dev-20261124T075112Z-9d0b815b`, which does not match attempt `g5r8p1`; the report outcome is `FAILED` and `accepted=false`. These are unsigned operational measurements, not a signed G5 latency trace. They were not passed to the signed latency aggregation workflow.

### Measured durations

Overall attempt elapsed was **206.73404615197796 s**. Runtime startup began at Unix `1796184750.580059` and became ready at `1796184751.2638178`, a calculated **0.683759 s**. Isolated activation elapsed was **103.80495759597397 s**, with supplied UTC window `2026-12-02T04:12:33.624691+00:00` to `2026-12-02T04:14:17.429645+00:00`.

All stage and probe durations below are monotonic elapsed measurements in milliseconds. Per-probe results represent observation windows, not model inference and not an end-to-end sequential T0–T11 latency.

| Stage | elapsed_ms |
|---|---:|
| candidate_validation | 0.350 |
| replay_attestation | 0.869 |
| owner_authorization_verification | 0.868 |
| production_safety_snapshot_before | 314.406 |
| probe_hash_verification | 1.218 |
| candidate_rule_validation | 121.420 |
| isolated_runtime_activation | 3420.430 |
| probe_verification_active | 103171.292 |
| mandatory_rollback | 272.045 |
| post_rollback_verification | 96936.766 |
| production_safety_snapshot_after | 1911.052 |

| Probe phase | n | Min (ms) | Mean (ms) | Median (ms) | P95 (ms) | Max (ms) | Sum (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Active | 6 | 15404.840 | 17184.574 | 16133.132 | 21422.496 | 22959.071 | 103107.442 |
| Post-rollback | 6 | 15380.834 | 15989.301 | 15988.452 | 16598.272 | 16605.894 | 95935.803 |
| Combined observation windows | 12 | 15380.834 | 16586.937 | 16125.156 | 19578.607 | 22959.071 | 199043.245 |

Statistics use the repository's linear-interpolation percentile method and three-decimal rounding. The probe-window sum is not end-to-end latency. The report preserves trace elapsed and `probe_results[].elapsed_ms` separately in `G6_G5R8P1_PROBE_LATENCY.csv`.

All 12 probes were reported PASS with 24 expected and 24 matched flows each. During activation, A1/A2/A3 each had 8 candidate alerts and N1/N2/N3 had zero. All six post-rollback probes had zero candidate alerts. Owner reports isolated activation, mandatory rollback, cleanup, child-process termination and runtime-artifact removal verified; production before/after snapshots equal. Audit chain was verified 53/53, SHA256 `8696f97a3d0a268edd7cff2e3be294edfa2bc1bd7c98ce169384c6ccff36d3d6`.

Actual mandatory rollback elapsed was **272.045 ms**. Calibration is separate: 3 samples, min `0.298525 s`, median `0.334766 s`, max `1.701373 s`, reserve `5.104120 s`. Cleanup duration is **NOT_MEASURED** because no paired cleanup start/end was supplied.

### Unmeasured stages and acceptance status

Capture start/sealing, handoff transport/receipt, worker queue and full processing, this attempt's feature extraction and model inference, full Hybrid evidence extraction, Owner approval wait, cleanup duration, and complete sequential T0–T11 latency remain **NOT_MEASURED**. Historical VM3 EVE-to-ledger statistics remain separate and are not reused as G5R8P1 measurements.

The hash-verified failure report supplies complete replay/observation boundary records for all 12 probes. The supplemental CSV preserves the exact UTC timestamps: replay end equals observation start for all 12, and all satisfy `replay_started_at <= replay_ended_at <= observation_started_at <= observation_ended_at`. These boundaries are sourced from the hash-verified but unsigned failure report; they do not constitute signed runtime evidence.

The isolated activation and mandatory rollback are verified operational outcomes, but signed runtime evidence is unavailable because the verifier rejected its producer's valid timestamp chronology. `G5R4_RUNTIME_ACCEPTANCE=UNSIGNED_UNVERIFIED`; no `G5R4_PASS` or `G6_PASS` is claimed. The evidence manifest binds the two source hashes and hashes of the supplemental artifacts; it does not convert unsigned evidence into signed acceptance.

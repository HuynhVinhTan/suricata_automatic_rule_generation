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
# Kịch bản trình bày ngoại tuyến cuối cùng

**Thời lượng mục tiêu:** 5 đến 7 phút.  **Chế độ:** chỉ sử dụng hồ sơ ngoại tuyến. Không kết nối VM, không chạy Suricata, không phát lại PCAP, không ký, không kích hoạt và không thực hiện rollback.

## Chuẩn bị

Mở báo cáo này, `FINAL_ACCEPTANCE.md`, `FROZEN_INPUT_MANIFEST.json`, `EVIDENCE_INDEX.md`, `G6_LATENCY_TABLE.csv`, `DEFENSE_SLIDE_CONTENT.md`, `FINAL_SURICATA_AI_IDS_DEFENSE.pptx` và bản ghi CI. Dùng trang kiến trúc trong bản trình bày làm sơ đồ hệ thống có thể chỉnh sửa. Không mở tệp khóa, PCAP, mô hình nhị phân, dữ liệu riêng tư hoặc tệp cấp phép.

Phân loại trước khi trình bày:

- **Được Owner cung cấp từ VM1/VM3:** sáu PCAP đã khớp SHA256, candidate/replay signature, ba role pins, runtime keypair, model/calibration hash, production baseline và trạng thái service, cùng native readiness Suricata 8.0.3.
- **Được kiểm tra ngoại tuyến tại máy cục bộ:** candidate/replay verification trước đây, mã và regression tests của observer, closeout report, kiểm tra JSON/CSV, compileall và full test suite.
- **GitHub CI:** run `46088096651` trên HEAD `36608fcdc354b6ee3113b51314ee02bd8dc5e57d`, ba jobs đều thành công.
- **Runtime acceptance:** không đạt. Codex nhận lỗi SSH VM1 `Permission denied (publickey,password)`; startup smoke và runtime attempt không được thực hiện.

## Kịch bản 6 phút

| Thời gian | Nội dung | Tài liệu hiển thị |
|---|---|---|
| 0:00–0:40 | Nêu vấn đề: signature dễ giải thích nhưng chỉ khớp hành vi đã biết; ML có thể mở rộng tín hiệu nhưng cần kiểm soát false positive. | Slide 1–2 |
| 0:40–1:25 | Giải thích luồng ba VM và ranh giới production/research. VM1 giám sát Suricata; VM2 tạo/đóng gói dữ liệu theo quy trình; VM3 xử lý mô hình, provenance và ELK. | Slide 3 |
| 1:25–2:10 | Trình bày cohort sáu phiên Attack/Normal và cách giữ nguyên identity/hash. Không mở hay phát lại PCAP. | FROZEN_INPUT_MANIFEST, slide 4 |
| 2:10–3:00 | Nêu model IF/AE, digest của model và calibration. Nhấn mạnh hash được Owner báo đã khớp; binary không được mở hay nạp trong demo. | Slide 5 |
| 3:00–3:45 | So sánh IF/AE (TP=3, FP=3, FN=0, TN=0) với Hybrid (TP=3, FP=0, FN=0, TN=3) trên đúng cohort nhỏ. | Slide 6, report |
| 3:45–4:30 | Giải thích candidate SID 9103005 và review-only booleans. Candidate/replay signature qua kiểm tra; không có owner authorization mới. | Slide 7, manifest |
| 4:30–5:20 | Nêu G5R4 FAILED và observer repair. Tách native readiness do Owner cung cấp khỏi runtime acceptance chưa xảy ra. | Slide 8–9; readiness report hash |
| 5:20–6:00 | Chỉ CI và test ngoại tuyến, các giới hạn latency, lỗi SSH chính xác, kết luận không có live runtime PASS. | Slide 10–11, CI run |

Có thể kéo dài đến 7 phút bằng cách giải thích từng trường của ma trận acceptance. Không tạo số liệu hoặc ảnh chụp màn hình. Sơ đồ kiến trúc là biểu diễn biên tập từ mô tả hệ thống, không phải ảnh chụp live.

## Bằng chứng và giới hạn

- **Holdout:** signed replay reports TP=3, FP=0, FN=0, TN=3; IF/AE standalone reports TP=3, FP=3, FN=0, TN=0. Đây là kết quả ngoại tuyến trên sáu phiên kiểm soát, không đại diện độ chính xác production.
- **Model:** SHA256 mong đợi `206dadafc8d6cd96e21d838a52211d9b06d4a6ec541ea5c9a9ae8a6724ffbf5d`. Owner báo hash khớp; mô hình không có trong demo để tính lại hash.
- **Calibration:** SHA256 `da3b310aa6d0492f80a7e00138bf922a4ae287e380f847327760c63f0217a7d9`. Không trình bày raw calibration decision artifact vì hiện thiếu.
- **Native readiness:** Owner báo pass trên Suricata 8.0.3; report SHA256 `3e2f456ecc74f1cec81a9f2f34cf331d4c1812c780105025f3c8ca8de37324c8`. Nội dung report không được tải về hoặc xác minh trực tiếp ở máy local trong closeout.
- **CI:** exact source HEAD run `46088096651`, jobs `unit-handoff`, `capture-boundary`, `dataset-and-lifecycle` đều success.
- **G5R4:** trạng thái lịch sử terminal FAILED. Observer repair được kiểm thử offline nhưng chưa có probe telemetry mới.
- **Không có screenshot live:** không tạo screenshot giả. Slide kiến trúc là sơ đồ editable và bảng số liệu là dữ liệu được trích từ evidence đã nêu.

## Kết thúc demo

Đọc các cờ cuối trong `FINAL_ACCEPTANCE.md`: runtime acceptance không đạt trong 24 giờ; report và offline demo đã sẵn sàng; project final acceptance vẫn FALSE. Không mô tả native readiness như một lần activation hoặc rollback thành công.
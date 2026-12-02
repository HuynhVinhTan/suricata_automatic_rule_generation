# Nội dung bảo vệ Suricata AI IDS

## Slide mở đầu — Suricata AI IDS

**Phụ đề:** Phân tích bất thường có provenance và rule chỉ dành cho review

**Ghi chú nói (0:20):** Giới thiệu hệ thống như một nguyên mẫu nghiên cứu trong phòng lab. Ngay từ đầu nói rõ runtime acceptance cuối không đạt. Bài trình bày dùng evidence ngoại tuyến và kết quả do Owner cung cấp, không có demo live.

## Slide 1 — Vấn đề nghiên cứu

- Chữ ký Suricata khớp hành vi đã biết và dễ kiểm tra.
- Tấn công biến thể có thể không khớp rule hiện có.
- ML mở rộng tín hiệu nhưng có false positive và cần giải thích.
- Mục tiêu là hỗ trợ reviewer bằng giao thức và provenance.

**Ghi chú nói (0:50):** Không nói chữ ký vô dụng. Signature là lớp phát hiện rõ ràng khi mẫu đã được biết. ML có thể xếp hạng luồng đáng xem, nhưng kết quả mô hình không đủ để tự phát hành rule. Dự án ghép model với dấu hiệu SYN/RST và giới hạn quyền triển khai.

## Slide 2 — Mục tiêu và phạm vi

- Nghiên cứu luồng dữ liệu từ PCAP/EVE tới evidence và rule candidate.
- Giữ model, threshold, PCAP và rule candidate đã freeze.
- Tách offline holdout, readiness, startup smoke và runtime acceptance.
- Không triển khai tự động vào production.

**Ghi chú nói (0:50):** Phạm vi bảo vệ là đánh giá một workflow nghiên cứu có ràng buộc, không phải tuyên bố sản phẩm thương mại. Native readiness chỉ kiểm tra cấu hình và môi trường. Startup smoke và runtime activation là các bước khác; chúng đã không diễn ra trong campaign cuối.

## Slide 3 — Kiến trúc ba VM

- VM1: Suricata và production monitoring.
- VM2: nguồn/lab traffic và handoff theo kịch bản được duyệt.
- VM3: worker, model, provenance và ELK review.
- Production monitoring tách khỏi isolated candidate runtime.

**Ghi chú nói (0:55):** Dùng sơ đồ editable: VM1 ở trái, VM2 giữa, VM3 bên phải. Mũi tên thể hiện luồng PCAP/evidence trong kiến trúc nghiên cứu. Việc trình bày sơ đồ không chứng minh kết nối hiện tại. Trong final closeout, Codex không kết nối VM; Owner cung cấp các kết quả integrity từ VM1 và VM3.

## Slide 4 — Dữ liệu và tiền xử lý

- Cohort freeze gồm ba phiên Attack và ba phiên Normal.
- Mỗi PCAP có case identity và SHA256 riêng.
- Không thay, tạo lại hoặc relabel PCAP.
- Dataset audit ghi nhận giới hạn chất lượng UNSW, CIC và CTU.

**Ghi chú nói (0:55):** Cho xem bảng sáu case và digest trong manifest, không mở nội dung packet. Owner báo sáu hash trên VM đã khớp. Cohort rất nhỏ nên chỉ hỗ trợ kiểm tra bounded, không dùng để suy rộng ra mạng production. Các vấn đề dataset lớn hơn vẫn được báo cáo.

## Slide 5 — Mô hình ML

- Isolation Forest và NumPy Autoencoder được freeze.
- Model SHA256: `206dadafc8d6cd96e21d838a52211d9b06d4a6ec541ea5c9a9ae8a6724ffbf5d`.
- Calibration SHA256: `da3b310aa6d0492f80a7e00138bf922a4ae287e380f847327760c63f0217a7d9`.
- Không retrain hoặc đổi threshold trong closeout.

**Ghi chú nói (0:55):** Owner báo model và calibration hash trên VM khớp giá trị freeze. Không có binary model trong demo và không tải hoặc nạp model. Standalone IF/AE trên cohort cho TP=3, FP=3, FN=0, TN=0, vì vậy model consensus một mình chưa đủ phân tách Normal.

## Slide 6 — Phát hiện Hybrid

| Phương pháp | TP | FP | FN | TN |
|---|---:|---:|---:|---:|
| IF/AE consensus | 3 | 3 | 0 | 0 |
| Hybrid evidence | 3 | 0 | 0 | 3 |

Hybrid đối chiếu model với unique destination ports, RST/RST-ACK và handshake evidence.

**Ghi chú nói (0:55):** Đây là số liệu của sáu session freeze. Hybrid giảm false positives trong cohort này. Không gọi đó là production accuracy và không khẳng định một cohort nhỏ chứng minh tổng quát hóa. Phân biệt Hybrid Python decision với Suricata candidate SID, vốn chỉ là một phần của lifecycle.

## Slide 7 — Sinh rule candidate

- SID 9103005; candidate ID `bfd6891a14dd3e648737e0a43d20f602d160085cefc92aa5f7fcfa8d32e0f1f6`.
- Replay attestation gắn với cohort và rule.
- Candidate chỉ để review: `approved=false`, `deployable=false`, `deployed=false`.
- Cần chữ ký Owner mới trước một runtime attempt.

**Ghi chú nói (0:55):** Pipeline lưu rule, hash và nguồn evidence tách khỏi production rules. Các role key được pin. Owner báo candidate/replay signatures và ba role pins qua kiểm tra. Không có authorization mới được ký trong campaign cuối.

## Slide 8 — Kết quả thí nghiệm

- Hybrid: TP=3, FP=0, FN=0, TN=3.
- IF/AE: TP=3, FP=3, FN=0, TN=0.
- Full offline suite trong closeout: 723 passed, 51 skipped. Compileall và diff check đều PASS.
- GitHub CI exact HEAD: 3/3 jobs thành công.

**Ghi chú nói (0:55):** Phân loại riêng từng nguồn. Kết quả holdout là offline evidence; test suite là kiểm thử code; CI là build/test trên GitHub. Không mục nào trong số đó thay thế activation và rollback runtime.

## Slide 9 — Bảo mật, readiness và rollback

- Owner báo native Suricata 8.0.3 readiness PASS.
- Report SHA256: `3e2f456ecc74f1cec81a9f2f34cf331d4c1812c780105025f3c8ca8de37324c8`.
- Owner báo production hashes và service state không đổi.
- Không authorization mới, runtime attempt, activation hay rollback.

**Ghi chú nói (0:55):** Ghi rõ readiness là Owner-supplied và Codex không tải report bytes để xác minh. Native syntax/environment readiness khác startup smoke. G5R4 lịch sử vẫn FAILED. Observer sửa EVE flow/stats và timeout nhưng chưa có in-window runtime probes mới.

## Slide 10 — Demo ngoại tuyến và kết luận

- Demo gồm manifest, cohort, metrics, model digest, readiness summary, CI và G5R4 evidence.
- VM1 SSH trả `Permission denied (publickey,password)`.
- Startup smoke và runtime acceptance không chạy.
- `RUNTIME_ACCEPTANCE_NOT_ACHIEVED_WITHIN_24_HOURS=TRUE`.

**Ghi chú nói (0:55):** Kết thúc bằng trạng thái trung thực: report và offline demo đã sẵn sàng, project acceptance vẫn false. Sơ đồ là minh họa editable, không phải screenshot live. Không claim successful runtime, fresh rollback, hay production deployment.

## Slide kết — Kết luận cuối

**Runtime acceptance chưa đạt. Candidate SID 9103005 vẫn review-only. PR #5 giữ OPEN/DRAFT.**

**Ghi chú nói (0:20):** Mời hội đồng xem ma trận acceptance và giới hạn evidence. Không đề nghị chạy lại VM hoặc tạo authorization mới.
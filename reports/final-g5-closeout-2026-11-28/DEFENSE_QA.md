# Câu hỏi và trả lời bảo vệ

### Vì sao chữ ký Suricata không tự nhận biết được mọi tấn công mới?

Một chữ ký khớp điều kiện đã mã hóa trước. Hành vi mới, biến thể hoặc chuỗi sự kiện chưa có trong chữ ký có thể không khớp. Vì vậy hệ thống nghiên cứu bổ sung tín hiệu hành vi và ngữ cảnh giao thức, nhưng không thay thế rule review hay khẳng định phát hiện mọi tấn công.

### Vì sao dùng ML?

ML cung cấp điểm bất thường từ đặc trưng luồng để hỗ trợ ưu tiên điều tra. Mô hình không tự quyết định triển khai rule. Kết quả cần đối chiếu dấu hiệu giao thức, cohort, nguồn dữ liệu và false positive.

### Dữ liệu và preprocessing gồm những gì?

Dữ liệu nghiên cứu gồm các bộ UNSW, CIC và CTU đã có kiểm kê/kiểm toán, cùng cohort PCAP sáu phiên được freeze và gắn hash. Demo sáu phiên giữ ba Attack và ba Normal. PCAP không được tái tạo hoặc sửa. Các giới hạn dataset và trường hợp CIC có header trùng hoặc giá trị không hữu hạn vẫn còn.

### Hệ thống chọn đặc trưng như thế nào?

Đường phân tích SYN dùng thống kê cửa sổ, số cổng đích duy nhất, khoảng thời gian và dấu hiệu handshake. Hybrid còn xem xét RST/RST-ACK và kết quả mô hình đóng băng. Các feature được giữ theo evidence và provenance; báo cáo không khẳng định bộ feature này tối ưu cho mọi mạng.

### Vì sao chọn Isolation Forest và Autoencoder?

Đây là cặp mô hình bất thường đã được freeze trong artifacts của dự án: Isolation Forest cho điểm bất thường dạng cây và Autoencoder đánh giá sai số tái tạo. Không huấn luyện lại hoặc thay ngưỡng trong closeout. Trên cohort sáu phiên, consensus IF/AE có ba false positive Normal, nên không dùng riêng nó để phát hành candidate.

### Hybrid ra quyết định ra sao?

Python Hybrid kết hợp tín hiệu mô hình với port diversity, RST/RST-ACK và handshake evidence để tạo quyết định có provenance. Trên cohort nhỏ, báo cáo frozen cho TP=3, FP=0, FN=0, TN=3. Kết quả này không đại diện production.

### Rule được sinh như thế nào?

Pipeline tạo candidate riêng, cấp SID với kiểm tra collision, ghi rule và metadata provenance, rồi yêu cầu verification và review. Candidate SID 9103005 gắn với candidate/replay hash. Các cờ `approved`, `deployable` và `deployed` vẫn false.

### False positive được kiểm soát ra sao?

Normal holdout là negative control. Một candidate bị loại nếu replay Normal còn phát alert hoặc thiếu bằng chứng probe chính xác. IF/AE có TP=3, FP=3 trên cohort; Hybrid giảm false positive trong kết quả frozen nhưng cỡ mẫu chỉ sáu phiên. Không suy diễn tỷ lệ false positive ngoài cohort.

### Kết quả Attack và Normal là gì?

Hybrid: TP=3, FP=0, FN=0, TN=3. IF/AE consensus: TP=3, FP=3, FN=0, TN=0. Đây là báo cáo ngoại tuyến trên cohort freeze, không phải activation G5.

### Độ phức tạp thuật toán là bao nhiêu?

Không có benchmark độ phức tạp tổng thể hoặc dữ liệu tải production trong evidence closeout. Về cấu trúc, duyệt N event/packet và cập nhật thống kê/hash là tuyến tính theo số record ở các bước tương ứng; Isolation Forest và Autoencoder phụ thuộc số cây, chiều đặc trưng, số tầng và batch. Không gán một Big-O duy nhất cho toàn pipeline nếu thiếu cấu hình và benchmark đã đo.

### EVE data flow hoạt động thế nào?

Suricata ghi EVE. Các luồng lịch sử chuyển đến log/ELK để quan sát; pipeline offline/worker dùng provenance để xử lý evidence. Continuous EVE-driven ML inference chưa được triển khai như một dịch vụ production. Observer trong runtime cô lập dùng EVE alert/flow/stats để tương quan từng probe.

### Rollback và bảo mật được thiết kế ra sao?

Runtime operator yêu cầu authorization có chữ ký, candidate/replay binding, runtime signer, giới hạn thời gian, audit append-only và rollback bắt buộc. Runtime dự kiến chạy trong isolated root trên loopback với process/account riêng. Không có authorization mới hoặc activation trong campaign cuối.

### Vì sao runtime acceptance cuối cùng thất bại?

VM1 wrapper nhận `Permission denied (publickey,password)`. Owner dừng chiến dịch và không cho tiếp tục truy cập VM. Do đó startup smoke và runtime attempt không xảy ra. Không ký authorization, không dùng nonce mới, không activation hoặc rollback.

### Điều gì thực sự đã được xác minh?

Codex xác minh tại local repo exact HEAD, wrapper hashes/parser, offline files và closeout artifacts; GitHub Actions run 46088096651 trên đúng HEAD có ba jobs thành công. Owner báo sáu PCAP, signatures, role pins, runtime keypair, model/calibration, production hashes/services và native Suricata 8.0.3 readiness đều pass. Những mục đó vẫn được ghi là Owner-supplied; Codex không trực tiếp truy cập VM hoặc readiness report. Không có live runtime acceptance.
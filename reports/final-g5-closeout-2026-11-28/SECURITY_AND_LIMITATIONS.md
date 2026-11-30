# Bảo mật và giới hạn

## Kết quả cuối chiến dịch

Runtime acceptance **không đạt trong 24 giờ**. Một lần truy cập VM1 qua wrapper bắt buộc kết thúc với `Permission denied (publickey,password)`. Owner dừng chiến dịch. Trong closeout cuối, không có kết nối VM nào được thực hiện; không chạy Suricata, không replay, không activation, không rollback, không ký và không tạo authorization/nonce mới.

Owner cung cấp các kết quả VM1/VM3: sáu PCAP hash, candidate/replay signatures, ba public role pins, runtime keypair match, model/calibration hashes, production baseline/service state và native Suricata 8.0.3 readiness. Chúng được đánh dấu Owner-supplied, không phải kết quả Codex truy cập VM. Readiness report hash là `3e2f456ecc74f1cec81a9f2f34cf331d4c1812c780105025f3c8ca8de37324c8`; bytes report không có để xác minh độc lập tại local.

## Observer repair

Observer yêu cầu flow tuple và flow ID gắn với đúng PCAP, candidate alert trên flow tương ứng, stats delta và deadline đơn điệu. Cấu hình isolated bật EVE `alert`, `flow`, `stats` và giới hạn TCP timeout năm giây. G5R4 trước đây FAILED vì flow evidence được phát khi shutdown; sửa đổi có regression coverage và exact-head CI. Không có probe runtime mới để chứng minh flow events đến trong thời gian quan sát.

Owner-supplied native readiness xác nhận Suricata 8.0.3 native syntax/environment readiness. Nó không xác nhận startup-only smoke, live probe, candidate activation, rollback hoặc chữ ký runtime. Startup smoke và runtime chưa chạy do SSH authentication failure.

## Giới hạn và nguồn evidence

- Owner reports all six frozen PCAP SHA256 values matched. PCAP bytes were not retrieved or rehashed locally.
- Owner reports model digest `206dadafc8d6cd96e21d838a52211d9b06d4a6ec541ea5c9a9ae8a6724ffbf5d` and calibration digest `da3b310aa6d0492f80a7e00138bf922a4ae287e380f847327760c63f0217a7d9` matched. Model binary and raw calibration-decision data were not opened in closeout.
- Owner reports production YAML SHA256 `6224bc7d0bc04d97c4282f54a71e0736341341aa82c530fe22aed3da28814d72`, rules SHA256 `30d7a02cd85f7f7544231a91008a20dedbb15ff0e11ca388ac07aa8d564bf36b`, and unchanged service state.
- The six-session holdout is controlled laboratory evidence, not a production accuracy estimate.
- Existing research limitations remain: CIC-IDS2017 source quality issues, incomplete largest CTU audit, unavailable historical Emerging Threats snapshot, and no continuous EVE-to-ML production service.
- G5R4 is terminal FAILED. No retry or reuse of its attempt, authorization, or nonce is permitted.

## Authorization and deployment boundary

Candidate SID 9103005 remains review-only. No fresh Owner authorization was signed, no runtime attempt was created, and no production deployment occurred. PR #5 remains OPEN/DRAFT. Keep private keys, credentials, authorization files, raw private evidence, model binaries, and PCAPs out of the closeout commit.
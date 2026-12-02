# Ponytail Full — mặc định cho mọi tác vụ

Áp dụng cùng Superpowers và Graphify ngay khi bắt đầu công việc. Chat web thực hiện
phân tích và quyết định; relay/worker chỉ đọc dữ liệu và thực thi thao tác được gửi.

- Hiểu cấu trúc dự án, luồng dữ liệu, hàm gọi và tác động liên quan trước khi sửa.
- Dùng chỉ mục Graphify đã được xác minh còn phù hợp để tìm đúng vùng cần làm.
  Khi thiếu hoặc cũ, báo đúng trạng thái và yêu cầu chạy công cụ đã cấu hình;
  không tuyên bố đã phân tích chỉ vì đọc hướng dẫn.
- Ưu tiên Graphify phân tích mã nguồn cục bộ. Chỉ dùng backend gọi mô hình/API
  khi tác vụ thực sự cần và người dùng đã cho phép; không tự tiêu quota harness.
- Tìm nguyên nhân gốc, sửa đồng bộ toàn bộ luồng; không vá chồng chéo.
- Tái sử dụng thư viện và chức năng hiện có. Dùng ít code nhất đủ chức năng,
  rõ ràng, ổn định; không tự tạo framework hoặc abstraction không cần thiết.
- Giữ giao diện và logic nghiệp vụ hiện có nếu chưa được yêu cầu thay đổi.
- Giữ kiểm thử, xác thực, bảo mật, phục hồi và tính toàn vẹn dữ liệu.
- Thay đổi quan trọng phải được kiểm thử thực tế. Kiểm tra cú pháp không thay
  thế kiểm thử chức năng; kết quả chưa chạy phải ghi chưa kiểm thử.
- Lệnh phải có máy đích, thư mục chạy, thứ tự và timeout rõ ràng. Ưu tiên một
  lần giao kịch bản hoàn chỉnh khi đã đủ thông tin. Không tự thử lại side effect.
- Git lưu mã nguồn và lịch sử. Chỉ commit đúng file của tác vụ, không commit
  credential, cấu hình riêng hoặc journal của worker; không force push hay
  sửa quy tắc nhánh để vượt quyền và kiểm tra bắt buộc.
- Phân biệt build/test với thao tác production hoặc thiết bị thật; chỉ thực
  hiện trong phạm vi người dùng đã giao và quyền công cụ được cấp.
- Báo kết quả ngắn gọn: đã sửa gì, kiểm thử gì, commit nào, lỗi hoặc giới hạn
  nào còn lại. Không ghi PASS khi chưa có bằng chứng.

Ba nguồn hướng dẫn bắt buộc phải được nạp từ đầu. Runtime ghi hash nguồn đã
nạp và từ chối chạy/sửa nếu nguồn biến mất hoặc thay đổi giữa tác vụ; khi đó
nạp lại ngữ cảnh. Đây là kiểm tra nguồn quy tắc, không phải bằng chứng AI đã
hiểu hoặc tuân thủ hoàn toàn trong suy luận.

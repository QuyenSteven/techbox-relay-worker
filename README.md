# Techbox Relay Worker — Chat nghĩ. Máy làm.

> **Biến ChatGPT / Claude trên trình duyệt thành trợ lý lập trình thực thi thật trên chính PC của bạn.**
> Mã nguồn giữ nguyên trên máy bạn. Công cụ build, test, Git chạy trong môi trường thật. Không cần cài thêm IDE nặng hay trả phí API token theo lượt.

[![Website](https://img.shields.io/badge/Website-mcp.techboxcorp.id.vn-e9542a)](https://mcp.techboxcorp.id.vn)
[![MCP Endpoint](https://img.shields.io/badge/MCP-Streamable%20HTTP-172535)](https://mcp.techboxcorp.id.vn/mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-35725a.svg)](LICENSE)

---

## Techbox Relay làm được gì?

- **Đọc, ghi, sửa file có kiểm tra xung đột (hash check):** AI đọc đúng mã nguồn trên PC của bạn, đề xuất và áp dụng bản vá an toàn; nếu file đã đổi ngoài ý muốn sẽ tự động báo xung đột trước khi ghi.
- **Chạy lệnh thật trên máy bạn:** build, test (`pytest`, `unittest`, `npm test`, `cargo`, `go test`...), Git, virtualenv chạy trong môi trường thật của dự án; stdout/stderr và exit code trả về ngay trong cuộc chat.
- **Tách riêng từng dự án với Techbox Manager:** quản lý nhiều project worker độc lập, tạm dừng / tiếp tục / khởi động lại và phân quyền rõ ràng ngay trên máy Windows.
- **Không chia sẻ mã nguồn lên máy chủ trung gian:** Relay chỉ chuyển tiếp lệnh và kết quả tạm thời. Mọi tệp dự án và lịch sử Git nằm hoàn toàn trên PC của bạn.
- **Bảo mật nhiều lớp:** chỉ cho phép thao tác trong `allowed_roots` do bạn khai báo, không mở cổng inbound/firewall trên PC (worker chủ động kết nối HTTPS ra ngoài), token chỉ lưu dạng băm SHA-256.

---

## Bắt đầu trong 3 phút

### Bước 1 — Tạo tài khoản (tặng 24 giờ dùng thử miễn phí)
1. Truy cập **[https://mcp.techboxcorp.id.vn/register](https://mcp.techboxcorp.id.vn/register)** để đăng ký bằng Email & Mật khẩu (hoặc đăng nhập GitHub).
2. Vào **Bảng điều khiển (`/dashboard`)** → bấm **`Tạo mã liên kết nhanh (1 lần)`** (hoặc **`+ Tạo PC thủ công`** nếu muốn tự cấu hình).

### Bước 2 — Tải và liên kết Worker trên PC của bạn
Yêu cầu: **Python 3.11+** (không cần cài thêm thư viện ngoài — chỉ dùng thư viện chuẩn của Python).

**Cách nhanh (1 lệnh với mã liên kết 1 lần):**
```powershell
git clone https://github.com/QuyenSteven/techbox-relay-worker.git
cd techbox-relay-worker
python -X utf8 setup_customer.py --code MA_LIEN_KET_CUA_BAN --name "PC Van phong"
```
Lệnh này tự tải 3 bộ skill (Superpowers, Graphify, Ponytail) từ GitHub, đổi mã liên kết lấy token riêng cho PC, lưu config an toàn và tạo lối tắt **Techbox Manager** trên Desktop.

**Cách thủ công (`install.ps1`) hoặc mở giao diện Desktop:**
```powershell
.\install.ps1
```
Hoặc chạy giao diện quản lý desktop **Techbox Manager** (Windows — có sẵn nút **Liên kết tài khoản** ngay trên thanh công cụ):
```powershell
python -X utf8 manager_ui.py
```

### Bước 3 — Kết nối ChatGPT / Claude
- Thêm MCP Connector với URL: **`https://mcp.techboxcorp.id.vn/mcp`**
- Bắt đầu chat tự nhiên: *"Kiểm tra trạng thái worker, đọc dự án của tôi, sửa lỗi ở file X và chạy bộ test."*

---

## Bảng giá

| Gói | Tốc độ gọi Worker | Giá | Thanh toán |
|---|---|---|---|
| **Gói Free** | **5 phút / 1 lần gọi** (dùng miễn phí lâu dài) | **0 đ** | Tự động áp dụng sau khi hết 24h dùng thử |
| **Dùng thử Pro** | Không giới hạn tốc độ (24 giờ) | **Miễn phí** | Tự động tặng ngay khi đăng ký |
| **Gói Pro Tháng** | **Không giới hạn tốc độ** (30 ngày / 2.592.000 giây) | **120.000 đ / tháng** | VietQR tự động gia hạn tại `/billing` |

---

## Kiến trúc vận hành

```text
[ ChatGPT / Claude Web ]  ──(HTTPS / MCP)──▶  [ Techbox Relay ]  ◀──(HTTPS outbound)──  [ PC Worker của bạn ]
     Nghĩ & lập kế hoạch                      mcp.techboxcorp.id.vn                     Đọc/sửa file, Build, Test, Git
```

---

## Liên kết hữu ích
- Trang chủ & Demo tương tác: **[https://mcp.techboxcorp.id.vn](https://mcp.techboxcorp.id.vn)**
- Bảng điều khiển & Gia hạn gói: **[https://mcp.techboxcorp.id.vn/dashboard](https://mcp.techboxcorp.id.vn/dashboard)**
- Giấy phép mã nguồn mở: [MIT License](LICENSE)

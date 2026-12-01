# Bộ nội dung quảng bá Techbox Relay (Promotion Kit)

Tài liệu này chứa sẵn các mẫu bài đăng, thông điệp ngắn và kịch bản video ngắn để bạn đăng ngay lên Facebook, LinkedIn, Cộng đồng Dev Việt Nam, Reddit / Hacker News và TikTok / YouTube Shorts.

---

## 1. Bài đăng Facebook / Group Lập trình Việt Nam (J2TEAM, Cộng đồng AI/Dev)

**Tiêu đề:** Mình vừa mở public **Techbox Relay Worker** — nối thẳng ChatGPT / Claude trên web xuống PC để đọc code, sửa file và chạy test thật!

Anh em hay dùng ChatGPT Plus / Claude Pro để code chắc đều từng ngán cảnh copy-paste hàng chục file qua lại, rồi chạy lỗi lại chụp màn hình gửi lên?

Mình vừa public mã nguồn client **Techbox Relay Worker** (Python thuần, 0 dependency ngoài, MIT License) để giải quyết đúng nỗi đau đó:
- **Chat nghĩ. Máy làm.** ChatGPT/Claude trên web ra kế hoạch; Worker trên PC của bạn tự đọc file, sửa code có kiểm tra hash chống ghi đè, chạy `pytest`/`npm test`/Git trong môi trường thật rồi trả kết quả về ngay trong khung chat.
- **Không tốn API token theo lượt:** tận dụng ngay gói ChatGPT/Claude web bạn đang có.
- **An toàn & minh bạch:** mã nguồn worker 100% open-source, chỉ thao tác trong thư mục `allowed_roots` bạn cấp phép, không mở port firewall.
- **Có bản dùng Free miễn phí vĩnh viễn** (gọi worker 5 phút / 1 lần) + tặng **24h dùng thử Pro không giới hạn** ngay khi đăng ký; nâng cấp Pro chỉ **120k/tháng** (VietQR tự động cộng 30 ngày).

👉 Xem demo trực quan & đăng ký dùng thử: https://mcp.techboxcorp.id.vn  
👉 Mã nguồn Worker công khai (GitHub): https://github.com/QuyenSteven/techbox-relay-worker

Anh em kéo về chạy thử rồi góp ý thêm tính năng nhé!

---

## 2. Bài đăng LinkedIn (Chuyên nghiệp, nhấn mạnh kiến trúc & bảo mật)

**ChatGPT & Claude think. Your machine executes.**

We just open-sourced **Techbox Relay Worker** (`MIT`), a lightweight, zero-dependency Python worker that bridges web AI chats (ChatGPT / Claude via Streamable HTTP MCP) directly to your local development workstation.

Why we built it:
1. **Zero copy-paste friction:** AI reads real files, applies hash-verified edits, and runs your actual test suites and Git workflows locally.
2. **Your code stays on your machine:** Outbound-only HTTPS polling, strict `allowed_roots` sandboxing, and SHA-256 hashed worker credentials.
3. **Multi-project Manager UI:** Run isolated project workers with clear pause/resume/privilege controls.

Try the interactive demo (24h free trial included): https://mcp.techboxcorp.id.vn  
Inspect & clone the open-source worker: https://github.com/QuyenSteven/techbox-relay-worker

#MCP #AIAgents #DeveloperTools #ChatGPT #Claude #OpenSource #Python

---

## 3. Bài đăng ngắn cho Reddit (r/LocalLLaMA, r/ClaudeAI, r/ChatGPTCoding) / Show HN

**Title:** Show HN: Techbox Relay Worker – Connect ChatGPT/Claude web to your local PC via MCP (open-source zero-dep Python worker)

Hi everyone,

I built **Techbox Relay** to let web-based AI chats (ChatGPT / Claude via Streamable HTTP MCP) read files, make hash-checked edits, and run real build/test commands on my local PC without copy-pasting or paying per-token API fees.

The client worker is now open-source under MIT:
- **Zero external dependencies** (Python 3.11+ stdlib only)
- **Outbound HTTPS only** (no port forwarding or public IP needed)
- **Scoped `allowed_roots`** + conflict-checked file edits
- **Desktop Manager** for managing per-project workers

Live demo & 24h trial: https://mcp.techboxcorp.id.vn  
Open-source worker repo: https://github.com/QuyenSteven/techbox-relay-worker

Feedback and security reviews are very welcome!

---

## 4. Kịch bản Video ngắn 45 giây (TikTok / Reels / YouTube Shorts)

- **0–5s (Hook):** *"Đừng copy-paste code từ ChatGPT về máy nữa — để ChatGPT tự sửa file và chạy test luôn trên PC của bạn!"*
- **5–15s (Demo trực diện):** Quay màn hình gõ 1 câu trong ChatGPT: *"Kiểm tra lỗi ở file X, sửa rồi chạy test"*. Hiện terminal Worker tự động nhận lệnh → đọc file → sửa → chạy test PASS.
- **15–30s (3 điểm ăn tiền):**
  1. Tận dụng ngay ChatGPT/Claude web đang dùng, không tốn tiền API theo token.
  2. Code nằm 100% trên máy bạn, chỉ mở đúng thư mục bạn cho phép.
  3. Mã nguồn Worker công khai trên GitHub, chạy bằng Python thuần cực nhẹ.
- **30–45s (CTA):** *"Vào `mcp.techboxcorp.id.vn` đăng ký dùng thử miễn phí 24 giờ, link GitHub mình để ở phần mô tả / bình luận!"*

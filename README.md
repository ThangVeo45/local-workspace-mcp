# Local Workspace Remote MCP Server

Remote MCP Server (chuẩn **Streamable HTTP** + **OAuth 2.1 DCR/PKCE** tích hợp sẵn) cho phép kết nối trực tiếp các nền tảng Web/Mobile AI (**Gemini Web & Mobile**, **ChatGPT Web**, **Claude Web**...) vào thư mục làm việc trên máy chủ Ubuntu/VPS hoặc máy cục bộ thông qua Reverse Tunnel (**Tailscale Funnel** miễn phí 0đ hoặc **Cloudflare Tunnel**).

---

## Điểm nổi bật

- **Chuẩn MCP Streamable HTTP & OAuth 2.1 tự thân:** Cài đặt bằng raw ASGI middleware (`OAuthASGIWrapper`, không dùng `BaseHTTPMiddleware` làm hỏng luồng SSE), hỗ trợ sẵn RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, Dynamic Client Registration (DCR), PKCE `S256` và lưu token băm `HMAC-SHA256` trong SQLite. Khi thêm vào Gemini Web chỉ cần dán duy nhất URL `https://<domain>/mcp`.
- **Hộp cát bảo mật đa lớp (`SandboxPolicy` + `bubblewrap`):**
  - Chặn tuyệt đối Path Traversal, Symlink vượt rào và tự động từ chối truy cập/che rỗng (`/dev/null`) các file nhạy cảm (`.env`, `*.key`, `*.pem`, `.ssh`, `.git/config`, `.git/hooks`).
  - **Linux / VPS (`MCP_EXEC_MODE=isolated`):** Cô lập lệnh chạy bên trong `bubblewrap` (`--unshare-all`, `--clearenv`, `--die-with-parent`, mặc định khóa mạng `isolated_network: false`, cơ chế *fail-closed* nếu thiếu `bwrap`).
  - **Windows / Local Dev (`MCP_EXEC_MODE=strict`):** Chạy `shell=False`, cấm mọi trình thông dịch trên máy thật, chỉ cho phép các subcommand `git` an toàn và khóa cứng các cờ vượt rào (`-C`, `-c`, `--git-dir`, `--work-tree`, `--ext-diff`...).
- **Hot-Reload `policy.json`:** Bật/tắt từng tool (ví dụ chuyển sang chế độ Read-Only), mở/khóa mạng sandbox (`isolated_network`) áp dụng tức thì ở request kế tiếp mà không cần khởi động lại server.
- **Tích hợp sẵn lớp Bản đồ Tri thức (Graphify Knowledge Index):** Truy vấn đồ thị kiến trúc dự án (`graphify-out/graph.json`) qua cổng lọc bảo mật mà không cần đọc tràn lan toàn bộ mã nguồn gây tốn token.

---

## Kiến trúc thư mục

```text
├── server.py               # Entrypoint ASGI, đăng ký 11 MCP tools & CLI (--check-bwrap, --revoke-all)
├── auth.py                 # Raw ASGI OAuth 2.1 Authorization Server (DCR, PKCE S256, CSRF, Rate-limit)
├── oauth_store.py          # SQLite WAL lưu trữ client/code/token băm HMAC-SHA256
├── sandbox.py              # Kiểm soát allowed_dirs, denied_patterns, hot-reload policy.json & audit log
├── runner.py               # Thực thi lệnh: isolated mode (Linux bubblewrap) & strict mode (Windows/local)
├── knowledge.py            # Cổng đọc & truy vấn đồ thị tri thức Graphify đã lọc bảo mật
├── config.py               # Nạp & kiểm tra biến môi trường (.env)
├── .env.example            # Mẫu cấu hình biến môi trường
├── policy.example.json     # Mẫu chính sách phân quyền sandbox
├── deploy/
│   ├── install_ubuntu.sh           # Script cài đặt tự động 1 lệnh trên Ubuntu 24.04 LTS (hỗ trợ multi-user)
│   ├── local-mcp.service.template  # Mẫu systemd unit chạy ngầm 24/7
│   └── SETUP_VPS.md                # Hướng dẫn triển khai chi tiết Ubuntu + Tailscale Funnel HTTPS 0đ
└── tests/                  # Bộ 67 bài kiểm thử đơn vị, tích hợp & negative security tests
```

---

## Danh sách 11 MCP Tools

| Nhóm | Tool | Chức năng |
| :--- | :--- | :--- |
| **File & Tìm kiếm** | `list_dir` | Duyệt cây thư mục trong phạm vi `allowed_dirs` (ẩn các thư mục trong `ignored_dirs`). |
| | `read_file` | Đọc nội dung file theo dải dòng (`start_line`, `end_line`), chặn file nhạy cảm & nhị phân quá giới hạn. |
| | `write_file` | Tạo mới hoặc ghi đè file văn bản UTF-8 trong `allowed_dirs`. |
| | `edit_file` | Thay thế chính xác đoạn văn bản (`old_text` -> `new_text`, kiểm tra khớp duy nhất). |
| | `search_files` | Tìm file theo mẫu tên (`glob`) trong workspace. |
| | `grep_text` | Tìm chuỗi hoặc biểu thức chính quy (`regex`) xuyên suốt các file văn bản được phép. |
| **Thực thi lệnh** | `run_command` | Chạy lệnh kiểm thử/git trong `allowed_dirs` (`isolated` qua `bubblewrap` trên Linux; `strict` trên Windows). |
| **Tri thức (Graphify)** | `workspace_brief` | Tóm tắt nhanh trạng thái dự án, các nút trung tâm (God Nodes) từ `graphify-out/graph.json` và tài liệu nền. |
| | `graph_query` | Tìm kiếm và duyệt đồ thị tri thức theo thuật toán `BFS` hoặc `DFS`. |
| | `graph_path` | Tìm đường liên kết ngắn nhất giữa 2 thực thể trong đồ thị (hoặc giải thích chi tiết 1 nút). |
| | `graph_rebuild` | Cập nhật lại đồ thị AST mã nguồn qua `graphify update` (nếu đã cài gói tùy chọn `graphifyy`). |

---

## Cài đặt nhanh

### 1. Chạy thử nghiệm trên máy cục bộ (Windows / macOS / Linux)

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate

pip install -r requirements.txt
```

1. Sao chép `.env.example` thành `.env`, tạo khóa bí mật tối thiểu 32 ký tự cho `MCP_SECRET_KEY`:
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
2. Sao chép `policy.example.json` thành `policy.json` và trỏ `allowed_dirs` tới thư mục dự án bạn muốn cấp quyền.
3. Khởi chạy server (mặc định lắng nghe tại `http://127.0.0.1:8000/mcp`):
   ```bash
   python server.py
   ```
4. Mở HTTPS tunnel tạm thời để test với Web AI (ví dụ dùng Cloudflare Quick Tunnel):
   ```bash
   cloudflared tunnel --url http://127.0.0.1:8000
   ```

### 2. Triển khai chạy 24/7 trên máy chủ Ubuntu 24.04 LTS (1 hoặc nhiều người dùng tách biệt)

Xem hướng dẫn từng bước đầy đủ tại [`deploy/SETUP_VPS.md`](deploy/SETUP_VPS.md). Tóm tắt lệnh cài tự động:

```bash
# Cài 1 instance mặc định (user: mcp, port: 8000)
sudo bash deploy/install_ubuntu.sh

# Hoặc cài nhiều instance cô lập hoàn toàn trên cùng 1 máy chủ cho nhiều người dùng:
sudo MCP_USER=mcp1 SERVICE_NAME=mcp1 MCP_PORT=8001 bash deploy/install_ubuntu.sh
sudo MCP_USER=mcp2 SERVICE_NAME=mcp2 MCP_PORT=8002 bash deploy/install_ubuntu.sh
```

---

## Quản trị & Kiểm thử

- **Chạy toàn bộ bộ kiểm thử (67 tests):**
  ```bash
  pip install pytest httpx
  pytest -q
  ```
- **Kiểm tra khả năng cô lập `bubblewrap` trên Linux:**
  ```bash
  python server.py --check-bwrap
  ```
- **Thu hồi khẩn cấp toàn bộ OAuth token đã cấp:**
  ```bash
  python server.py --revoke-all
  ```

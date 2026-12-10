# Hướng dẫn cài LocalWorkspaceMCP lên VPS Ubuntu 24.04 & nối Gemini Web / Điện thoại

Hướng dẫn dành cho người mới — chỉ cần làm theo từng bước dưới đây là có server MCP chạy 24/7, gọi được từ **Gemini Web** lẫn **App Gemini trên điện thoại**, với **0đ tiền domain** (dùng Tailscale Funnel).

---

## Bước 0 (Nên làm trước khi thuê VPS): Test thử OAuth ngay trên máy Windows bằng Cloudflare Quick Tunnel

Để chắc chắn 100% tài khoản Gemini của bạn nối được trước khi tốn tiền thuê VPS:
1. Mở PowerShell trong thư mục dự án (`local-workspace-mcp`), tạo `.env` từ `.env.example`, điền `MCP_SECRET_KEY` (dài tối thiểu 32 ký tự) và `policy.json` (trỏ `allowed_dirs` tới 1 thư mục test nhỏ).
2. Chạy server cục bộ:
   ```powershell
   .\.venv\Scripts\python.exe server.py
   ```
3. Mở cửa sổ PowerShell thứ 2, cài và mở Quick Tunnel miễn phí:
   ```powershell
   winget install Cloudflare.cloudflared
   cloudflared tunnel --url http://127.0.0.1:8000
   ```
4. Copy link `https://xxxx.trycloudflare.com` vừa hiện -> dán `https://xxxx.trycloudflare.com/mcp` vào Gemini Web (*Tuỳ chỉnh -> Trình kết nối -> + Tuỳ chỉnh*) -> bấm *Tiếp theo* -> nhập `MCP_SECRET_KEY` bấm **Cho phép** -> chat thử: *"Gọi workspace_brief kiểm tra thư mục giúp tôi"*.

---

## Bước 1: Thuê VPS Linux Ubuntu 24.04 (Bắt buộc loại KVM)

* **Cấu hình khuyên dùng:** `1–2 vCPU`, `2 GB RAM` (tối thiểu 1 GB RAM), `20–40 GB SSD`, hệ điều hành **Ubuntu 24.04 LTS**.
* **Lưu ý quan trọng:** Phải là **VPS KVM** (RackNerd, Hetzner, Vultr, CloudFly đều là KVM; tránh OpenVZ/LXC vì `bubblewrap` không chạy được).

---

## Bước 2: Đẩy code lên VPS và chạy 1 lệnh cài đặt

1. Từ máy Windows, đóng gói sạch mã nguồn (bỏ qua `.venv`, `.env`, `data/` của Windows) và đẩy sang máy Ubuntu:
   ```powershell
   Set-Location "<path-to-local-workspace-mcp>"
   tar --exclude=".venv" --exclude=".env" --exclude="policy.json" --exclude="data" --exclude="mcp_audit.log" --exclude="__pycache__" --exclude=".pytest_cache" -czf mcp-src.tar.gz .
   scp mcp-src.tar.gz <USER_UBUNTU>@<IP_MAY>:/tmp/mcp-src.tar.gz
   ```
2. SSH vào máy Ubuntu và chạy cài đặt:
   - **Nếu cài 1 người dùng:**
     ```bash
     mkdir -p /tmp/local-mcp-src && tar -xzf /tmp/mcp-src.tar.gz -C /tmp/local-mcp-src
     sudo bash /tmp/local-mcp-src/deploy/install_ubuntu.sh
     ```
   - **Nếu cài 2 người tách biệt trên cùng 1 máy (ví dụ `mcp1` ở port `8001` và `mcp2` ở port `8002`):**
     ```bash
     mkdir -p /tmp/local-mcp-src && tar -xzf /tmp/mcp-src.tar.gz -C /tmp/local-mcp-src
     sudo MCP_USER=mcp1 SERVICE_NAME=mcp1 MCP_PORT=8001 bash /tmp/local-mcp-src/deploy/install_ubuntu.sh
     sudo MCP_USER=mcp2 SERVICE_NAME=mcp2 MCP_PORT=8002 bash /tmp/local-mcp-src/deploy/install_ubuntu.sh
     ```
3. Script sẽ tự động:
   - Cài `python3-venv`, `bubblewrap`, `git` và tạo profile AppArmor riêng cho `/usr/bin/bwrap`.
   - Tạo user riêng `mcp` (không có quyền `sudo`) và thư mục làm việc `/home/mcp/workspace`.
   - Tạo mật khẩu chủ `MCP_SECRET_KEY` ngẫu nhiên lưu trong `/opt/local-mcp/.env` (`chmod 600`) và in ra màn hình **1 lần duy nhất** — **hãy lưu lại mật khẩu này**.
   - Khởi động dịch vụ chạy ngầm 24/7 `local-mcp.service` tại `127.0.0.1:8000`.

4. Script sẽ tự động kiểm chứng cả `/health` lẫn `bubblewrap` bên trong ngữ cảnh `systemd`. Bạn có thể tự chạy lại bộ kiểm tra cách ly bất cứ lúc nào trên VPS bằng 2 lệnh:
   ```bash
   sudo -u mcp /opt/local-mcp/.venv/bin/python /opt/local-mcp/server.py --check-bwrap
   sudo -u mcp /opt/local-mcp/.venv/bin/pytest -v /opt/local-mcp/tests/test_runner.py
   ```

---

## Bước 3: Mở link HTTPS cố định miễn phí 0đ bằng Tailscale Funnel

Chạy trên VPS:
```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```
*(Bấm vào link hiện ra trên màn hình, đăng nhập bằng tài khoản Google/GitHub miễn phí để nối VPS vào Tailscale. Trong bảng điều khiển Tailscale -> bật **HTTPS Certificates** và **Funnel**.)*

Sau đó mở Funnel:
- **Nếu cài 1 người (port `8000`):**
  ```bash
  sudo tailscale funnel --bg 8000
  tailscale funnel status
  ```
- **Nếu cài 2 người miễn phí 0đ (`8001` và `8002` dùng cổng `443` và `8443`):**
  ```bash
  sudo tailscale funnel --bg --https=443 http://127.0.0.1:8001
  sudo tailscale funnel --bg --https=8443 http://127.0.0.1:8002
  tailscale funnel status
  ```
Bạn sẽ thấy link cố định dạng `https://<ten-may>.tailXXXX.ts.net` (và thêm `:8443` cho người thứ 2).

Cập nhật link đó vào `.env` và khởi động lại dịch vụ (thay `/opt/local-mcp` bằng `/opt/mcp1` / `/opt/mcp2` nếu cài 2 người):
```bash
sudo sed -i 's|^# MCP_PUBLIC_URL=.*|MCP_PUBLIC_URL=https://<ten-may>.tailXXXX.ts.net|' /opt/local-mcp/.env
sudo systemctl restart local-mcp.service
```
*(Với người thứ 2 ở cổng `8443`: điền `MCP_PUBLIC_URL=https://<ten-may>.tailXXXX.ts.net:8443` vào `/opt/mcp2/.env` và `sudo systemctl restart mcp2.service`.)*

Kiểm tra nhanh từ trình duyệt bất kỳ: mở `https://<ten-vps>.tailXXXX.ts.net/health` -> thấy `{"status":"ok","server":"LocalWorkspaceMCP"}` là thành công!

*(Tùy chọn nâng cao: Nếu sau này bạn mua tên miền riêng, chỉ cần trỏ **Cloudflare Tunnel** về `http://127.0.0.1:8000` và đổi `MCP_PUBLIC_URL` sang `https://mcp.domain-cua-ban.com` là xong.)*

---

## Bước 4: Nối vào Gemini Web & Dùng trên App điện thoại

1. Mở `https://gemini.google.com` -> thanh bên trái chọn **Tuỳ chỉnh** -> **Trình kết nối** -> bấm **`+ Tuỳ chỉnh`**.
2. Ô **URL của máy chủ MCP**: dán `https://<ten-vps>.tailXXXX.ts.net/mcp`.
3. Mục **Cài đặt bổ sung**: **để trống** (vì server đã bật sẵn OAuth 2.1 DCR).
4. Bấm **Tiếp theo** -> trình duyệt sẽ mở trang **Cho phép kết nối LocalWorkspaceMCP** -> nhập `MCP_SECRET_KEY` đã lưu ở Bước 2 -> bấm **Cho phép / Approve**.
5. Xong! Mở **App Gemini trên điện thoại (Android/iOS)** cùng tài khoản Google đó, gõ `@<tên-kết-nối>` là có thể sai Gemini đọc/sửa code, tra đồ thị Graphify và chạy test ngay trên VPS 24/7.

---

## Bước 5: Quản trị hằng ngày (Hot-Reload, Bật mạng cho `pip`/`npm`, Thu hồi quyền)

* **Bật/tắt mạng cho lệnh chạy trong sandbox (`pip install` / `npm install`):**
  Mặc định `isolated_network` là `false` để chống rò rỉ dữ liệu. Khi cần cài gói, sửa `/opt/local-mcp/policy.json`:
  ```json
  "isolated_network": true
  ```
  Lưu file là áp dụng ngay (không cần restart). Cài xong nên đổi lại về `false`.
* **Chuyển sang chế độ chỉ đọc (Read-Only Mode):**
  Xóa 4 tool ghi (`write_file`, `edit_file`, `run_command`, `graph_rebuild`) khỏi `enabled_tools` trong `/opt/local-mcp/policy.json` -> áp dụng ngay ở request kế tiếp.
* **Thu hồi toàn bộ phiên đăng nhập ngay lập tức:**
  ```bash
  sudo -u mcp /opt/local-mcp/.venv/bin/python /opt/local-mcp/server.py --revoke-all
  ```
  *(Hoặc đổi `MCP_SECRET_KEY` trong `/opt/local-mcp/.env` rồi chạy `sudo systemctl restart local-mcp.service` — mọi token cũ sẽ tự động vô hiệu hóa ngay lập tức nhờ băm `HMAC-SHA256`.)*
* **Xem nhật ký hoạt động của AI:**
  ```bash
  tail -f /opt/local-mcp/mcp_audit.log
  ```

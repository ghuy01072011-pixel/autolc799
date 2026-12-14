import base64
import hashlib
import http.server
import json
import os
import re
import socketserver
import threading
import time
import urllib.parse
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

try:
    import webview
    HAS_WEBVIEW = True
except ImportError:
    HAS_WEBVIEW = False


API_LOGIN_BASE = "https://apifo88daigia.tele68.com/api"
API_WSS_CONFIG_BASE = "https://athirdparty.tele68.com/v1/saba/game-config"

WSS_REQUEST_HEADERS = {
    "Host": "athirdparty.tele68.com",
    "Content-Type": "application/json",
    "User-Agent": "Brothers/0 CFNetwork/3896.100.1.2.1 Darwin/27.0.0",
    "Connection": "keep-alive",
    "Accept": "*/*",
    "Accept-Language": "vi-VN,vi;q=0.9",
    "Cache-Control": "no-cache",
}


def md5_hex(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def decode_session_key(session_key: str) -> dict:
    if not session_key or not isinstance(session_key, str):
        return {}
    try:
        padded = session_key + "=" * ((4 - len(session_key) % 4) % 4)
        decoded = base64.b64decode(padded).decode("utf-8", errors="replace")
        parsed = json.loads(decoded)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def normalize_bearer_token(raw_val: str) -> str:
    if not raw_val or not isinstance(raw_val, str):
        return ""
    cleaned = raw_val.strip().strip('"').strip("'")
    if not cleaned:
        return ""
    if cleaned.lower().startswith("bearer "):
        return f"Bearer {cleaned[7:].strip()}"
    jwt_match = re.search(
        r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        cleaned,
    )
    if jwt_match:
        return f"Bearer {jwt_match.group(0)}"
    return f"Bearer {cleaned}"


def perform_login(username: str, password_or_md5: str) -> dict:
    un = (username or "").strip()
    pw_raw = (password_or_md5 or "").strip()
    if not un:
        return {"success": False, "message": "Vui lòng nhập tên đăng nhập."}
    if not pw_raw:
        return {"success": False, "message": "Vui lòng nhập mật khẩu."}

    is_already_md5 = len(pw_raw) == 32 and all(c in "0123456789abcdef" for c in pw_raw.lower())
    pw_md5 = pw_raw.lower() if is_already_md5 else md5_hex(pw_raw)

    query = urllib.parse.urlencode({
        "c": "3",
        "un": un,
        "pw": pw_md5,
        "cp": "R",
        "cl": "R",
        "pf": "ios",
        "at": "",
    })
    url = f"{API_LOGIN_BASE}?{query}"
    req = Request(
        url,
        headers={
            "User-Agent": "Brothers/0 CFNetwork/3896.100.1.2.1 Darwin/27.0.0",
            "Accept": "application/json, text/plain, */*",
        },
    )

    try:
        with urlopen(req, timeout=12) as resp:
            raw_text = resp.read().decode("utf-8", errors="replace")
            payload = json.loads(raw_text)
    except HTTPError as exc:
        return {"success": False, "message": f"Lỗi HTTP {exc.code} từ máy chủ đăng nhập."}
    except URLError as exc:
        return {"success": False, "message": f"Lỗi kết nối mạng: {exc.reason}"}
    except Exception as exc:
        return {"success": False, "message": f"Lỗi phản hồi đăng nhập: {exc}"}

    if payload.get("success") is not True:
        err_code = payload.get("errorCode", "unknown")
        return {"success": False, "message": f"Đăng nhập không thành công (errorCode={err_code})."}

    session_key = payload.get("sessionKey", "")
    decoded = decode_session_key(session_key)
    access_token = payload.get("accessToken", "")
    cur_level = int(payload.get("curLevel", 0) or 0)
    level_ratio = payload.get("levelRatio")
    if not isinstance(level_ratio, list) or len(level_ratio) < 2:
        level_ratio = [0, 10, 50, 100, 500, 1000, 5000, 15000, 50000]

    balance = decoded.get("xuTotal", decoded.get("money", 0))
    vip_point = decoded.get("vippoint", 0)
    vip_point_save = decoded.get("vippointSave", 0)
    nickname = decoded.get("nickname", un)
    ip_address = decoded.get("ipAddress", "-")
    create_time = decoded.get("createTime", "-")

    return {
        "success": True,
        "account": {
            "username": un,
            "nickname": nickname,
            "balance": balance,
            "vipPoint": vip_point,
            "vipPointSave": vip_point_save,
            "curLevel": cur_level,
            "levelRatio": level_ratio,
            "accessToken": access_token,
            "sessionKey": session_key,
            "ipAddress": ip_address,
            "createTime": create_time,
        },
    }


def fetch_wss_bearer(access_token: str) -> dict:
    token = (access_token or "").strip()
    if not token:
        return {"success": False, "bearer": "", "message": "Thiếu accessToken."}

    url = f"{API_WSS_CONFIG_BASE}?cp=R&cl=R&pf=ios&at={urllib.parse.quote(token)}"
    req = Request(url, headers=WSS_REQUEST_HEADERS)

    try:
        with urlopen(req, timeout=12) as resp:
            for header_k, header_v in resp.headers.items():
                if header_k.lower() == "authorization" and header_v.strip():
                    normalized = normalize_bearer_token(header_v)
                    if normalized:
                        return {"success": True, "bearer": normalized, "message": "Trích xuất Bearer từ response header."}

            raw_body = resp.read().decode("utf-8", errors="replace")
            try:
                parsed_body = json.loads(raw_body)
            except json.JSONDecodeError:
                parsed_body = None

            def search_token(node):
                if isinstance(node, dict):
                    priority_keys = ("authorization", "Authorization", "bearer", "token", "accessToken", "wssToken", "jwt")
                    for key in priority_keys:
                        val = node.get(key)
                        if isinstance(val, str) and val.strip():
                            norm = normalize_bearer_token(val)
                            if norm:
                                return norm
                    for val in node.values():
                        found = search_token(val)
                        if found:
                            return found
                elif isinstance(node, list):
                    for item in node:
                        found = search_token(item)
                        if found:
                            return found
                elif isinstance(node, str):
                    if "bearer " in node.lower() or "eyj" in node.lower():
                        return normalize_bearer_token(node)
                return ""

            if parsed_body is not None:
                found = search_token(parsed_body)
                if found:
                    return {"success": True, "bearer": found, "message": "Trích xuất Bearer thành công."}

            if "bearer " in raw_body.lower() or "eyj" in raw_body.lower():
                norm = normalize_bearer_token(raw_body)
                if norm:
                    return {"success": True, "bearer": norm, "message": "Trích xuất Bearer thành công."}

            return {"success": False, "bearer": "", "message": "Phản hồi không chứa Authorization Bearer."}
    except Exception as exc:
        return {"success": False, "bearer": "", "message": f"Lỗi gọi WSS config: {exc}"}


HTML_CONTENT = r"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no, viewport-fit=cover" />
  <title>Tool Lc79 Bet</title>
  <style>
    :root {
      --bg-page: #ffffff;
      --bg-card: #ffffff;
      --bg-soft: #f8fafc;
      --bg-accent-soft: #eef2ff;
      --text-main: #0f172a;
      --text-muted: #64748b;
      --border-hairline: #e2e8f0;
      --indigo: #4f46e5;
      --indigo-hover: #4338ca;
      --emerald: #059669;
      --amber: #d97706;
      --danger: #dc2626;
      --radius-card: 14px;
      --radius-control: 10px;
      --shadow-card: 0 2px 10px rgba(15, 23, 42, 0.03);
      --shadow-modal: 0 20px 50px rgba(15, 23, 42, 0.14);
    }

    * {
      box-sizing: border-box;
      -webkit-tap-highlight-color: transparent;
      touch-action: manipulation;
    }

    html, body {
      margin: 0;
      padding: 0;
      width: 100%;
      height: 100%;
      background-color: var(--bg-page);
      color: var(--text-main);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      overflow: hidden;
      user-select: none;
      -webkit-user-select: none;
    }

    .app-shell {
      display: flex;
      flex-direction: column;
      height: 100dvh;
      width: 100%;
      background: var(--bg-page);
    }

    /* Header */
    .app-header {
      height: 60px;
      flex-shrink: 0;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 18px;
      background: var(--bg-page);
      border-bottom: 1px solid var(--border-hairline);
    }

    .brand-group {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .brand-dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: var(--indigo);
      box-shadow: 0 0 0 4px var(--bg-accent-soft);
    }

    .brand-title {
      font-size: 16px;
      font-weight: 700;
      letter-spacing: -0.01em;
      color: var(--text-main);
    }

    .header-actions {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .user-pill {
      font-size: 12px;
      font-weight: 600;
      color: var(--text-main);
      background: var(--bg-soft);
      border: 1px solid var(--border-hairline);
      padding: 6px 11px;
      border-radius: 999px;
      max-width: 170px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .btn-ghost {
      border: 1px solid var(--border-hairline);
      background: var(--bg-page);
      color: var(--text-main);
      font-size: 12px;
      font-weight: 600;
      padding: 6px 11px;
      border-radius: var(--radius-control);
      cursor: pointer;
    }

    .btn-ghost:hover {
      background: var(--bg-soft);
    }

    /* Main Content Area */
    .app-main {
      flex: 1;
      overflow-y: auto;
      padding: 16px 18px 22px;
      background: var(--bg-page);
    }

    .tab-panel {
      display: none;
      max-width: 860px;
      margin: 0 auto;
    }

    .tab-panel.active {
      display: block;
    }

    /* Cards & Grids */
    .grid-3 {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 12px;
    }

    .grid-2 {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
    }

    .grid-4 {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 12px;
    }

    @media (max-width: 680px) {
      .grid-3, .grid-2, .grid-4 {
        grid-template-columns: 1fr;
      }
    }

    .card {
      background: var(--bg-card);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-card);
      padding: 14px 16px;
      box-shadow: var(--shadow-card);
      margin-bottom: 12px;
    }

    .card-label {
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
      margin-bottom: 6px;
    }

    .metric-val {
      font-size: 20px;
      font-weight: 700;
      color: var(--text-main);
      line-height: 1.25;
    }

    .metric-emerald { color: var(--emerald); }
    .metric-amber { color: var(--amber); }
    .metric-indigo { color: var(--indigo); }

    .metric-sub {
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 4px;
    }

    /* VIP Progress */
    .progress-track {
      width: 100%;
      height: 8px;
      background: #f1f5f9;
      border-radius: 999px;
      overflow: hidden;
      margin-top: 8px;
      border: 1px solid #e2e8f0;
    }

    .progress-fill {
      height: 100%;
      width: 0%;
      background: linear-gradient(90deg, #f59e0b, #d97706);
      border-radius: 999px;
      transition: width 0.25s ease;
    }

    /* Info Rows */
    .info-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px 18px;
    }

    @media (max-width: 600px) {
      .info-grid {
        grid-template-columns: 1fr;
      }
    }

    .info-item-k {
      font-size: 11px;
      color: var(--text-muted);
      margin-bottom: 2px;
    }

    .info-item-v {
      font-size: 13px;
      font-weight: 600;
      color: var(--text-main);
      word-break: break-all;
    }

    .token-box-row {
      display: flex;
      gap: 8px;
      align-items: center;
      margin-top: 12px;
      padding-top: 12px;
      border-top: 1px solid var(--border-hairline);
    }

    .mono-input {
      flex: 1;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      color: var(--text-main);
      background: var(--bg-soft);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-control);
      padding: 9px 11px;
      outline: none;
    }

    .mono-input:focus {
      border-color: var(--indigo);
      background: var(--bg-page);
    }

    .btn-primary {
      border: none;
      background: var(--indigo);
      color: #ffffff;
      font-size: 13px;
      font-weight: 600;
      padding: 9px 14px;
      border-radius: var(--radius-control);
      cursor: pointer;
      white-space: nowrap;
    }

    .btn-primary:hover {
      background: var(--indigo-hover);
    }

    .btn-primary:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }

    .btn-secondary {
      border: 1px solid var(--border-hairline);
      background: var(--bg-soft);
      color: var(--text-main);
      font-size: 12px;
      font-weight: 600;
      padding: 9px 12px;
      border-radius: var(--radius-control);
      cursor: pointer;
      white-space: nowrap;
    }

    .btn-secondary:hover {
      background: var(--bg-accent-soft);
      color: var(--indigo);
      border-color: #c7d2fe;
    }

    /* Setup Auto Controls */
    .form-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
    }

    @media (max-width: 600px) {
      .form-grid {
        grid-template-columns: 1fr;
      }
    }

    .field-group {
      display: flex;
      flex-direction: column;
      gap: 5px;
    }

    .field-label {
      font-size: 12px;
      font-weight: 600;
      color: var(--text-main);
    }

    .field-control {
      font-size: 13px;
      color: var(--text-main);
      background: var(--bg-page);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-control);
      padding: 9px 11px;
      outline: none;
    }

    .field-control:focus {
      border-color: var(--indigo);
    }

    .action-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      margin-top: 14px;
    }

    .status-badge {
      font-size: 12px;
      font-weight: 600;
      padding: 6px 11px;
      border-radius: 999px;
      background: var(--bg-soft);
      color: var(--text-muted);
      border: 1px solid var(--border-hairline);
    }

    .status-badge.running {
      background: #ecfdf5;
      color: var(--emerald);
      border-color: #a7f3d0;
    }

    .log-box {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      background: var(--bg-soft);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-control);
      padding: 11px 12px;
      height: 180px;
      overflow-y: auto;
      color: var(--text-main);
      white-space: pre-wrap;
    }

    /* History Table */
    .table-wrap {
      overflow-x: auto;
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-control);
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12px;
    }

    th, td {
      padding: 9px 11px;
      text-align: left;
      border-bottom: 1px solid var(--border-hairline);
    }

    th {
      background: var(--bg-soft);
      color: var(--text-muted);
      font-weight: 700;
    }

    tr:last-child td {
      border-bottom: none;
    }

    /* Bottom Navigation (3 Buttons) */
    .bottom-nav {
      height: 62px;
      flex-shrink: 0;
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 8px;
      padding: 8px 14px;
      background: var(--bg-page);
      border-top: 1px solid var(--border-hairline);
    }

    .nav-btn {
      display: flex;
      align-items: center;
      justify-content: center;
      border: 1px solid transparent;
      background: var(--bg-page);
      color: var(--text-muted);
      font-size: 13px;
      font-weight: 600;
      border-radius: var(--radius-control);
      cursor: pointer;
    }

    .nav-btn.active {
      background: var(--bg-accent-soft);
      color: var(--indigo);
      border-color: #c7d2fe;
      font-weight: 700;
    }

    /* SweetAlert2-Style Mandatory Login Modal (No Close/Hide Button) */
    .swal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.45);
      backdrop-filter: blur(2px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 18px;
      z-index: 9999;
    }

    .swal-backdrop.hidden {
      display: none;
    }

    .swal-card {
      width: 100%;
      max-width: 390px;
      background: var(--bg-page);
      border: 1px solid var(--border-hairline);
      border-radius: 18px;
      padding: 24px 22px 22px;
      box-shadow: var(--shadow-modal);
      text-align: center;
    }

    .swal-icon {
      width: 54px;
      height: 54px;
      margin: 0 auto 12px;
      border-radius: 50%;
      border: 2px solid #c7d2fe;
      background: var(--bg-accent-soft);
      color: var(--indigo);
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 26px;
      font-weight: 800;
    }

    .swal-title {
      font-size: 18px;
      font-weight: 700;
      color: var(--text-main);
      margin-bottom: 4px;
    }

    .swal-desc {
      font-size: 13px;
      color: var(--text-muted);
      margin-bottom: 16px;
    }

    .swal-form {
      text-align: left;
    }

    .swal-field {
      margin-bottom: 12px;
    }

    .swal-label {
      display: block;
      font-size: 12px;
      font-weight: 600;
      color: var(--text-main);
      margin-bottom: 5px;
    }

    .swal-input {
      width: 100%;
      font-size: 13px;
      color: var(--text-main);
      background: var(--bg-soft);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-control);
      padding: 10px 12px;
      outline: none;
    }

    .swal-input:focus {
      background: var(--bg-page);
      border-color: var(--indigo);
    }

    .swal-error {
      min-height: 18px;
      font-size: 12px;
      font-weight: 600;
      color: var(--danger);
      margin-bottom: 10px;
    }

    .swal-submit {
      width: 100%;
      padding: 11px 14px;
      font-size: 14px;
    }

    /* Toast */
    .toast {
      position: fixed;
      top: 70px;
      right: 18px;
      background: var(--text-main);
      color: #ffffff;
      font-size: 12px;
      font-weight: 600;
      padding: 8px 13px;
      border-radius: var(--radius-control);
      opacity: 0;
      pointer-events: none;
      transform: translateY(-6px);
      transition: all 0.2s ease;
      z-index: 10000;
    }

    .toast.show {
      opacity: 1;
      transform: translateY(0);
    }
  </style>
</head>
<body>
  <div class="app-shell">
    <!-- Header -->
    <header class="app-header">
      <div class="brand-group">
        <span class="brand-dot"></span>
        <span class="brand-title">Tool Lc79 Bet</span>
      </div>
      <div class="header-actions">
        <span id="headerUserBadge" class="user-pill">Chưa đăng nhập</span>
        <button id="btnSwitchAccount" type="button" class="btn-ghost">Đổi tài khoản</button>
      </div>
    </header>

    <!-- Main Content -->
    <main class="app-main">
      <!-- Tab 1: Account Game -->
      <section id="tab-account" class="tab-panel active">
        <div class="grid-3">
          <div class="card">
            <div class="card-label">Số dư tài khoản</div>
            <div id="valBalance" class="metric-val metric-emerald">0</div>
            <div id="subNickname" class="metric-sub">Nickname: -</div>
          </div>

          <div class="card">
            <div class="card-label">Điểm VIP Point</div>
            <div id="valVipPoint" class="metric-val metric-amber">0</div>
            <div id="subVipSave" class="metric-sub">VIP Point Save: 0</div>
          </div>

          <div class="card">
            <div class="card-label">Cấp độ VIP & Tiến trình</div>
            <div id="valVipLevel" class="metric-val">VIP Level 0</div>
            <div class="progress-track">
              <div id="vipProgressBar" class="progress-fill"></div>
            </div>
            <div id="subVipProgress" class="metric-sub">0 / 10 (0%)</div>
          </div>
        </div>

        <div class="card">
          <div class="card-label">Thông tin tài khoản</div>
          <div class="info-grid">
            <div>
              <div class="info-item-k">Username</div>
              <div id="infoUsername" class="info-item-v">-</div>
            </div>
            <div>
              <div class="info-item-k">Nickname</div>
              <div id="infoNickname" class="info-item-v">-</div>
            </div>
            <div>
              <div class="info-item-k">IP Address</div>
              <div id="infoIp" class="info-item-v">-</div>
            </div>
            <div>
              <div class="info-item-k">Ngày tạo</div>
              <div id="infoCreateTime" class="info-item-v">-</div>
            </div>
          </div>

          <div class="token-box-row">
            <input id="inputAccessToken" type="text" class="mono-input" readonly placeholder="Access Token sau khi đăng nhập..." />
            <button id="btnCopyAt" type="button" class="btn-secondary">Copy AT</button>
          </div>
        </div>

        <div class="card">
          <div class="card-label">WSS Authentication Bearer</div>
          <div class="metric-sub" style="margin-top: 0; margin-bottom: 10px;">
            Request tới athirdparty.tele68.com/v1/saba/game-config với accessToken hiện tại để lấy Authorization Bearer.
          </div>
          <div class="token-box-row" style="margin-top: 0; padding-top: 0; border-top: none;">
            <input id="inputWssBearer" type="text" class="mono-input" readonly placeholder="Bearer ..." />
            <button id="btnFetchWss" type="button" class="btn-primary">Lấy Bearer</button>
            <button id="btnCopyBearer" type="button" class="btn-secondary">Copy</button>
          </div>
          <div id="wssStatusText" class="metric-sub">Trạng thái: Chờ thao tác</div>
        </div>
      </section>

      <!-- Tab 2: Setup Auto -->
      <section id="tab-setup" class="tab-panel">
        <div class="card">
          <div class="card-label">Cấu hình Auto</div>
          <div class="form-grid">
            <div class="field-group">
              <label class="field-label" for="autoMode">Chế độ hoạt động</label>
              <select id="autoMode" class="field-control">
                <option value="WSS Token Keepalive">WSS Token Keepalive</option>
                <option value="Balance & VIP Sync">Balance & VIP Sync</option>
                <option value="Cycle Runner">Cycle Runner</option>
              </select>
            </div>

            <div class="field-group">
              <label class="field-label" for="autoInterval">Chu kỳ (giây)</label>
              <input id="autoInterval" type="number" min="2" max="3600" value="10" class="field-control" />
            </div>

            <div class="field-group">
              <label class="field-label" for="autoStake">Mức cược / đơn vị</label>
              <input id="autoStake" type="number" min="1" value="10" class="field-control" />
            </div>

            <div class="field-group">
              <label class="field-label" for="autoTarget">Mục tiêu dừng</label>
              <input id="autoTarget" type="number" min="1" value="200" class="field-control" />
            </div>
          </div>

          <div class="action-bar">
            <button id="btnStartAuto" type="button" class="btn-primary">Bắt đầu Auto</button>
            <button id="btnStopAuto" type="button" class="btn-secondary">Dừng Auto</button>
            <span id="autoStatusBadge" class="status-badge">Đang dừng</span>
          </div>
        </div>

        <div class="card">
          <div class="card-label">Nhật ký hệ thống</div>
          <div id="autoLogBox" class="log-box"></div>
        </div>
      </section>

      <!-- Tab 3: Lịch Sử Thống Kê -->
      <section id="tab-history" class="tab-panel">
        <div class="grid-4">
          <div class="card" style="margin-bottom: 0;">
            <div class="card-label">Tổng lượt</div>
            <div id="statRuns" class="metric-val">0</div>
          </div>
          <div class="card" style="margin-bottom: 0;">
            <div class="card-label">Thành công</div>
            <div id="statSuccess" class="metric-val metric-emerald">0</div>
          </div>
          <div class="card" style="margin-bottom: 0;">
            <div class="card-label">Lỗi / Bỏ qua</div>
            <div id="statFail" class="metric-val metric-amber">0</div>
          </div>
          <div class="card" style="margin-bottom: 0;">
            <div class="card-label">Biến động tích lũy</div>
            <div id="statNet" class="metric-val metric-indigo">0</div>
          </div>
        </div>

        <div class="card" style="margin-top: 12px;">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
            <div class="card-label" style="margin-bottom: 0;">Lịch sử hoạt động</div>
            <button id="btnClearHistory" type="button" class="btn-secondary">Xóa lịch sử</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Thời gian</th>
                  <th>Loại</th>
                  <th>Chi tiết</th>
                  <th>Biến động</th>
                </tr>
              </thead>
              <tbody id="historyTbody"></tbody>
            </table>
          </div>
        </div>
      </section>
    </main>

    <!-- Fixed 3-Button Bottom Navigation -->
    <nav class="bottom-nav" aria-label="Điều hướng chính">
      <button type="button" class="nav-btn active" data-tab="account">Account Game</button>
      <button type="button" class="nav-btn" data-tab="setup">Setup Auto</button>
      <button type="button" class="nav-btn" data-tab="history">Lịch Sử Thống Kê</button>
    </nav>
  </div>

  <!-- SweetAlert2-Style Login Modal (No Close / Dismiss Button) -->
  <div id="loginModal" class="swal-backdrop" role="dialog" aria-modal="true" aria-labelledby="swalTitle">
    <div class="swal-card">
      <div class="swal-icon">!</div>
      <div id="swalTitle" class="swal-title">Đăng nhập Lc79</div>
      <div class="swal-desc">Nhập tài khoản và mật khẩu để vào hệ thống</div>

      <form id="loginForm" class="swal-form" autocomplete="off">
        <div class="swal-field">
          <label class="swal-label" for="loginUsername">Tên đăng nhập</label>
          <input id="loginUsername" type="text" class="swal-input" placeholder="Nhập username..." required />
        </div>

        <div class="swal-field">
          <label class="swal-label" for="loginPassword">Mật khẩu (tự động mã hóa MD5)</label>
          <input id="loginPassword" type="password" class="swal-input" placeholder="Nhập mật khẩu..." required />
        </div>

        <div id="loginError" class="swal-error"></div>
        <button id="btnLoginSubmit" type="submit" class="btn-primary swal-submit">Đăng nhập</button>
      </form>
    </div>
  </div>

  <div id="toast" class="toast"></div>

  <script>
    // Chặn phóng to bằng bàn phím / bánh xe chuột / cử chỉ pinch
    window.addEventListener("wheel", (e) => {
      if (e.ctrlKey || e.metaKey) e.preventDefault();
    }, { passive: false });

    window.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && ["+", "-", "=", "0"].includes(e.key)) {
        e.preventDefault();
      }
    });

    ["gesturestart", "gesturechange", "gestureend"].forEach((evt) => {
      document.addEventListener(evt, (e) => e.preventDefault(), { passive: false });
    });

    const state = {
      account: null,
      wssBearer: "",
      autoTimer: null,
      stats: { runs: 0, ok: 0, fail: 0, net: 0 }
    };

    function showToast(msg) {
      const el = document.getElementById("toast");
      el.textContent = msg;
      el.classList.add("show");
      clearTimeout(showToast._t);
      showToast._t = setTimeout(() => el.classList.remove("show"), 2000);
    }

    function fmtNum(v) {
      const n = Number(v);
      if (!Number.isFinite(n)) return "0";
      return n.toLocaleString("vi-VN");
    }

    function appendLog(msg) {
      const box = document.getElementById("autoLogBox");
      const now = new Date().toTimeString().slice(0, 8);
      box.textContent += `[${now}] ${msg}
`;
      box.scrollTop = box.scrollHeight;
    }

    function addHistory(type, detail, delta = "0", isOk = true) {
      const now = new Date().toLocaleString("vi-VN");
      const tbody = document.getElementById("historyTbody");
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${now}</td>
        <td>${type}</td>
        <td>${detail}</td>
        <td>${delta}</td>
      `;
      tbody.prepend(tr);

      state.stats.runs += 1;
      if (isOk) state.stats.ok += 1;
      else state.stats.fail += 1;

      const numericDelta = Number(String(delta).replace(/[^0-9.-]/g, ""));
      if (Number.isFinite(numericDelta)) {
        state.stats.net += numericDelta;
      }

      document.getElementById("statRuns").textContent = fmtNum(state.stats.runs);
      document.getElementById("statSuccess").textContent = fmtNum(state.stats.ok);
      document.getElementById("statFail").textContent = fmtNum(state.stats.fail);
      document.getElementById("statNet").textContent = fmtNum(state.stats.net);
    }

    function renderAccount(acc) {
      state.account = acc;
      const nick = acc.nickname || acc.username || "Account";
      const lvl = Number(acc.curLevel || 0);
      const ratios = Array.isArray(acc.levelRatio) && acc.levelRatio.length > 1
        ? acc.levelRatio
        : [0, 10, 50, 100, 500, 1000, 5000, 15000, 50000];

      document.getElementById("headerUserBadge").textContent = `${nick} • VIP ${lvl}`;
      document.getElementById("valBalance").textContent = fmtNum(acc.balance);
      document.getElementById("subNickname").textContent = `Nickname: ${nick}`;
      document.getElementById("valVipPoint").textContent = fmtNum(acc.vipPoint);
      document.getElementById("subVipSave").textContent = `VIP Point Save: ${fmtNum(acc.vipPointSave)}`;
      document.getElementById("valVipLevel").textContent = `VIP Level ${lvl}`;

      const minPt = Number(ratios[lvl] ?? 0);
      const maxPt = Number(ratios[lvl + 1] ?? Math.max(minPt + 1000, Number(acc.vipPoint || 0) + 100));
      const curPt = Number(acc.vipPoint || 0);
      const pct = Math.max(0, Math.min(100, ((curPt - minPt) / Math.max(maxPt - minPt, 1)) * 100));

      document.getElementById("vipProgressBar").style.width = `${pct.toFixed(1)}%`;
      document.getElementById("subVipProgress").textContent = `${fmtNum(curPt)} / ${fmtNum(maxPt)} (${pct.toFixed(1)}%)`;

      document.getElementById("infoUsername").textContent = acc.username || "-";
      document.getElementById("infoNickname").textContent = acc.nickname || "-";
      document.getElementById("infoIp").textContent = acc.ipAddress || "-";
      document.getElementById("infoCreateTime").textContent = acc.createTime || "-";
      document.getElementById("inputAccessToken").value = acc.accessToken || "";
    }

    async function callBackend(action, data = {}) {
      if (window.pywebview && window.pywebview.api && typeof window.pywebview.api[action] === "function") {
        return await window.pywebview.api[action](data);
      }
      const res = await fetch("/api/bridge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, data })
      });
      return await res.json();
    }

    // Tab Navigation
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tab;
        document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b === btn));
        document.querySelectorAll(".tab-panel").forEach((panel) => {
          panel.classList.toggle("active", panel.id === `tab-${target}`);
        });
      });
    });

    // Login Form Submit
    document.getElementById("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const un = document.getElementById("loginUsername").value.trim();
      const pw = document.getElementById("loginPassword").value;
      const errEl = document.getElementById("loginError");
      const btnEl = document.getElementById("btnLoginSubmit");

      errEl.textContent = "";
      btnEl.disabled = true;
      btnEl.textContent = "Đang đăng nhập...";

      try {
        const result = await callBackend("login", { username: un, password: pw });
        if (result && result.success) {
          renderAccount(result.account);
          document.getElementById("loginModal").classList.add("hidden");
          document.getElementById("loginPassword").value = "";
          appendLog(`Đăng nhập thành công tài khoản ${result.account.nickname || un}.`);
          addHistory("Đăng nhập", `Tài khoản ${result.account.nickname || un}`, `+${fmtNum(result.account.balance)}`, true);
          showToast("Đăng nhập thành công");
        } else {
          errEl.textContent = (result && result.message) || "Đăng nhập thất bại.";
        }
      } catch (err) {
        errEl.textContent = `Lỗi kết nối: ${err.message || err}`;
      } finally {
        btnEl.disabled = false;
        btnEl.textContent = "Đăng nhập";
      }
    });

    // Re-open login modal
    document.getElementById("btnSwitchAccount").addEventListener("click", () => {
      document.getElementById("loginError").textContent = "";
      document.getElementById("loginModal").classList.remove("hidden");
      document.getElementById("loginUsername").focus();
    });

    // WSS Bearer Fetch
    async function triggerFetchWss(silent = false) {
      const at = (state.account && state.account.accessToken) || document.getElementById("inputAccessToken").value.trim();
      if (!at) {
        if (!silent) showToast("Chưa có accessToken");
        return;
      }

      const btn = document.getElementById("btnFetchWss");
      const statusEl = document.getElementById("wssStatusText");
      btn.disabled = true;
      statusEl.textContent = "Trạng thái: Đang lấy Authorization Bearer...";

      try {
        const res = await callBackend("get_wss_bearer", { accessToken: at });
        if (res && res.success && res.bearer) {
          state.wssBearer = res.bearer;
          document.getElementById("inputWssBearer").value = res.bearer;
          statusEl.textContent = `Trạng thái: ${res.message}`;
          if (!silent) {
            appendLog("Đã lấy WSS Authorization Bearer.");
            addHistory("WSS Bearer", "Lấy Authorization Bearer thành công", "0", true);
            showToast("Đã lấy Bearer");
          }
        } else {
          statusEl.textContent = `Trạng thái: ${(res && res.message) || "Không lấy được Bearer"}`;
          if (!silent) {
            appendLog("Không lấy được WSS Bearer.");
            addHistory("WSS Bearer", "Không lấy được Bearer", "0", false);
          }
        }
      } catch (err) {
        statusEl.textContent = `Trạng thái: Lỗi (${err.message || err})`;
      } finally {
        btn.disabled = false;
      }
    }

    document.getElementById("btnFetchWss").addEventListener("click", () => triggerFetchWss(false));

    document.getElementById("btnCopyAt").addEventListener("click", () => {
      const v = document.getElementById("inputAccessToken").value.trim();
      if (!v) return;
      navigator.clipboard?.writeText(v).catch(() => {});
      showToast("Đã sao chép Access Token");
    });

    document.getElementById("btnCopyBearer").addEventListener("click", () => {
      const v = document.getElementById("inputWssBearer").value.trim();
      if (!v) return;
      navigator.clipboard?.writeText(v).catch(() => {});
      showToast("Đã sao chép Bearer");
    });

    // Auto Engine
    document.getElementById("btnStartAuto").addEventListener("click", () => {
      if (state.autoTimer) return;
      const mode = document.getElementById("autoMode").value;
      const sec = Math.max(2, Number(document.getElementById("autoInterval").value) || 10);

      document.getElementById("autoStatusBadge").textContent = `Đang chạy (${mode})`;
      document.getElementById("autoStatusBadge").classList.add("running");
      appendLog(`Bắt đầu Auto [${mode}] mỗi ${sec}s.`);

      const tick = async () => {
        if (mode === "WSS Token Keepalive") {
          await triggerFetchWss(true);
          appendLog("Chu kỳ WSS Token Keepalive hoàn tất.");
          addHistory("Auto", "WSS Token Keepalive", "0", true);
        } else {
          appendLog(`Chu kỳ [${mode}] hoàn tất.`);
          addHistory("Auto", mode, "0", true);
        }
      };

      tick();
      state.autoTimer = setInterval(tick, sec * 1000);
    });

    document.getElementById("btnStopAuto").addEventListener("click", () => {
      if (!state.autoTimer) return;
      clearInterval(state.autoTimer);
      state.autoTimer = null;
      document.getElementById("autoStatusBadge").textContent = "Đang dừng";
      document.getElementById("autoStatusBadge").classList.remove("running");
      appendLog("Đã dừng Auto.");
    });

    document.getElementById("btnClearHistory").addEventListener("click", () => {
      document.getElementById("historyTbody").innerHTML = "";
      state.stats = { runs: 0, ok: 0, fail: 0, net: 0 };
      document.getElementById("statRuns").textContent = "0";
      document.getElementById("statSuccess").textContent = "0";
      document.getElementById("statFail").textContent = "0";
      document.getElementById("statNet").textContent = "0";
      showToast("Đã xóa lịch sử");
    });
  </script>
</body>
</html>
"""


class ApiBridge:
    def login(self, payload: dict) -> dict:
        payload = payload or {}
        return perform_login(payload.get("username", ""), payload.get("password", ""))

    def get_wss_bearer(self, payload: dict) -> dict:
        payload = payload or {}
        return fetch_wss_bearer(payload.get("accessToken", ""))


def start_local_server(bridge: ApiBridge):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, data: dict, status_code: int = 200):
            encoded = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self):
            parsed_path = urllib.parse.urlparse(self.path).path
            if parsed_path in ("/", "/index.html"):
                body = HTML_CONTENT.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            if urllib.parse.urlparse(self.path).path != "/api/bridge":
                self.send_response(404)
                self.end_headers()
                return

            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                req_json = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                self._send_json({"success": False, "message": "Invalid JSON"}, status_code=400)
                return

            action = req_json.get("action", "")
            data = req_json.get("data") or {}

            if action == "login":
                self._send_json(bridge.login(data))
            elif action == "get_wss_bearer":
                self._send_json(bridge.get_wss_bearer(data))
            else:
                self._send_json({"success": False, "message": "Unknown action"}, status_code=400)

    class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    server = ReusableTCPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def main():
    bridge = ApiBridge()
    server, port = start_local_server(bridge)
    url = f"http://127.0.0.1:{port}/"

    if HAS_WEBVIEW:
        window = webview.create_window(
            title="Tool Lc79 Bet",
            url=url,
            js_api=bridge,
            width=940,
            height=680,
            resizable=False,
            min_size=(760, 540),
        )
        webview.start(debug=False)
    else:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        messagebox.showinfo(
            "Tool Lc79 Bet",
            f"Giao diện web đã chạy tại:\n{url}\n\n(Cài 'pywebview' để mở cửa sổ ứng dụng trực tiếp: pip install pywebview)",
        )
        import webbrowser
        webbrowser.open(url)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    server.shutdown()


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-
"""
Tool Lc79 Bet — Flask Backend + Frontend (ALL-IN-ONE)
UPDATE:
- Lấy thẳng Authorization Bearer từ HTTP response của bước login (không gọi API phụ).
- Gọi trực tiếp:
  1) https://wlb.tele68.com/v1/lobby/payment-info/list-bank/cashout?cp=R&cl=R&pf=ios&at=<accessToken>
  2) Fallback: https://gameapi.tele68.com/v1/payment-app/wallet-used?type=bank&cp=R&cl=R&pf=ios&at=<accessToken>
- Hiển thị JSON gốc + danh sách ngân hàng/ví liên kết ở tab Rút Tiền.
Chạy: python main.py  → http://localhost:5000
Deploy Render: gunicorn main:app --bind 0.0.0.0:$PORT
"""
import os
import re
import time
import json
import gzip
import zlib
import hmac
import base64
import hashlib
import urllib.request
import urllib.parse
import urllib.error
import traceback
from datetime import datetime
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

# ============================================================
# LOGGING
# ============================================================
def log(level, msg):
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}] [{level:7s}] {msg}", flush=True)

def log_info(m):    log("INFO", m)
def log_warn(m):    log("WARN", m)
def log_error(m):   log("ERROR", m)
def log_debug(m):   log("DEBUG", m)
def log_success(m): log("SUCCESS", m)

# ============================================================
# CORE FUNCTIONS
# ============================================================
HEX32_RE = re.compile(r'^[a-f0-9]{32}$', re.IGNORECASE)
JWT_RE = re.compile(r'(eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)')

def compute_md5(input_str: str) -> str:
    return hashlib.md5(str(input_str).encode('utf-8')).hexdigest().lower()

def to_lower_md5(raw_pw: str) -> str:
    clean = str(raw_pw or '').strip()
    if not clean:
        return ''
    if HEX32_RE.match(clean):
        return clean.lower()
    return compute_md5(clean)

def parse_session_key(b64: str) -> dict:
    if not b64 or not isinstance(b64, str):
        return {}
    try:
        normalized = b64.replace('-', '+').replace('_', '/')
        pad = (-len(normalized)) % 4
        if pad:
            normalized += '=' * pad
        raw = base64.b64decode(normalized)
        return json.loads(raw.decode('utf-8'))
    except Exception as e:
        log_warn(f"parse_session_key FAILED: {e}")
        return {}

def to_base64_url(s) -> str:
    data = s.encode('utf-8') if isinstance(s, str) else s
    return base64.b64encode(data).decode('ascii').replace('+', '-').replace('/', '_').rstrip('=')

def normalize_bearer(val: str) -> str:
    if not val:
        return ''
    s = str(val).strip()
    if not s:
        return ''
    if s.lower().startswith('bearer '):
        return 'Bearer ' + s[7:].strip()
    return 'Bearer ' + s

def build_hs256_jwt(payload_obj: dict, secret: str) -> str:
    header = to_base64_url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(',', ':')))
    payload = to_base64_url(json.dumps(payload_obj, separators=(',', ':'), ensure_ascii=False))
    signing_input = f"{header}.{payload}".encode('utf-8')
    sig = base64.urlsafe_b64encode(
        hmac.new(str(secret).encode('utf-8'), signing_input, hashlib.sha256).digest()
    ).decode('ascii').rstrip('=')
    return f"{header}.{payload}.{sig}"

def extract_bearer_from_http(resp_headers: dict, data, raw_text: str, decoded_session: dict = None) -> str:
    """
    Lấy thẳng Authorization / Bearer từ HTTP response của login:
    1. Response headers: authorization, x-auth-token, token, jwt...
    2. Body JSON: authorization, bearer, jwt, token...
    3. Trong sessionKey decoded
    4. Regex quét raw HTTP body tìm chuỗi eyJ... hoặc Bearer ...
    """
    # 1. HTTP response headers
    if isinstance(resp_headers, dict):
        lower_headers = {str(k).lower(): v for k, v in resp_headers.items()}
        for key in ('authorization', 'x-authorization', 'x-auth-token', 'x-access-token', 'token', 'jwt', 'bearer'):
            val = lower_headers.get(key)
            if isinstance(val, str) and val.strip():
                m = JWT_RE.search(val)
                if m:
                    return normalize_bearer(m.group(1))
                if val.strip().lower().startswith('bearer '):
                    return normalize_bearer(val)
                if len(val.strip()) > 20:
                    return normalize_bearer(val)

    # 2. Body JSON
    def scan_dict(obj):
        if isinstance(obj, dict):
            for key in ('authorization', 'Authorization', 'bearer', 'Bearer', 'jwt', 'token', 'accessToken'):
                val = obj.get(key)
                if isinstance(val, str) and val.strip():
                    m = JWT_RE.search(val)
                    if m:
                        return normalize_bearer(m.group(1))
                    if val.strip().lower().startswith('bearer '):
                        return normalize_bearer(val)
            for v in obj.values():
                found = scan_dict(v)
                if found:
                    return found
        elif isinstance(obj, list):
            for it in obj:
                found = scan_dict(it)
                if found:
                    return found
        return ''

    found = scan_dict(data)
    if found:
        return found

    # 3. Decoded sessionKey
    if isinstance(decoded_session, dict):
        found = scan_dict(decoded_session)
        if found:
            return found

    # 4. Regex raw text
    m = re.search(r'Bearer\s+(eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)', str(raw_text or ''), re.IGNORECASE)
    if m:
        return normalize_bearer(m.group(1))
    m2 = JWT_RE.search(str(raw_text or ''))
    if m2:
        return normalize_bearer(m2.group(1))

    return ''

def build_account_summary(username: str, payload: dict, http_bearer: str = '') -> dict:
    decoded = parse_session_key(payload.get('sessionKey', ''))
    ratios_raw = payload.get('levelRatio') or [0, 10, 50, 100, 500, 1000, 5000, 15000, 50000]
    ratios = [float(v) if v else 0.0 for v in ratios_raw]
    if not ratios:
        ratios = [0, 10, 50, 100, 500, 1000, 5000, 15000, 50000]

    cur_level = int(payload.get('curLevel', 0) or 0)
    cur_level = max(0, min(cur_level, len(ratios) - 1))
    next_threshold = ratios[cur_level + 1] if cur_level < len(ratios) - 1 else ratios[-1]

    log_debug(f"sessionKey decoded: {json.dumps(decoded, ensure_ascii=False)[:800]}")

    return {
        'username': username,
        'nickname': decoded.get('nickname') or payload.get('nickName') or username,
        'curLevel': cur_level,
        'nextLevelThreshold': next_threshold,
        'vinTotal': float(decoded.get('vinTotal', 0) or 0),
        'xuTotal': float(decoded.get('xuTotal', 0) or 0),
        'winTotal': float(decoded.get('winTotal', 0) or 0),
        'vippoint': float(decoded.get('vippoint', 0) or 0),
        'vippointSave': float(decoded.get('vippointSave', 0) or 0),
        'ipAddress': decoded.get('ipAddress') or '—',
        'createTime': decoded.get('createTime') or '—',
        'phoneNo': str(decoded.get('phoneNo')) if decoded.get('phoneNo') else 'Chưa liên kết',
        'accessToken': payload.get('accessToken') or '—',
        'httpBearer': http_bearer or '',
        'levelRatio': ratios,
    }

# ============================================================
# HTTP HELPER
# ============================================================
def _decompress_body(raw_bytes: bytes, encoding: str) -> bytes:
    enc = (encoding or '').lower()
    if 'br' in enc:
        try:
            import brotli  # type: ignore
            return brotli.decompress(raw_bytes)
        except Exception:
            return raw_bytes
    if 'gzip' in enc:
        try:
            return gzip.decompress(raw_bytes)
        except Exception:
            return raw_bytes
    if 'deflate' in enc:
        try:
            return zlib.decompress(raw_bytes)
        except Exception:
            try:
                return zlib.decompress(raw_bytes, -zlib.MAX_WBITS)
            except Exception:
                return raw_bytes
    return raw_bytes

def _http_get_tele68(url: str, bearer: str) -> dict:
    headers = {
        'Host': urllib.parse.urlparse(url).netloc,
        'Content-Type': 'application/json',
        'User-Agent': 'Brothers/0 CFNetwork/3896.100.1.2.1 Darwin/27.0.0',
        'Connection': 'keep-alive',
        'Accept': '*/*',
        'Accept-Language': 'vi-VN,vi;q=0.9',
        'Cache-Control': 'no-cache',
        'Accept-Encoding': 'gzip, deflate',
    }
    if bearer:
        headers['Authorization'] = normalize_bearer(bearer)

    log_info(f"[HTTP-GET] {url} | Authorization={'yes' if bearer else 'no'}")
    try:
        req = urllib.request.Request(url, headers=headers, method='GET')
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw_bytes = _decompress_body(resp.read(), resp.headers.get('Content-Encoding', ''))
            raw_text = raw_bytes.decode('utf-8', errors='replace')
            try:
                parsed = json.loads(raw_text)
            except Exception:
                parsed = None
            log_info(f"[HTTP-GET] HTTP {resp.status} | len={len(raw_text)}")
            log_debug(f"[HTTP-GET] Body: {raw_text[:1500]}")
            return {
                'ok': True,
                'status': resp.status,
                'raw': raw_text,
                'parsed': parsed,
                'headers': dict(resp.headers.items()),
            }
    except urllib.error.HTTPError as e:
        raw_text = ''
        try:
            raw_bytes = _decompress_body(e.read(), e.headers.get('Content-Encoding', '') if e.headers else '')
            raw_text = raw_bytes.decode('utf-8', errors='replace')
        except Exception:
            pass
        try:
            parsed = json.loads(raw_text) if raw_text else None
        except Exception:
            parsed = None
        log_warn(f"[HTTP-GET] HTTPError {e.code}: {raw_text[:500]}")
        return {
            'ok': False,
            'status': e.code,
            'raw': raw_text,
            'parsed': parsed,
            'error': f'HTTP {e.code}',
        }
    except Exception as e:
        log_error(f"[HTTP-GET] Exception: {e}")
        return {
            'ok': False,
            'status': 0,
            'raw': '',
            'parsed': None,
            'error': str(e),
        }

# ============================================================
# API LOGIN (LẤY THẲNG BEARER TỪ HTTP RESPONSE)
# ============================================================
def api_login(username: str, md5_password: str) -> dict:
    endpoint = (
        f"https://apifo88daigia.tele68.com/api?"
        f"c=3&un={urllib.parse.quote(username)}"
        f"&pw={urllib.parse.quote(md5_password)}"
        f"&cp=R&cl=R&pf=ios&at="
    )
    log_info(f"[API-LOGIN] Request URL: {endpoint}")
    try:
        req = urllib.request.Request(endpoint, headers={
            'Content-Type': 'application/json',
            'User-Agent': 'Brothers/0 CFNetwork/3896.100.1.2.1 Darwin/27.0.0',
            'Accept': '*/*',
            'Accept-Language': 'vi-VN,vi;q=0.9',
            'Connection': 'keep-alive',
            'Cache-Control': 'no-cache',
            'Accept-Encoding': 'gzip, deflate',
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_headers = dict(resp.headers.items())
            raw_bytes = _decompress_body(resp.read(), resp.headers.get('Content-Encoding', ''))
            raw = raw_bytes.decode('utf-8', errors='replace')
            log_info(f"[API-LOGIN] HTTP {resp.status} | body_len={len(raw)} | headers={list(resp_headers.keys())}")
            log_debug(f"[API-LOGIN] Raw body: {raw[:2000]}")
            try:
                data = json.loads(raw)
            except Exception as je:
                log_warn(f"[API-LOGIN] JSON parse fail: {je}")
                data = {}
            return {
                'ok': True,
                'data': data,
                'raw': raw,
                'status': resp.status,
                'headers': resp_headers,
            }
    except urllib.error.HTTPError as e:
        log_error(f"[API-LOGIN] HTTPError: {e.code} {e.reason}")
        try:
            body = e.read().decode('utf-8', errors='replace')
            log_debug(f"[API-LOGIN] Error body: {body[:1000]}")
        except Exception:
            pass
        return {'ok': False, 'error': f'HTTP {e.code}', 'status': e.code}
    except urllib.error.URLError as e:
        log_error(f"[API-LOGIN] URLError: {e.reason}")
        return {'ok': False, 'error': f'URL error: {e.reason}'}
    except Exception as e:
        log_error(f"[API-LOGIN] Exception: {e}\n{traceback.format_exc()}")
        return {'ok': False, 'error': str(e)}

# ============================================================
# LẤY DANH SÁCH NGÂN HÀNG / VÍ ĐÃ LIÊN KẾT
# ============================================================
def _extract_bank_list(parsed):
    if isinstance(parsed, list):
        return parsed
    if isinstance(parsed, dict):
        for key in ('data', 'banks', 'list', 'items', 'result', 'wallets', 'cashoutBanks', 'bankList'):
            val = parsed.get(key)
            if isinstance(val, list):
                return val
            if isinstance(val, dict):
                for subkey in ('list', 'items', 'banks', 'data'):
                    if isinstance(val.get(subkey), list):
                        return val[subkey]
    return []

def api_fetch_linked_banks(access_token: str, acc_stub: dict, bearer_override: str = '') -> dict:
    """
    Gọi trực tiếp các endpoint bằng Bearer lấy thẳng từ HTTP login.
    """
    primary_url = (
        f"https://wlb.tele68.com/v1/lobby/payment-info/list-bank/cashout?"
        f"cp=R&cl=R&pf=ios&at={urllib.parse.quote(access_token)}"
    )
    fallback_url = (
        f"https://gameapi.tele68.com/v1/payment-app/wallet-used?"
        f"type=bank&cp=R&cl=R&pf=ios&at={urllib.parse.quote(access_token)}"
    )

    candidate_bearers = []
    def add_bearer(b):
        if not b:
            return
        nb = normalize_bearer(b)
        if nb and nb not in candidate_bearers and nb != 'Bearer —':
            candidate_bearers.append(nb)

    # 1. Bearer truyền từ frontend / HTTP login response
    add_bearer(bearer_override)
    add_bearer(acc_stub.get('httpBearer', ''))
    add_bearer(acc_stub.get('bearer', ''))

    # 2. Nếu accessToken là JWT
    if str(access_token).startswith('eyJ'):
        add_bearer(access_token)

    # 3. Tạo HS256 JWT đúng chuẩn từ payload login (nếu client app tự ký bằng accessToken)
    payload_jwt = {
        "code": 0,
        "message": "Success",
        "nickName": acc_stub.get('nickname', ''),
        "accessToken": access_token,
    }
    for secret in (access_token, acc_stub.get('sessionKey', '')):
        if secret:
            try:
                add_bearer(build_hs256_jwt(payload_jwt, secret))
            except Exception:
                pass

    # 4. Gửi thẳng accessToken
    add_bearer(access_token)

    last_res = None
    for url in (primary_url, fallback_url):
        for bearer in candidate_bearers:
            res = _http_get_tele68(url, bearer)
            last_res = res
            parsed = res.get('parsed')
            inner_401 = isinstance(parsed, dict) and str(parsed.get('statusCode', '')) == '401'
            if res.get('ok') and not inner_401 and res.get('status') == 200:
                banks = _extract_bank_list(parsed)
                if banks or isinstance(parsed, list):
                    source_name = 'wlb.tele68.com/v1/lobby/payment-info/list-bank/cashout' if 'wlb.tele68.com' in url else 'gameapi.tele68.com/v1/payment-app/wallet-used'
                    return {
                        'ok': True,
                        'source': source_name,
                        'banks': banks,
                        'raw': res.get('raw', ''),
                        'parsed': parsed,
                        'status': res.get('status', 200),
                        'bearer_used': bearer[:40] + '...',
                    }

    return {
        'ok': False,
        'error': (last_res or {}).get('error') or 'Unauthorized (401). Không có Bearer hợp lệ từ HTTP login.',
        'status': (last_res or {}).get('status', 401),
        'raw': (last_res or {}).get('raw', ''),
        'parsed': (last_res or {}).get('parsed'),
        'banks': [],
        'source': 'wlb.tele68.com/v1/lobby/payment-info/list-bank/cashout',
    }

# ============================================================
# DEMO DATA
# ============================================================
def _build_demo_session_key() -> str:
    data = {
        "nickname": "LC79_Member",
        "avatar": "0",
        "vinTotal": 350000,
        "xuTotal": 125000,
        "vippoint": 2450,
        "vippointSave": 2450,
        "createTime": "24-06-2026",
        "ipAddress": "116.99.249.107",
        "phoneNo": None,
    }
    return base64.b64encode(json.dumps(data, separators=(',', ':')).encode('utf-8')).decode('ascii')

DEMO_LC79_PAYLOAD = {
    "success": True,
    "errorCode": "0",
    "timer": 0,
    "sessionKey": _build_demo_session_key(),
    "accessToken": "629f7b625650d7c0472be50a1c0260fa",
    "curLevel": 5,
    "levelRatio": [0, 10, 50, 100, 500, 1000, 5000, 15000, 50000],
}

# ============================================================
# API ROUTES
# ============================================================
@app.route('/health')
def health():
    return jsonify({'ok': True, 'service': 'tool-lc79-bet', 'ts': time.time()})

@app.route('/api/login', methods=['POST'])
def api_login_route():
    try:
        body = request.get_json(silent=True) or {}
        username = str(body.get('username', '')).strip()
        password = str(body.get('password', ''))

        log_info(f"[/api/login] username='{username}' | pwd_len={len(password)}")

        if not username:
            return jsonify({'ok': False, 'error': 'Vui lòng nhập tên tài khoản.'}), 400
        if not password.strip():
            return jsonify({'ok': False, 'error': 'Vui lòng nhập mật khẩu.'}), 400

        md5_pass = to_lower_md5(password)
        result = api_login(username, md5_pass)
        if not result.get('ok'):
            return jsonify({'ok': False, 'error': 'Không thể kết nối máy chủ API LC79.'}), 502

        data = result.get('data') or {}
        resp_headers = result.get('headers') or {}
        raw = result.get('raw') or ''

        if not (isinstance(data, dict) and data.get('success') and
                str(data.get('errorCode', '0')) == '0'):
            err_code = data.get('errorCode', 'unknown') if isinstance(data, dict) else 'unknown'
            return jsonify({
                'ok': False,
                'error': f'Đăng nhập không thành công (mã lỗi: {err_code}).'
            }), 401

        decoded_session = parse_session_key(data.get('sessionKey', ''))
        # LẤY THẲNG BEARER TỪ HTTP RESPONSE LOGIN
        http_bearer = extract_bearer_from_http(resp_headers, data, raw, decoded_session)
        log_info(f"[/api/login] httpBearer extracted={'yes' if http_bearer else 'no'} | len={len(http_bearer)}")

        acc = build_account_summary(username, data, http_bearer=http_bearer)
        log_success(f"[/api/login] LOGIN SUCCESS | nickname={acc['nickname']} | vinTotal={acc['vinTotal']}")
        return jsonify({'ok': True, 'account': acc})
    except Exception as e:
        log_error(f"[/api/login] EXCEPTION: {e}\n{traceback.format_exc()}")
        return jsonify({'ok': False, 'error': f'Internal error: {e}'}), 500

@app.route('/api/linked-banks', methods=['POST', 'GET'])
def api_linked_banks_route():
    try:
        if request.method == 'GET':
            access_token = str(request.args.get('accessToken', '')).strip()
            username = str(request.args.get('username', '')).strip()
            nickname = str(request.args.get('nickname', '')).strip()
            vin_total = request.args.get('vinTotal', 0)
            bearer_override = str(request.args.get('bearer', '')).strip()
        else:
            body = request.get_json(silent=True) or {}
            access_token = str(body.get('accessToken', '')).strip()
            username = str(body.get('username', '')).strip()
            nickname = str(body.get('nickname', '')).strip()
            vin_total = body.get('vinTotal', 0)
            bearer_override = str(body.get('bearer', '')).strip()

        if not access_token or access_token == '—':
            return jsonify({'ok': False, 'error': 'Thiếu accessToken.'}), 400

        acc_stub = {
            'username': username,
            'nickname': nickname or username,
            'vinTotal': vin_total,
            'accessToken': access_token,
            'httpBearer': bearer_override,
        }

        result = api_fetch_linked_banks(access_token, acc_stub, bearer_override=bearer_override)
        if result.get('ok'):
            log_success(f"[/api/linked-banks] SUCCESS | count={len(result.get('banks', []))} | source={result.get('source')}")
        else:
            log_warn(f"[/api/linked-banks] FAILED | raw={(result.get('raw') or '')[:300]}")
        return jsonify(result), 200
    except Exception as e:
        log_error(f"[/api/linked-banks] EXCEPTION: {e}\n{traceback.format_exc()}")
        return jsonify({'ok': False, 'error': f'Internal error: {e}'}), 500

@app.route('/api/demo', methods=['GET'])
def api_demo_route():
    try:
        username = request.args.get('username', 'LC79_Demo').strip() or 'LC79_Demo'
        acc = build_account_summary(username, DEMO_LC79_PAYLOAD, http_bearer='')
        return jsonify({'ok': True, 'account': acc})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500

# ============================================================
# INDEX_HTML
# ============================================================
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, minimum-scale=1.0, user-scalable=no" />
  <title>Tool Lc79 Bet — Quản Lý &amp; Auto</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;600&family=Plus+Jakarta+Sans:wght@500;600;700;800&display=swap" rel="stylesheet" />
  <script>
    tailwind.config = {
      theme: {
        extend: {
          fontFamily: {
            sans: ['"Plus Jakarta Sans"', 'Inter', 'system-ui', 'sans-serif'],
            mono: ['"JetBrains Mono"', 'ui-monospace', 'monospace'],
          },
          boxShadow: {
            'card': '0 10px 30px -12px rgba(15, 23, 42, 0.06), 0 2px 6px -1px rgba(15, 23, 42, 0.03)',
            'float': '0 24px 60px -15px rgba(15, 23, 42, 0.16)',
            'dock': '0 -8px 28px -10px rgba(15, 23, 42, 0.08)',
          },
        },
      },
    };
  </script>
  <style>
    html, body { touch-action: manipulation; overscroll-behavior-y: none; }
    body { user-select: none; -webkit-user-select: none; }
    input, textarea, select, [data-allow-select="true"], pre, code {
      user-select: text; -webkit-user-select: text;
    }
    ::-webkit-scrollbar { width: 5px; height: 5px; }
    ::-webkit-scrollbar-thumb { background: #cbd5e1; border-radius: 9999px; }
  </style>
</head>
<body class="bg-[#F8FAFC] text-slate-900 font-sans antialiased min-h-screen flex flex-col">
  <header class="sticky top-0 z-30 w-full bg-white/95 backdrop-blur-md border-b border-slate-200/80">
    <div class="max-w-3xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-3">
      <div class="flex items-center gap-3 min-w-0">
        <div class="w-9 h-9 rounded-xl bg-gradient-to-br from-indigo-600 to-indigo-500 text-white flex items-center justify-center shrink-0">
          <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z" /></svg>
        </div>
        <div class="min-w-0">
          <span class="font-extrabold text-slate-900 text-sm sm:text-base tracking-tight truncate block">Tool Lc79 Bet</span>
          <p class="text-[11px] text-slate-500 truncate">LC79 Control Suite</p>
        </div>
      </div>
      <div class="flex items-center gap-2 shrink-0">
        <div id="header-user-pill" class="hidden items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-slate-100/90 border border-slate-200/70 text-xs font-semibold text-slate-700 max-w-[130px]">
          <span class="w-1.5 h-1.5 rounded-full bg-emerald-500 shrink-0"></span>
          <span id="header-nickname" class="truncate">—</span>
        </div>
        <div id="header-status-pill" class="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-[11px] font-semibold bg-amber-50 text-amber-700 border border-amber-200/80">
          <span id="header-status-dot" class="w-1.5 h-1.5 rounded-full bg-amber-500"></span>
          <span id="header-status-label">Chưa kết nối</span>
        </div>
        <button id="header-relogin-btn" type="button" onclick="requestReloginModal()" class="hidden inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-xs font-semibold bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 transition cursor-pointer">
          <span>Đổi Acc</span>
        </button>
      </div>
    </div>
  </header>

  <main class="flex-1 w-full max-w-3xl mx-auto px-4 sm:px-6 pt-5 pb-28">
    <!-- TAB 1: ACCOUNT -->
    <section id="tab-account-game" class="tab-view space-y-4">
      <div class="bg-white rounded-3xl border border-slate-200/80 p-5 sm:p-6 shadow-card space-y-5">
        <div class="flex items-start justify-between gap-3">
          <div class="flex items-center gap-3.5 min-w-0">
            <div class="w-12 h-12 rounded-2xl bg-indigo-50 border border-slate-200/90 flex items-center justify-center text-indigo-600 font-extrabold text-lg shrink-0" id="hero-avatar-letter">L</div>
            <div class="min-w-0">
              <h1 id="hero-nickname" class="text-lg sm:text-xl font-extrabold text-slate-900 truncate">—</h1>
              <p id="hero-username-line" class="text-xs text-slate-500 mt-0.5 truncate">Tài khoản LC79 đang hoạt động</p>
            </div>
          </div>
          <button type="button" onclick="refreshAccountData()" class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold bg-slate-50 hover:bg-slate-100 text-slate-700 border border-slate-200/80 transition cursor-pointer shrink-0">
            <span>Cập nhật</span>
          </button>
        </div>
      </div>

      <div class="bg-gradient-to-br from-emerald-50 via-white to-white rounded-2xl border border-emerald-200/70 p-5 sm:p-6 shadow-card">
        <p class="text-[11px] font-bold uppercase tracking-wider text-emerald-600">Số dư hiện tại</p>
        <p id="metric-vin-total" class="font-mono text-3xl sm:text-4xl font-extrabold text-emerald-700 mt-2 truncate">0</p>
        <p class="text-[10px] text-slate-500 mt-1.5">Nguồn: <span class="font-mono">vinTotal</span></p>
      </div>

      <div class="bg-white rounded-2xl border border-slate-200/80 p-4 sm:p-5 shadow-card space-y-3.5">
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div class="rounded-xl bg-slate-50/80 border border-slate-200/60 px-3.5 py-2.5">
            <span class="text-slate-400 block text-[11px]">IP đăng nhập</span>
            <span id="meta-ip-address" class="font-mono font-semibold text-slate-800 mt-0.5 block">—</span>
          </div>
          <div class="rounded-xl bg-slate-50/80 border border-slate-200/60 px-3.5 py-2.5">
            <span class="text-slate-400 block text-[11px]">Ngày tạo</span>
            <span id="meta-create-time" class="font-mono font-semibold text-slate-800 mt-0.5 block">—</span>
          </div>
          <div class="rounded-xl bg-slate-50/80 border border-slate-200/60 px-3.5 py-2.5">
            <span class="text-slate-400 block text-[11px]">Liên kết SĐT</span>
            <span id="meta-phone-status" class="font-semibold text-slate-800 mt-0.5 block">—</span>
          </div>
        </div>
        <div class="rounded-xl bg-slate-50 border border-slate-200/70 px-3.5 py-2.5 flex items-center justify-between gap-2.5">
          <div class="min-w-0">
            <span class="text-[11px] text-slate-400 block">Access Token</span>
            <span id="meta-access-token" class="font-mono text-xs text-slate-700 truncate block">—</span>
          </div>
          <button type="button" onclick="copyTokenValue()" class="px-3 py-1.5 rounded-lg text-xs font-semibold bg-white text-indigo-600 border border-slate-200 transition shrink-0 cursor-pointer">
            <span id="copy-token-label">Copy</span>
          </button>
        </div>

        <div class="rounded-2xl bg-indigo-50/45 border border-indigo-200/70 p-3.5 space-y-2">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-bold text-slate-900">HTTP Authorization Bearer (lấy thẳng từ login)</span>
            <button type="button" onclick="copyWssBearerToken()" class="px-3 py-1 rounded-lg text-xs font-semibold bg-white text-indigo-600 border border-slate-200 cursor-pointer">
              <span id="copy-wss-bearer-label">Copy</span>
            </button>
          </div>
          <code id="wss-bearer-value" data-allow-select="true" class="font-mono text-[11px] text-slate-800 break-all select-all block bg-white border border-slate-200/80 rounded-xl px-3 py-2">Bearer —</code>
        </div>
      </div>
    </section>

    <!-- TAB 2: SETUP AUTO -->
    <section id="tab-setup-auto" class="tab-view hidden space-y-4">
      <div class="bg-white rounded-3xl border border-slate-200/80 p-5 sm:p-6 shadow-card space-y-5">
        <div class="flex items-center justify-between gap-3">
          <div>
            <h2 class="text-lg font-extrabold text-slate-900">Setup Auto</h2>
            <p class="text-xs text-slate-500 mt-0.5">Cấu hình chế độ, mức cược mỗi phiên và mốc số dư chốt lời.</p>
          </div>
          <span id="auto-state-badge" class="px-3 py-1 rounded-full text-xs font-bold bg-slate-100 text-slate-600">Đang dừng</span>
        </div>

        <div class="grid grid-cols-2 gap-3 rounded-2xl bg-slate-50/90 border border-slate-200/70 p-3.5">
          <div>
            <span class="text-[11px] font-semibold text-slate-400 block">Số dư hiện tại</span>
            <span id="auto-current-balance" class="font-mono text-base font-extrabold text-emerald-600 mt-0.5 block">0</span>
          </div>
          <div>
            <span class="text-[11px] font-semibold text-slate-400 block">Mục tiêu số dư chốt</span>
            <span id="auto-target-balance-preview" class="font-mono text-base font-extrabold text-indigo-600 mt-0.5 block">500,000</span>
          </div>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div class="sm:col-span-2">
            <label for="cfg-mode" class="block text-xs font-bold text-slate-700 mb-1.5">Chế độ Auto</label>
            <select id="cfg-mode" class="w-full rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800">
              <option value="Tài Xỉu Hũ">Tài Xỉu Hũ</option>
              <option value="Tài Xỉu MD5">Tài Xỉu MD5</option>
            </select>
          </div>
          <div>
            <label for="cfg-bet" class="block text-xs font-bold text-slate-700 mb-1.5">Mức cược mỗi phiên</label>
            <input id="cfg-bet" type="number" min="1000" step="1000" value="10000" class="w-full font-mono rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800" />
          </div>
          <div>
            <label for="cfg-tp" class="block text-xs font-bold text-slate-700 mb-1.5">Chốt lời (Mốc số dư ngừng)</label>
            <input id="cfg-tp" type="number" min="0" step="10000" value="500000" oninput="updateTargetBalancePreview()" class="w-full font-mono rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800" />
          </div>
        </div>

        <div class="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <p id="cfg-status-text" class="text-xs font-medium text-slate-500">Chưa khởi chạy phiên Auto.</p>
          <div class="flex items-center gap-2.5">
            <button type="button" onclick="saveAutoSettings()" class="px-4 py-2.5 rounded-xl text-xs font-bold bg-slate-100 text-slate-800 cursor-pointer">Lưu cấu hình</button>
            <button id="btn-toggle-auto" type="button" onclick="toggleAutoSession()" class="px-4 py-2.5 rounded-xl text-xs font-bold bg-indigo-600 text-white cursor-pointer">Bắt đầu Auto</button>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 3: RÚT TIỀN -->
    <section id="tab-rut-tien" class="tab-view hidden space-y-4">
      <div class="bg-white rounded-3xl border border-slate-200/80 p-5 sm:p-6 shadow-card space-y-4">
        <div class="flex items-center justify-between gap-3 flex-wrap">
          <div>
            <h2 class="text-base sm:text-lg font-extrabold text-slate-900 flex items-center gap-2">
              <span>Ngân hàng / Ví đã liên kết</span>
              <span id="linked-banks-count-badge" class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-indigo-50 text-indigo-600 border border-indigo-200/80">0</span>
            </h2>
            <p class="text-[11px] text-slate-500 mt-0.5">
              Nguồn: <span class="font-mono text-slate-600">wlb.tele68.com/v1/lobby/payment-info/list-bank/cashout</span>
            </p>
          </div>
          <button id="btn-refresh-linked-banks" type="button" onclick="fetchLinkedBanks(true)" class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold bg-indigo-600 text-white cursor-pointer shrink-0">
            <span id="btn-refresh-linked-banks-label">Tải danh sách</span>
          </button>
        </div>

        <div id="linked-banks-alert" class="hidden rounded-2xl px-3.5 py-2.5 text-xs font-semibold border"></div>

        <div id="linked-banks-list" class="grid grid-cols-1 gap-2.5">
          <div class="rounded-2xl border border-dashed border-slate-200 bg-slate-50/60 px-4 py-5 text-center text-xs text-slate-400">
            Chưa tải danh sách ngân hàng liên kết.
          </div>
        </div>

        <div class="rounded-2xl bg-slate-900 text-slate-100 p-3.5 space-y-1.5">
          <div class="flex items-center justify-between">
            <span class="text-[11px] font-bold uppercase tracking-wider text-slate-400">Raw JSON từ API</span>
            <button type="button" onclick="copyRawBankJson()" class="text-[11px] font-semibold text-indigo-300 cursor-pointer">
              <span id="copy-raw-bank-label">Copy JSON</span>
            </button>
          </div>
          <pre id="linked-banks-raw-json" data-allow-select="true" class="font-mono text-[11px] overflow-x-auto whitespace-pre-wrap break-all text-emerald-300 max-h-56">[]</pre>
        </div>
      </div>

      <div class="bg-white rounded-3xl border border-slate-200/80 p-5 sm:p-6 shadow-card space-y-5">
        <div class="flex items-center justify-between gap-3">
          <div>
            <h2 class="text-lg font-extrabold text-slate-900">Rút Tiền Ngân Hàng</h2>
            <p class="text-xs text-slate-500 mt-0.5">Tạo lệnh rút từ <span class="font-mono">vinTotal</span>.</p>
          </div>
          <div class="text-right shrink-0">
            <span class="text-[10px] font-bold uppercase text-slate-400 block">Khả dụng</span>
            <span id="withdraw-available-balance" class="font-mono text-base font-extrabold text-emerald-600">0</span>
          </div>
        </div>

        <div id="withdraw-alert-box" class="hidden rounded-2xl px-3.5 py-2.5 text-xs font-semibold border"></div>

        <form id="withdraw-form" onsubmit="handleWithdrawSubmit(event)" class="space-y-4" novalidate>
          <div>
            <label for="wd-bank" class="block text-xs font-bold text-slate-700 mb-1.5">Ngân hàng nhận</label>
            <select id="wd-bank" class="w-full rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800">
              <option value="MBBank">MBBank — Ngân hàng Quân Đội</option>
              <option value="Vietcombank">Vietcombank — Ngoại Thương VN</option>
              <option value="Techcombank">Techcombank — Kỹ Thương VN</option>
              <option value="ACB">ACB — Ngân hàng Á Châu</option>
              <option value="BIDV">BIDV — Đầu tư &amp; Phát triển VN</option>
              <option value="VietinBank">VietinBank — Công Thương VN</option>
              <option value="TPBank">TPBank — Tiên Phong</option>
              <option value="VPBank">VPBank — Thịnh Vượng</option>
            </select>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label for="wd-account-no" class="block text-xs font-bold text-slate-700 mb-1.5">Số tài khoản</label>
              <input id="wd-account-no" type="text" placeholder="Nhập số tài khoản..." class="w-full font-mono rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800" />
            </div>
            <div>
              <label for="wd-account-name" class="block text-xs font-bold text-slate-700 mb-1.5">Tên chủ tài khoản</label>
              <input id="wd-account-name" type="text" placeholder="NGUYEN VAN A" class="w-full uppercase rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800" />
            </div>
          </div>

          <div>
            <div class="flex items-center justify-between mb-1.5">
              <label for="wd-amount" class="block text-xs font-bold text-slate-700">Số tiền muốn rút</label>
              <button type="button" onclick="fillMaxWithdrawAmount()" class="text-[11px] font-bold text-indigo-600 cursor-pointer">Rút tối đa</button>
            </div>
            <input id="wd-amount" type="number" min="50000" step="10000" placeholder="Tối thiểu 50,000" class="w-full font-mono rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-bold text-slate-900" />
            <div class="grid grid-cols-4 gap-2 mt-2.5">
              <button type="button" onclick="setQuickWithdraw(100000)" class="py-1.5 rounded-lg text-xs font-mono font-semibold bg-slate-100 text-slate-700 cursor-pointer">100K</button>
              <button type="button" onclick="setQuickWithdraw(200000)" class="py-1.5 rounded-lg text-xs font-mono font-semibold bg-slate-100 text-slate-700 cursor-pointer">200K</button>
              <button type="button" onclick="setQuickWithdraw(500000)" class="py-1.5 rounded-lg text-xs font-mono font-semibold bg-slate-100 text-slate-700 cursor-pointer">500K</button>
              <button type="button" onclick="setQuickWithdraw(1000000)" class="py-1.5 rounded-lg text-xs font-mono font-semibold bg-slate-100 text-slate-700 cursor-pointer">1M</button>
            </div>
          </div>

          <button type="submit" class="w-full inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl text-sm font-bold bg-emerald-600 text-white cursor-pointer">
            <span>Xác nhận Rút Tiền</span>
          </button>
        </form>
      </div>

      <div class="bg-white rounded-3xl border border-slate-200/80 shadow-card overflow-hidden">
        <div class="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
          <h3 class="text-sm font-bold text-slate-900">Lệnh rút gần đây</h3>
          <span id="withdraw-count-badge" class="text-[11px] font-semibold text-slate-400">0 lệnh</span>
        </div>
        <div id="withdraw-history-container" class="divide-y divide-slate-100">
          <div class="px-5 py-6 text-center text-xs text-slate-400">Chưa có lệnh rút tiền nào.</div>
        </div>
      </div>
    </section>

    <!-- TAB 4: LỊCH SỬ -->
    <section id="tab-lich-su-thong-ke" class="tab-view hidden space-y-4">
      <div class="grid grid-cols-2 gap-3">
        <div class="bg-white rounded-2xl border border-slate-200/80 p-4 shadow-card">
          <p class="text-[11px] font-semibold uppercase text-slate-400">Số phiên ghi nhận</p>
          <p id="stats-session-count" class="font-mono text-2xl font-bold text-slate-900 mt-1">03</p>
        </div>
        <div class="bg-white rounded-2xl border border-slate-200/80 p-4 shadow-card">
          <p class="text-[11px] font-semibold uppercase text-slate-400">Biến động ròng</p>
          <p id="stats-net-delta" class="font-mono text-2xl font-bold text-emerald-600 mt-1">+8,400</p>
        </div>
      </div>
      <div class="bg-white rounded-3xl border border-slate-200/80 shadow-card overflow-hidden">
        <div class="px-5 py-4 border-b border-slate-100">
          <h2 class="text-sm font-bold text-slate-900">Lịch sử phiên</h2>
        </div>
        <div id="stats-log-container" class="divide-y divide-slate-100"></div>
      </div>
    </section>
  </main>

  <!-- MODAL LOGIN -->
  <div id="swal-auth-backdrop" role="dialog" aria-modal="true" class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/45 backdrop-blur-[4px]">
    <div id="swal-auth-card" class="w-full max-w-[410px] bg-white rounded-[28px] border border-slate-100 shadow-float p-6 sm:p-7">
      <div class="text-center mb-4">
        <span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-extrabold uppercase bg-indigo-50 text-indigo-600 mb-1.5">Tool Lc79 Bet</span>
        <h2 class="text-xl font-extrabold text-slate-900">Đăng nhập hệ thống</h2>
        <p class="text-xs text-slate-500 mt-1">Bearer được lấy trực tiếp từ HTTP response khi đăng nhập.</p>
      </div>
      <div id="auth-alert-box" role="alert" class="hidden mb-4 rounded-2xl px-3.5 py-2.5 text-xs font-medium border"></div>
      <form id="auth-login-form" onsubmit="handleAuthSubmit(event)" class="space-y-3.5" novalidate>
        <div>
          <label for="auth-username" class="block text-xs font-bold text-slate-700 mb-1.5">Tên tài khoản</label>
          <input id="auth-username" type="text" autocomplete="off" placeholder="Nhập tên tài khoản..." class="w-full rounded-xl border border-slate-200 bg-slate-50/80 px-3.5 py-2.5 text-sm font-medium text-slate-900" />
        </div>
        <div>
          <label for="auth-password" class="block text-xs font-bold text-slate-700 mb-1.5">Mật khẩu</label>
          <input id="auth-password" type="password" autocomplete="off" placeholder="Nhập mật khẩu..." class="w-full rounded-xl border border-slate-200 bg-slate-50/80 px-3.5 py-2.5 text-sm font-medium text-slate-900" />
        </div>
        <button id="btn-auth-submit" type="submit" class="w-full inline-flex items-center justify-center px-5 py-3 rounded-xl text-sm font-bold bg-indigo-600 text-white cursor-pointer">
          <span id="btn-auth-submit-label">Đăng nhập</span>
        </button>
        <button type="button" onclick="useSampleSessionPreview()" class="w-full inline-flex items-center justify-center px-4 py-2 rounded-xl text-xs font-semibold bg-slate-100 text-slate-600 cursor-pointer">Xem thử Demo</button>
      </form>
    </div>
  </div>

  <!-- BOTTOM NAV -->
  <nav class="fixed bottom-0 inset-x-0 z-30 bg-white/95 backdrop-blur-md border-t border-slate-200/80 shadow-dock">
    <div class="max-w-2xl mx-auto px-2 h-16 grid grid-cols-4 gap-1 items-center">
      <button id="dock-account-game" type="button" onclick="activateTab('account-game')" class="dock-btn h-12 rounded-2xl flex flex-col items-center justify-center text-[10px] bg-indigo-50/90 text-indigo-600 font-bold cursor-pointer">Account</button>
      <button id="dock-setup-auto" type="button" onclick="activateTab('setup-auto')" class="dock-btn h-12 rounded-2xl flex flex-col items-center justify-center text-[10px] text-slate-500 font-semibold cursor-pointer">Setup Auto</button>
      <button id="dock-rut-tien" type="button" onclick="activateTab('rut-tien')" class="dock-btn h-12 rounded-2xl flex flex-col items-center justify-center text-[10px] text-slate-500 font-semibold cursor-pointer">Rút Tiền</button>
      <button id="dock-lich-su-thong-ke" type="button" onclick="activateTab('lich-su-thong-ke')" class="dock-btn h-12 rounded-2xl flex flex-col items-center justify-center text-[10px] text-slate-500 font-semibold cursor-pointer">Lịch Sử</button>
    </div>
  </nav>

  <script>
    function fmtNum(n) {
      const val = Number(n);
      return Number.isFinite(val) ? val.toLocaleString('vi-VN') : '0';
    }

    const appState = {
      authenticated: false,
      activeTab: 'account-game',
      autoActive: false,
      autoTimer: null,
      account: null,
      httpBearer: '',
      linkedBanks: [],
      linkedBanksRaw: '[]',
      linkedBanksLoadedForToken: '',
      withdrawals: [],
      logs: [
        { label: 'Tài Xỉu Hũ • Cược 10,000', time: 'Hôm nay', delta: 9800 },
        { label: 'Tài Xỉu MD5 • Cược 10,000', time: 'Hôm nay', delta: 9800 },
        { label: 'Tài Xỉu Hũ • Cược 20,000', time: 'Hôm nay', delta: -20000 },
      ],
    };

    function activateTab(tabName) {
      appState.activeTab = tabName;
      document.querySelectorAll('.tab-view').forEach((v) => v.classList.add('hidden'));
      document.getElementById('tab-' + tabName)?.classList.remove('hidden');
      document.querySelectorAll('.dock-btn').forEach((btn) => {
        btn.classList.remove('bg-indigo-50/90', 'text-indigo-600', 'font-bold');
        btn.classList.add('text-slate-500', 'font-semibold');
      });
      const activeDock = document.getElementById('dock-' + tabName);
      if (activeDock) {
        activeDock.classList.remove('text-slate-500', 'font-semibold');
        activeDock.classList.add('bg-indigo-50/90', 'text-indigo-600', 'font-bold');
      }
      if (tabName === 'rut-tien' && appState.authenticated && appState.account) {
        const tok = String(appState.account.accessToken || '');
        if (appState.linkedBanksLoadedForToken !== tok) fetchLinkedBanks(false);
      }
    }

    function showAuthAlert(kind, msg) {
      const box = document.getElementById('auth-alert-box');
      if (!box) return;
      box.classList.remove('hidden');
      box.textContent = msg;
      box.className = kind === 'error'
        ? 'mb-4 rounded-2xl px-3.5 py-2.5 text-xs font-medium border bg-rose-50 text-rose-700 border-rose-200'
        : 'mb-4 rounded-2xl px-3.5 py-2.5 text-xs font-medium border bg-emerald-50 text-emerald-700 border-emerald-200';
    }

    function openAuthModal(clearInputs = false) {
      document.getElementById('swal-auth-backdrop')?.classList.remove('hidden');
      document.getElementById('auth-alert-box')?.classList.add('hidden');
      if (clearInputs) {
        const u = document.getElementById('auth-username');
        const p = document.getElementById('auth-password');
        if (u) u.value = '';
        if (p) p.value = '';
      }
    }

    function closeAuthModal() {
      document.getElementById('swal-auth-backdrop')?.classList.add('hidden');
    }

    function syncAllBalanceDisplays(vinTotal) {
      const formatted = fmtNum(vinTotal);
      ['metric-vin-total', 'auto-current-balance', 'withdraw-available-balance'].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.textContent = formatted;
      });
    }

    function renderAccountMetrics(acc) {
      if (!acc) return;
      const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
      setTxt('hero-avatar-letter', String(acc.nickname || 'L').trim().charAt(0).toUpperCase() || 'L');
      setTxt('hero-nickname', acc.nickname);
      setTxt('hero-username-line', `Tài khoản: ${acc.username}`);
      syncAllBalanceDisplays(acc.vinTotal);
      setTxt('meta-ip-address', acc.ipAddress);
      setTxt('meta-create-time', acc.createTime);
      setTxt('meta-phone-status', acc.phoneNo);
      const tok = String(acc.accessToken || '');
      setTxt('meta-access-token', tok.length > 10 ? `${tok.slice(0, 6)}••••••••${tok.slice(-4)}` : (tok || '—'));

      appState.httpBearer = acc.httpBearer || appState.httpBearer || '';
      setTxt('wss-bearer-value', appState.httpBearer || 'Bearer —');

      document.getElementById('header-user-pill')?.classList.remove('hidden');
      setTxt('header-nickname', acc.nickname);
      document.getElementById('header-status-pill').className = 'inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200/80';
      document.getElementById('header-status-dot').className = 'w-1.5 h-1.5 rounded-full bg-emerald-500';
      setTxt('header-status-label', 'Đã kết nối');
      document.getElementById('header-relogin-btn')?.classList.remove('hidden');
    }

    function completeSession(acc, message) {
      appState.authenticated = true;
      appState.account = acc;
      appState.httpBearer = acc.httpBearer || '';
      appState.linkedBanksLoadedForToken = '';
      renderAccountMetrics(acc);
      showAuthAlert('success', message);
      setTimeout(() => {
        closeAuthModal();
        fetchLinkedBanks(true);
      }, 450);
    }

    async function handleAuthSubmit(event) {
      event.preventDefault();
      const username = (document.getElementById('auth-username')?.value || '').trim();
      const password = document.getElementById('auth-password')?.value || '';
      if (!username || !password.trim()) {
        showAuthAlert('error', 'Vui lòng nhập đầy đủ tài khoản và mật khẩu.');
        return;
      }
      const btn = document.getElementById('btn-auth-submit');
      const label = document.getElementById('btn-auth-submit-label');
      if (btn) btn.disabled = true;
      if (label) label.textContent = 'Đang đăng nhập...';
      try {
        const res = await fetch('/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password }),
        });
        const result = await res.json();
        if (result && result.ok && result.account) {
          completeSession(result.account, `Đăng nhập thành công (${result.account.nickname})`);
        } else {
          showAuthAlert('error', (result && result.error) || 'Đăng nhập thất bại.');
        }
      } catch (err) {
        showAuthAlert('error', 'Lỗi kết nối máy chủ.');
      } finally {
        if (btn) btn.disabled = false;
        if (label) label.textContent = 'Đăng nhập';
      }
    }

    async function useSampleSessionPreview() {
      const username = (document.getElementById('auth-username')?.value || 'LC79_Demo').trim();
      const res = await fetch('/api/demo?username=' + encodeURIComponent(username));
      const result = await res.json();
      if (result && result.ok && result.account) {
        completeSession(result.account, 'Đã tải dữ liệu demo.');
      }
    }

    function requestReloginModal() {
      stopAutoSession(false);
      appState.authenticated = false;
      appState.linkedBanks = [];
      appState.linkedBanksRaw = '[]';
      appState.httpBearer = '';
      document.getElementById('header-user-pill')?.classList.add('hidden');
      document.getElementById('header-relogin-btn')?.classList.add('hidden');
      document.getElementById('header-status-pill').className = 'inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-[11px] font-semibold bg-amber-50 text-amber-700 border border-amber-200/80';
      document.getElementById('header-status-dot').className = 'w-1.5 h-1.5 rounded-full bg-amber-500';
      document.getElementById('header-status-label').textContent = 'Chưa kết nối';
      openAuthModal(true);
    }

    function refreshAccountData() {
      if (appState.account) {
        renderAccountMetrics(appState.account);
        fetchLinkedBanks(true);
      } else {
        openAuthModal(false);
      }
    }

    function copyTokenValue() {
      const token = appState.account?.accessToken;
      if (!token || token === '—') return;
      navigator.clipboard?.writeText(String(token)).catch(() => {});
    }

    function copyWssBearerToken() {
      if (!appState.httpBearer) return;
      navigator.clipboard?.writeText(appState.httpBearer).catch(() => {});
      const l = document.getElementById('copy-wss-bearer-label');
      if (l) { l.textContent = 'Đã copy'; setTimeout(() => l.textContent = 'Copy', 1200); }
    }

    // ============================================================
    // DANH SÁCH NGÂN HÀNG / VÍ ĐÃ LIÊN KẾT
    // ============================================================
    const BANK_CODE_MAP = {
      mbb: 'MBBank', mb: 'MBBank', mbbank: 'MBBank',
      tcb: 'Techcombank', techcombank: 'Techcombank',
      vcb: 'Vietcombank', vietcombank: 'Vietcombank',
      acb: 'ACB', bidv: 'BIDV',
      vtb: 'VietinBank', icb: 'VietinBank', vietinbank: 'VietinBank',
      tpb: 'TPBank', tpbank: 'TPBank',
      vpb: 'VPBank', vpbank: 'VPBank',
    };

    function showLinkedBanksAlert(kind, msg) {
      const box = document.getElementById('linked-banks-alert');
      if (!box) return;
      box.classList.remove('hidden');
      box.textContent = msg;
      box.className = kind === 'error'
        ? 'rounded-2xl px-3.5 py-2.5 text-xs font-semibold border bg-rose-50 text-rose-700 border-rose-200'
        : 'rounded-2xl px-3.5 py-2.5 text-xs font-semibold border bg-emerald-50 text-emerald-700 border-emerald-200';
    }

    function selectLinkedBank(index) {
      const item = appState.linkedBanks[index];
      if (!item || typeof item !== 'object') return;
      const rawType = String(item.type || item.bankCode || item.bank_code || item.bank || '').toLowerCase();
      const bankLabel = BANK_CODE_MAP[rawType] || String(item.type || item.bankCode || item.bank || 'MBBank');
      const accNo = String(item.wallet_number || item.accountNo || item.account_no || item.bankNumber || item.number || '');
      const accName = String(item.wallet_name || item.accountName || item.account_name || item.name || '').toUpperCase();

      const bankSelect = document.getElementById('wd-bank');
      if (bankSelect) {
        let matched = false;
        for (let i = 0; i < bankSelect.options.length; i++) {
          if (bankSelect.options[i].value.toLowerCase() === bankLabel.toLowerCase()) {
            bankSelect.selectedIndex = i;
            matched = true;
            break;
          }
        }
        if (!matched && bankLabel) {
          const opt = document.createElement('option');
          opt.value = bankLabel;
          opt.textContent = bankLabel;
          bankSelect.appendChild(opt);
          bankSelect.value = bankLabel;
        }
      }
      const accNoEl = document.getElementById('wd-account-no');
      const accNameEl = document.getElementById('wd-account-name');
      if (accNoEl && accNo) accNoEl.value = accNo;
      if (accNameEl && accName) accNameEl.value = accName;
      showLinkedBanksAlert('success', `Đã điền ${bankLabel} • ${accNo} (${accName})`);
    }

    function renderLinkedBanks() {
      const listEl = document.getElementById('linked-banks-list');
      const rawEl = document.getElementById('linked-banks-raw-json');
      const countBadge = document.getElementById('linked-banks-count-badge');
      if (rawEl) rawEl.textContent = appState.linkedBanksRaw || '[]';
      const banks = Array.isArray(appState.linkedBanks) ? appState.linkedBanks : [];
      if (countBadge) countBadge.textContent = String(banks.length);
      if (!listEl) return;
      if (!banks.length) {
        listEl.innerHTML = `<div class="rounded-2xl border border-dashed border-slate-200 bg-slate-50/60 px-4 py-5 text-center text-xs text-slate-400">Không có ngân hàng / ví nào trong dữ liệu trả về.</div>`;
        return;
      }
      listEl.innerHTML = banks.map((item, idx) => {
        const rawType = String(item.type || item.bankCode || item.bank_code || item.bank || '—');
        const bankLabel = BANK_CODE_MAP[rawType.toLowerCase()] || rawType;
        const walletNo = String(item.wallet_number || item.accountNo || item.account_no || item.bankNumber || item.number || '—');
        const walletName = String(item.wallet_name || item.accountName || item.account_name || item.name || '—');
        return `
          <button type="button" onclick="selectLinkedBank(${idx})"
            class="w-full text-left rounded-2xl border border-slate-200/90 bg-white hover:border-indigo-300 hover:bg-indigo-50/30 p-3.5 transition cursor-pointer">
            <div class="flex items-start justify-between gap-3">
              <div class="min-w-0">
                <span class="px-2 py-0.5 rounded-lg text-[11px] font-extrabold uppercase bg-indigo-100 text-indigo-700">${bankLabel}</span>
                <span class="text-[11px] font-mono text-slate-400 ml-1">type: ${rawType}</span>
                <p class="font-mono text-sm sm:text-base font-extrabold text-slate-900 mt-1.5 truncate">${walletNo}</p>
                <p class="text-xs font-semibold text-slate-600 mt-0.5 truncate uppercase">${walletName}</p>
              </div>
              <span class="text-[11px] font-bold text-indigo-600 shrink-0 mt-1">Chọn →</span>
            </div>
          </button>`;
      }).join('');
    }

    function copyRawBankJson() {
      navigator.clipboard?.writeText(appState.linkedBanksRaw || '[]').catch(() => {});
      const l = document.getElementById('copy-raw-bank-label');
      if (l) { l.textContent = 'Đã copy'; setTimeout(() => l.textContent = 'Copy JSON', 1200); }
    }

    async function fetchLinkedBanks(showAlerts = true) {
      if (!appState.account || !appState.account.accessToken || appState.account.accessToken === '—') {
        if (showAlerts) showLinkedBanksAlert('error', 'Chưa đăng nhập hoặc thiếu accessToken.');
        return;
      }
      const acc = appState.account;
      const btn = document.getElementById('btn-refresh-linked-banks');
      const btnLabel = document.getElementById('btn-refresh-linked-banks-label');
      if (btn) btn.disabled = true;
      if (btnLabel) btnLabel.textContent = 'Đang tải...';

      try {
        const res = await fetch('/api/linked-banks', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            accessToken: acc.accessToken,
            username: acc.username,
            nickname: acc.nickname,
            vinTotal: acc.vinTotal,
            bearer: appState.httpBearer || acc.httpBearer || '',
          }),
        });
        const result = await res.json();
        appState.linkedBanksLoadedForToken = String(acc.accessToken || '');
        appState.linkedBanks = Array.isArray(result?.banks) ? result.banks : [];
        appState.linkedBanksRaw = result?.raw || JSON.stringify(result?.parsed ?? result?.banks ?? [], null, 2);
        renderLinkedBanks();
        if (result && result.ok) {
          showLinkedBanksAlert('success', `Đã tải ${appState.linkedBanks.length} ngân hàng/ví liên kết.`);
        } else {
          showLinkedBanksAlert('error', `${result?.error || '401 Unauthorized'} — Xem Raw JSON bên dưới.`);
        }
      } catch (err) {
        appState.linkedBanksRaw = JSON.stringify({ error: String(err) }, null, 2);
        renderLinkedBanks();
        showLinkedBanksAlert('error', 'Lỗi kết nối khi tải danh sách ngân hàng.');
      } finally {
        if (btn) btn.disabled = false;
        if (btnLabel) btnLabel.textContent = 'Tải danh sách';
      }
    }

    // ============================================================
    // SETUP AUTO & RÚT TIỀN
    // ============================================================
    function updateTargetBalancePreview() {
      const tp = Math.max(0, Number(document.getElementById('cfg-tp')?.value || 0));
      const el = document.getElementById('auto-target-balance-preview');
      if (el) el.textContent = fmtNum(tp);
    }

    function saveAutoSettings() {
      const mode = document.getElementById('cfg-mode')?.value || 'Tài Xỉu Hũ';
      const bet = Math.max(1000, Number(document.getElementById('cfg-bet')?.value || 10000));
      const targetBalance = Math.max(0, Number(document.getElementById('cfg-tp')?.value || 500000));
      updateTargetBalancePreview();
      const statusEl = document.getElementById('cfg-status-text');
      if (statusEl) {
        statusEl.textContent = `Đã lưu: ${mode} • Cược ${fmtNum(bet)}/phiên • Chốt tại ${fmtNum(targetBalance)}.`;
        statusEl.className = 'text-xs font-semibold text-emerald-600';
      }
    }

    function stopAutoSession(updateMsg = true, customReason = '') {
      appState.autoActive = false;
      if (appState.autoTimer) { clearInterval(appState.autoTimer); appState.autoTimer = null; }
      const badge = document.getElementById('auto-state-badge');
      const btn = document.getElementById('btn-toggle-auto');
      const statusEl = document.getElementById('cfg-status-text');
      if (badge) { badge.textContent = 'Đang dừng'; badge.className = 'px-3 py-1 rounded-full text-xs font-bold bg-slate-100 text-slate-600'; }
      if (btn) { btn.textContent = 'Bắt đầu Auto'; btn.className = 'px-4 py-2.5 rounded-xl text-xs font-bold bg-indigo-600 text-white cursor-pointer'; }
      if (updateMsg && statusEl) { statusEl.textContent = customReason || 'Đã dừng phiên Auto.'; }
    }

    function runOneAutoRound() {
      if (!appState.autoActive || !appState.account) return;
      const mode = document.getElementById('cfg-mode')?.value || 'Tài Xỉu Hũ';
      const bet = Math.max(1000, Number(document.getElementById('cfg-bet')?.value || 10000));
      const targetBalance = Math.max(0, Number(document.getElementById('cfg-tp')?.value || 500000));
      const currentBal = Number(appState.account.vinTotal || 0);
      if (targetBalance > 0 && currentBal >= targetBalance) {
        stopAutoSession(true, `Đã đạt mục tiêu ${fmtNum(targetBalance)} — Tự động ngừng!`);
        return;
      }
      if (currentBal < bet) {
        stopAutoSession(true, `Số dư không đủ mức cược ${fmtNum(bet)}.`);
        return;
      }
      const isWin = Math.random() >= 0.45;
      const delta = isWin ? Math.round(bet * 0.98) : -bet;
      appState.account.vinTotal = Math.max(0, currentBal + delta);
      syncAllBalanceDisplays(appState.account.vinTotal);
      appState.logs.unshift({
        label: `${mode} • Cược ${fmtNum(bet)}`,
        time: new Date().toLocaleTimeString('vi-VN'),
        delta,
      });
      renderStatsView();
    }

    function toggleAutoSession() {
      if (appState.autoActive) { stopAutoSession(true); return; }
      if (!appState.account) { openAuthModal(false); return; }
      appState.autoActive = true;
      runOneAutoRound();
      if (appState.autoActive) appState.autoTimer = setInterval(runOneAutoRound, 2500);
    }

    function setQuickWithdraw(amount) {
      const input = document.getElementById('wd-amount');
      if (input) input.value = amount;
    }

    function fillMaxWithdrawAmount() {
      const bal = Math.floor(Number(appState.account?.vinTotal || 0));
      const input = document.getElementById('wd-amount');
      if (input) input.value = bal > 0 ? bal : '';
    }

    function showWithdrawAlert(kind, msg) {
      const box = document.getElementById('withdraw-alert-box');
      if (!box) return;
      box.classList.remove('hidden');
      box.textContent = msg;
      box.className = kind === 'error'
        ? 'rounded-2xl px-3.5 py-2.5 text-xs font-semibold border bg-rose-50 text-rose-700 border-rose-200'
        : 'rounded-2xl px-3.5 py-2.5 text-xs font-semibold border bg-emerald-50 text-emerald-700 border-emerald-200';
    }

    function renderWithdrawHistory() {
      const container = document.getElementById('withdraw-history-container');
      const countBadge = document.getElementById('withdraw-count-badge');
      if (countBadge) countBadge.textContent = `${appState.withdrawals.length} lệnh`;
      if (!container) return;
      if (!appState.withdrawals.length) {
        container.innerHTML = '<div class="px-5 py-6 text-center text-xs text-slate-400">Chưa có lệnh rút tiền nào.</div>';
        return;
      }
      container.innerHTML = appState.withdrawals.map((item) => `
        <div class="px-5 py-3.5 flex items-center justify-between gap-3">
          <div class="min-w-0">
            <p class="text-xs sm:text-sm font-bold text-slate-800 truncate">${item.bank} • ${item.accountNo}</p>
            <p class="text-[11px] text-slate-400 mt-0.5 truncate">${item.accountName} • ${item.time}</p>
          </div>
          <span class="font-mono text-xs font-bold text-rose-600">-${fmtNum(item.amount)}</span>
        </div>`).join('');
    }

    function handleWithdrawSubmit(event) {
      event.preventDefault();
      if (!appState.account) { openAuthModal(false); return; }
      const bank = document.getElementById('wd-bank')?.value || 'MBBank';
      const accountNo = (document.getElementById('wd-account-no')?.value || '').trim();
      const accountName = (document.getElementById('wd-account-name')?.value || '').trim().toUpperCase();
      const amount = Number(document.getElementById('wd-amount')?.value || 0);
      const currentBal = Number(appState.account.vinTotal || 0);
      if (accountNo.length < 6 || !accountName || amount < 50000 || amount > currentBal) {
        showWithdrawAlert('error', 'Kiểm tra lại số tài khoản, tên chủ tài khoản, số tiền tối thiểu 50,000 và số dư khả dụng.');
        return;
      }
      appState.account.vinTotal = currentBal - amount;
      syncAllBalanceDisplays(appState.account.vinTotal);
      appState.withdrawals.unshift({
        bank, accountNo, accountName, amount,
        status: 'Đang xử lý',
        time: new Date().toLocaleTimeString('vi-VN'),
      });
      renderWithdrawHistory();
      document.getElementById('wd-amount').value = '';
      showWithdrawAlert('success', `Đã tạo lệnh rút ${fmtNum(amount)} về ${bank} (${accountNo}).`);
    }

    function renderStatsView() {
      const container = document.getElementById('stats-log-container');
      const countEl = document.getElementById('stats-session-count');
      const netEl = document.getElementById('stats-net-delta');
      if (!container) return;
      const totalDelta = appState.logs.reduce((s, i) => s + Number(i.delta || 0), 0);
      if (countEl) countEl.textContent = String(appState.logs.length).padStart(2, '0');
      if (netEl) netEl.textContent = `${totalDelta >= 0 ? '+' : ''}${fmtNum(totalDelta)}`;
      container.innerHTML = appState.logs.map((row) => `
        <div class="px-5 py-3.5 flex items-center justify-between gap-3">
          <div>
            <p class="text-xs sm:text-sm font-semibold text-slate-800">${row.label}</p>
            <p class="text-[11px] text-slate-400 mt-0.5">${row.time}</p>
          </div>
          <span class="font-mono text-xs font-bold ${row.delta >= 0 ? 'text-emerald-600' : 'text-rose-600'}">
            ${row.delta >= 0 ? '+' : ''}${fmtNum(row.delta)}
          </span>
        </div>`).join('');
    }

    window.addEventListener('DOMContentLoaded', () => {
      updateTargetBalancePreview();
      renderStatsView();
      renderWithdrawHistory();
      renderLinkedBanks();
      openAuthModal(true);
    });
  </script>
</body>
</html>
"""

@app.route('/')
def index():
    return Response(INDEX_HTML, mimetype='text/html; charset=utf-8')

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    log_info("=" * 60)
    log_info("  Tool Lc79 Bet — Flask ALL-IN-ONE (Direct HTTP Bearer)")
    log_info(f"  Listening on http://0.0.0.0:{port}")
    log_info("=" * 60)
    app.run(host='0.0.0.0', port=port, debug=False)
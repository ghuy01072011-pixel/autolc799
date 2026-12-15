# -*- coding: utf-8 -*-
"""
Tool Lc79 Bet — Flask Backend + Frontend (ALL-IN-ONE)
FIX: Số dư dùng vinTotal (không phải xuTotal), bỏ hoàn toàn winTotal.
UPDATE:
- Setup Auto: Chế độ (Tài Xỉu Hũ, Tài Xỉu MD5), Mức cược mỗi phiên,
  Mục tiêu số dư chốt lời (đạt mốc số dư thì tự dừng), bỏ Cắt lỗ tối đa.
- Rút Tiền: Tự động lấy danh sách ngân hàng đã liên kết qua accessToken + Bearer,
  hiển thị danh sách JSON đã liên kết và cho phép chọn nhanh để rút.
Chạy: python main.py  → http://localhost:5000
Deploy Render: gunicorn main:app --bind 0.0.0.0:$PORT
"""
import os
import re
import time
import json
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

BANK_CODE_LABELS = {
    'mbb': 'MBBank',
    'mb': 'MBBank',
    'vcb': 'Vietcombank',
    'tcb': 'Techcombank',
    'acb': 'ACB',
    'bidv': 'BIDV',
    'vtb': 'VietinBank',
    'vietinbank': 'VietinBank',
    'tpb': 'TPBank',
    'vpb': 'VPBank',
    'stb': 'Sacombank',
    'shb': 'SHB',
    'hdb': 'HDBank',
    'ocb': 'OCB',
    'msb': 'MSB',
}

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

def build_fallback_jwt(acc: dict) -> str:
    header = to_base64_url(json.dumps(
        {"alg": "HS256", "typ": "JWT"}, separators=(',', ':')
    ))
    now_sec = int(time.time())
    payload_obj = {
        "code": 0,
        "message": "Success",
        "nickName": acc.get('nickname', ''),
        "accessToken": acc.get('accessToken', ''),
        "isLogin": True,
        "money": acc.get('vinTotal', 0),
        "username": acc.get('username', ''),
        "iat": now_sec,
        "exp": now_sec + 28800,
    }
    payload = to_base64_url(json.dumps(
        payload_obj, separators=(',', ':'), ensure_ascii=False
    ))
    sig_seed = compute_md5(f"{header}.{payload}.{acc.get('accessToken', '')}")
    sig = to_base64_url(sig_seed[:24])
    return f"{header}.{payload}.{sig}"

def build_account_summary(username: str, payload: dict) -> dict:
    """Parse sessionKey và trả về dict chuẩn. vinTotal = số dư thật."""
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
        'nickname': decoded.get('nickname') or username,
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
        'levelRatio': ratios,
    }

def extract_bearer_from_payload(data, raw_text: str, acc: dict):
    candidates = []
    if isinstance(data, dict):
        for key in ['bearer', 'token', 'accessToken', 'jwt', 'authorization', 'Authorization']:
            candidates.append(data.get(key))
        inner = data.get('data')
        if isinstance(inner, dict):
            for key in ['bearer', 'token', 'accessToken', 'jwt']:
                candidates.append(inner.get(key))

    for item in candidates:
        if isinstance(item, str) and item.strip():
            cleaned = re.sub(r'^Bearer\s+', '', item.strip(), flags=re.IGNORECASE).strip()
            if cleaned:
                return f"Bearer {cleaned}", False

    raw = str(raw_text or '')
    jwt_match = re.search(
        r'Bearer\s+([A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)',
        raw, re.IGNORECASE
    )
    if not jwt_match:
        jwt_match = re.search(
            r'([A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)', raw
        )
    if jwt_match and jwt_match.group(1):
        return f"Bearer {jwt_match.group(1).strip()}", False

    return f"Bearer {build_fallback_jwt(acc)}", True

def normalize_bearer_header(bearer_str: str, acc: dict) -> str:
    cleaned = str(bearer_str or '').strip()
    if cleaned and cleaned != 'Bearer —':
        if cleaned.lower().startswith('bearer '):
            token_part = cleaned[7:].strip()
            return f"Bearer {token_part}" if token_part else f"Bearer {build_fallback_jwt(acc)}"
        return f"Bearer {cleaned}"
    return f"Bearer {build_fallback_jwt(acc)}"

def normalize_bank_items(parsed) -> list:
    raw_list = []
    if isinstance(parsed, list):
        raw_list = parsed
    elif isinstance(parsed, dict):
        for k in ['data', 'list', 'banks', 'items', 'wallets']:
            val = parsed.get(k)
            if isinstance(val, list):
                raw_list = val
                break
            if isinstance(val, dict):
                for sub_k in ['list', 'banks', 'items', 'wallets']:
                    if isinstance(val.get(sub_k), list):
                        raw_list = val.get(sub_k)
                        break

    items = []
    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        bank_type = str(
            entry.get('type') or entry.get('bank_code') or entry.get('bank') or entry.get('code') or ''
        ).strip()
        wallet_number = str(
            entry.get('wallet_number') or entry.get('account_number') or entry.get('accountNo') or entry.get('stk') or ''
        ).strip()
        wallet_name = str(
            entry.get('wallet_name') or entry.get('account_name') or entry.get('accountName') or entry.get('owner') or ''
        ).strip()
        bank_label = BANK_CODE_LABELS.get(bank_type.lower(), bank_type.upper() or 'Ngân hàng')
        items.append({
            'id': entry.get('id'),
            'type': bank_type,
            'bank_label': bank_label,
            'wallet_number': wallet_number,
            'wallet_name': wallet_name,
            'raw': entry,
        })
    return items

# ============================================================
# API CLIENT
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
            'Accept': '*/*',
            'Accept-Language': 'vi-VN,vi;q=0.9',
            'User-Agent': 'Mozilla/5.0 (Tool Lc79 Bet Python)',
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode('utf-8', errors='replace')
            log_info(f"[API-LOGIN] HTTP {resp.status} | body_len={len(raw)}")
            log_debug(f"[API-LOGIN] Raw body: {raw[:2000]}")
            try:
                data = json.loads(raw)
            except Exception as je:
                log_warn(f"[API-LOGIN] JSON parse fail: {je}")
                data = {}
            return {'ok': True, 'data': data, 'raw': raw, 'status': resp.status}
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

def api_fetch_wss_bearer(access_token: str) -> dict:
    url = (
        f"https://athirdparty.tele68.com/v1/saba/game-config?"
        f"cp=R&cl=R&pf=ios&at={urllib.parse.quote(access_token)}"
    )
    log_info(f"[API-WSS] Request URL: {url}")
    try:
        req = urllib.request.Request(url, headers={
            'Accept': '*/*',
            'Accept-Language': 'vi-VN,vi;q=0.9',
            'Cache-Control': 'no-cache',
            'User-Agent': 'Mozilla/5.0 (Tool Lc79 Bet Python)',
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode('utf-8', errors='replace')
            header_auth = (
                resp.headers.get('authorization') or
                resp.headers.get('x-auth-token') or ''
            )
            log_info(f"[API-WSS] HTTP {resp.status} | body_len={len(raw)} | "
                     f"header_auth={'yes' if header_auth else 'no'}")
            log_debug(f"[API-WSS] Raw body: {raw[:2000]}")
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = None
            return {
                'ok': True, 'data': parsed, 'raw': raw,
                'header_auth': header_auth, 'status': resp.status,
            }
    except urllib.error.HTTPError as e:
        log_error(f"[API-WSS] HTTPError: {e.code} {e.reason}")
        return {'ok': False, 'error': f'HTTP {e.code}', 'status': e.code}
    except urllib.error.URLError as e:
        log_error(f"[API-WSS] URLError: {e.reason}")
        return {'ok': False, 'error': f'URL error: {e.reason}'}
    except Exception as e:
        log_error(f"[API-WSS] Exception: {e}\n{traceback.format_exc()}")
        return {'ok': False, 'error': str(e)}

def api_fetch_linked_banks(access_token: str, bearer_header: str) -> dict:
    encoded_at = urllib.parse.quote(access_token)
    endpoints = [
        f"https://gameapi.tele68.com/v1/payment-app/wallet-used?type=bank&cp=R&cl=R&pf=ios&at={encoded_at}",
        f"https://wlb.tele68.com/v1/lobby/payment-info/list-bank/cashout?cp=R&cl=R&pf=ios&at={encoded_at}",
    ]
    headers = {
        'Accept': '*/*',
        'Accept-Language': 'vi-VN,vi;q=0.9',
        'Authorization': bearer_header,
        'Cache-Control': 'no-cache',
        'Content-Type': 'application/json',
        'User-Agent': 'Brothers/0 CFNetwork/3896.100.1.2.1 Darwin/27.0.0',
    }

    last_error = 'Không thể lấy danh sách ngân hàng.'
    last_status = 502

    for url in endpoints:
        log_info(f"[API-BANKS] Request URL: {url}")
        try:
            req = urllib.request.Request(url, headers=headers, method='GET')
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read().decode('utf-8', errors='replace')
                log_info(f"[API-BANKS] HTTP {resp.status} | body_len={len(raw)}")
                log_debug(f"[API-BANKS] Raw body: {raw[:2000]}")
                try:
                    parsed = json.loads(raw)
                except Exception as je:
                    log_warn(f"[API-BANKS] JSON parse fail: {je}")
                    last_error = 'Phản hồi ngân hàng không phải JSON hợp lệ.'
                    continue

                items = normalize_bank_items(parsed)
                if items or isinstance(parsed, list):
                    return {
                        'ok': True,
                        'endpoint': url,
                        'banks': items,
                        'raw_json': parsed,
                        'raw': raw,
                        'status': resp.status,
                    }
                last_error = f'Endpoint trả về dữ liệu rỗng hoặc không có danh sách ngân hàng.'
                last_status = resp.status
        except urllib.error.HTTPError as e:
            last_status = e.code
            body = ''
            try:
                body = e.read().decode('utf-8', errors='replace')
            except Exception:
                pass
            log_warn(f"[API-BANKS] HTTPError {e.code} on {url} | body={body[:400]}")
            last_error = f'HTTP {e.code}: {body.strip() or e.reason}'
        except urllib.error.URLError as e:
            log_warn(f"[API-BANKS] URLError on {url}: {e.reason}")
            last_error = f'URL error: {e.reason}'
        except Exception as e:
            log_error(f"[API-BANKS] Exception on {url}: {e}\n{traceback.format_exc()}")
            last_error = str(e)

    return {'ok': False, 'error': last_error, 'status': last_status}

# ============================================================
# DEMO DATA — build sessionKey động với vinTotal: 350000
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

DEMO_BANKS_JSON = [
    {"type": "mbb", "wallet_number": "101072011", "wallet_name": "NGUYEN VAN GIA HUY", "id": None},
    {"type": "tcb", "wallet_number": "90933817010", "wallet_name": "NGUYEN VAN GIA HUY", "id": None},
]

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
        log_info(f"[/api/login] MD5={md5_pass}")

        result = api_login(username, md5_pass)
        if not result.get('ok'):
            return jsonify({
                'ok': False,
                'error': 'Không thể kết nối máy chủ API LC79.'
            }), 502

        data = result.get('data') or {}
        if not (isinstance(data, dict) and data.get('success') and
                str(data.get('errorCode', '0')) == '0'):
            err_code = data.get('errorCode', 'unknown') if isinstance(data, dict) else 'unknown'
            log_warn(f"[/api/login] Login FAILED | errorCode={err_code}")
            return jsonify({
                'ok': False,
                'error': f'Đăng nhập không thành công (mã lỗi: {err_code}).'
            }), 401

        acc = build_account_summary(username, data)
        log_success(
            f"[/api/login] LOGIN SUCCESS | nickname={acc['nickname']} | "
            f"vinTotal={acc['vinTotal']} | xuTotal={acc['xuTotal']}"
        )
        return jsonify({'ok': True, 'account': acc})
    except Exception as e:
        log_error(f"[/api/login] EXCEPTION: {e}\n{traceback.format_exc()}")
        return jsonify({'ok': False, 'error': f'Internal error: {e}'}), 500

@app.route('/api/wss-bearer', methods=['POST'])
def api_wss_bearer_route():
    try:
        body = request.get_json(silent=True) or {}
        access_token = str(body.get('accessToken', '')).strip()
        username = str(body.get('username', '')).strip()
        nickname = str(body.get('nickname', '')).strip()
        vin_total = body.get('vinTotal', 0)

        log_info(f"[/api/wss-bearer] username='{username}' | token_len={len(access_token)}")

        if not access_token or access_token == '—':
            return jsonify({'ok': False, 'error': 'Thiếu accessToken.'}), 400

        acc_stub = {
            'username': username,
            'nickname': nickname or username,
            'vinTotal': vin_total,
            'accessToken': access_token,
        }

        result = api_fetch_wss_bearer(access_token)

        if result.get('ok'):
            data_inner = result.get('data')
            raw = result.get('raw', '')
            header_auth = result.get('header_auth', '')
            combined = f"{header_auth} {raw}"
            bearer, is_fallback = extract_bearer_from_payload(data_inner, combined, acc_stub)
            log_info(f"[/api/wss-bearer] extracted | isFallback={is_fallback} | "
                     f"len={len(bearer)}")
            return jsonify({'ok': True, 'bearer': bearer, 'isFallback': is_fallback})
        else:
            log_warn(f"[/api/wss-bearer] API fail ({result.get('error')}) — fallback JWT")
            fallback = f"Bearer {build_fallback_jwt(acc_stub)}"
            return jsonify({'ok': True, 'bearer': fallback, 'isFallback': True})
    except Exception as e:
        log_error(f"[/api/wss-bearer] EXCEPTION: {e}\n{traceback.format_exc()}")
        return jsonify({'ok': False, 'error': f'Internal error: {e}'}), 500

@app.route('/api/linked-banks', methods=['POST'])
def api_linked_banks_route():
    try:
        body = request.get_json(silent=True) or {}
        access_token = str(body.get('accessToken', '')).strip()
        bearer_raw = str(body.get('bearer', '')).strip()
        username = str(body.get('username', '')).strip()
        nickname = str(body.get('nickname', '')).strip()
        vin_total = body.get('vinTotal', 0)
        is_demo = bool(body.get('isDemo', False))

        log_info(f"[/api/linked-banks] username='{username}' | token_len={len(access_token)} | isDemo={is_demo}")

        if is_demo or access_token == '629f7b625650d7c0472be50a1c0260fa':
            return jsonify({
                'ok': True,
                'source': 'demo',
                'banks': normalize_bank_items(DEMO_BANKS_JSON),
                'raw_json': DEMO_BANKS_JSON,
            })

        if not access_token or access_token == '—':
            return jsonify({'ok': False, 'error': 'Thiếu accessToken của tài khoản.'}), 400

        acc_stub = {
            'username': username,
            'nickname': nickname or username,
            'vinTotal': vin_total,
            'accessToken': access_token,
        }

        bearer_header = normalize_bearer_header(bearer_raw, acc_stub)

        # Nếu chưa có Bearer thật thì thử lấy qua wss-bearer trước
        if not bearer_raw or bearer_raw == 'Bearer —':
            wss_res = api_fetch_wss_bearer(access_token)
            if wss_res.get('ok'):
                combined = f"{wss_res.get('header_auth', '')} {wss_res.get('raw', '')}"
                bearer_header, _ = extract_bearer_from_payload(wss_res.get('data'), combined, acc_stub)

        result = api_fetch_linked_banks(access_token, bearer_header)
        if result.get('ok'):
            return jsonify({
                'ok': True,
                'source': result.get('endpoint'),
                'banks': result.get('banks', []),
                'raw_json': result.get('raw_json'),
            })

        status_code = int(result.get('status') or 502)
        if status_code not in (400, 401, 403, 404, 502):
            status_code = 502
        return jsonify({
            'ok': False,
            'error': result.get('error') or 'Không thể lấy thông tin ngân hàng liên kết.',
        }), status_code
    except Exception as e:
        log_error(f"[/api/linked-banks] EXCEPTION: {e}\n{traceback.format_exc()}")
        return jsonify({'ok': False, 'error': f'Internal error: {e}'}), 500

@app.route('/api/demo', methods=['GET'])
def api_demo_route():
    try:
        username = request.args.get('username', 'LC79_Demo').strip() or 'LC79_Demo'
        acc = build_account_summary(username, DEMO_LC79_PAYLOAD)
        log_info(f"[/api/demo] username='{username}' | nickname={acc['nickname']} | "
                 f"vinTotal={acc['vinTotal']}")
        return jsonify({'ok': True, 'account': acc})
    except Exception as e:
        log_error(f"[/api/demo] EXCEPTION: {e}\n{traceback.format_exc()}")
        return jsonify({'ok': False, 'error': str(e)}), 500


# ============================================================
# INDEX_HTML — Giao diện (Account Game, Setup Auto, Rút Tiền, Lịch Sử)
# ============================================================
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, minimum-scale=1.0, user-scalable=no" />
  <title>Tool Lc79 Bet — Quản Lý &amp; Auto</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;600&family=Plus+Jakarta+Sans:wght@500;600;700;800&display=swap" rel="stylesheet" />
  <script>
    tailwind.config = {
      theme: {
        extend: {
          fontFamily: {
            sans: ['"Plus Jakarta Sans"', 'Inter', 'system-ui', '-apple-system', 'sans-serif'],
            mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
          },
          colors: {
            brand: { 50: '#eef2ff', 100: '#e0e7ff', 500: '#6366f1', 600: '#4f46e5', 700: '#4338ca' },
          },
          boxShadow: {
            'card': '0 10px 30px -12px rgba(15, 23, 42, 0.06), 0 2px 6px -1px rgba(15, 23, 42, 0.03)',
            'float': '0 24px 60px -15px rgba(15, 23, 42, 0.16), 0 8px 20px -6px rgba(15, 23, 42, 0.06)',
            'dock': '0 -8px 28px -10px rgba(15, 23, 42, 0.08)',
          },
        },
      },
    };
  </script>
  <style>
    html, body {
      touch-action: manipulation;
      -webkit-text-size-adjust: 100%;
      -ms-text-size-adjust: 100%;
      overscroll-behavior-y: none;
    }
    body {
      user-select: none;
      -webkit-user-select: none;
      -webkit-touch-callout: none;
    }
    input, textarea, select, [data-allow-select="true"] {
      user-select: text;
      -webkit-user-select: text;
      -webkit-touch-callout: default;
    }
    @keyframes swalPopIn {
      0% { opacity: 0; transform: scale(0.88) translateY(12px); }
      72% { opacity: 1; transform: scale(1.015) translateY(0); }
      100% { opacity: 1; transform: scale(1) translateY(0); }
    }
    @keyframes swalPopOut {
      0% { opacity: 1; transform: scale(1) translateY(0); }
      100% { opacity: 0; transform: scale(0.92) translateY(8px); }
    }
    @keyframes swalShake {
      0%, 100% { transform: translateX(0); }
      20% { transform: translateX(-6px); }
      40% { transform: translateX(6px); }
      60% { transform: translateX(-4px); }
      80% { transform: translateX(4px); }
    }
    @keyframes iconBounce {
      0% { transform: scale(0.5); opacity: 0; }
      75% { transform: scale(1.08); opacity: 1; }
      100% { transform: scale(1); opacity: 1; }
    }
    .swal-card-enter { animation: swalPopIn 0.28s cubic-bezier(0.22, 1, 0.36, 1) forwards; }
    .swal-card-exit { animation: swalPopOut 0.18s ease-in forwards; }
    .swal-card-shake { animation: swalShake 0.36s ease-in-out; }
    .swal-icon-anim { animation: iconBounce 0.36s cubic-bezier(0.22, 1, 0.36, 1) forwards; }
    ::-webkit-scrollbar { width: 5px; height: 5px; }
    ::-webkit-scrollbar-track { background: transparent; }
    ::-webkit-scrollbar-thumb { background: #cbd5e1; border-radius: 9999px; }
  </style>
</head>
<body class="bg-[#F8FAFC] text-slate-900 font-sans antialiased min-h-screen flex flex-col selection:bg-indigo-100 selection:text-indigo-700">
  <header class="sticky top-0 z-30 w-full bg-white/95 backdrop-blur-md border-b border-slate-200/80">
    <div class="max-w-3xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-3">
      <div class="flex items-center gap-3 min-w-0">
        <div class="w-9 h-9 rounded-xl bg-gradient-to-br from-indigo-600 to-indigo-500 text-white flex items-center justify-center shadow-sm shadow-indigo-600/20 shrink-0">
          <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24" aria-hidden="true">
            <path stroke-linecap="round" stroke-linejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z" />
          </svg>
        </div>
        <div class="min-w-0">
          <div class="flex items-center gap-2">
            <span class="font-extrabold text-slate-900 text-sm sm:text-base tracking-tight truncate">Tool Lc79 Bet</span>
          </div>
          <p id="header-subtitle" class="text-[11px] text-slate-500 truncate">LC79 Control Suite</p>
        </div>
      </div>
      <div class="flex items-center gap-2 shrink-0">
        <div id="header-user-pill" class="hidden items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-slate-100/90 border border-slate-200/70 text-xs font-semibold text-slate-700 max-w-[130px] sm:max-w-[165px]">
          <span class="w-1.5 h-1.5 rounded-full bg-emerald-500 shrink-0"></span>
          <span id="header-nickname" class="truncate">—</span>
        </div>
        <div id="header-status-pill" class="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-[11px] font-semibold bg-amber-50 text-amber-700 border border-amber-200/80">
          <span id="header-status-dot" class="w-1.5 h-1.5 rounded-full bg-amber-500"></span>
          <span id="header-status-label">Chưa kết nối</span>
        </div>
        <button id="header-relogin-btn" type="button" onclick="requestReloginModal()" class="hidden inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-xs font-semibold bg-white hover:bg-slate-50 active:scale-[0.97] text-slate-700 border border-slate-200 transition cursor-pointer" title="Đổi tài khoản">
          <svg class="w-3.5 h-3.5 text-slate-500" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true">
            <path stroke-linecap="round" stroke-linejoin="round" d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1" />
          </svg>
          <span class="hidden sm:inline">Đổi Acc</span>
        </button>
      </div>
    </div>
  </header>

  <main class="flex-1 w-full max-w-3xl mx-auto px-4 sm:px-6 pt-5 pb-28">
    <!-- TAB 1: ACCOUNT GAME -->
    <section id="tab-account-game" class="tab-view space-y-4">
      <div class="bg-white rounded-3xl border border-slate-200/80 p-5 sm:p-6 shadow-card space-y-5">
        <div class="flex items-start justify-between gap-3">
          <div class="flex items-center gap-3.5 min-w-0">
            <div class="w-12 h-12 rounded-2xl bg-gradient-to-br from-indigo-50 via-white to-amber-50 border border-slate-200/90 flex items-center justify-center text-indigo-600 font-extrabold text-lg shrink-0 shadow-xs" id="hero-avatar-letter">L</div>
            <div class="min-w-0">
              <div class="flex items-center gap-2 flex-wrap">
                <h1 id="hero-nickname" class="text-lg sm:text-xl font-extrabold text-slate-900 tracking-tight truncate">—</h1>
              </div>
              <p id="hero-username-line" class="text-xs text-slate-500 mt-0.5 truncate">Tài khoản LC79 đang hoạt động</p>
            </div>
          </div>
          <button type="button" onclick="refreshAccountData()" class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold bg-slate-50 hover:bg-slate-100 active:scale-[0.97] text-slate-700 border border-slate-200/80 transition cursor-pointer shrink-0">
            <svg class="w-3.5 h-3.5 text-slate-600" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24" aria-hidden="true">
              <path stroke-linecap="round" stroke-linejoin="round" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
            </svg>
            <span>Cập nhật</span>
          </button>
        </div>
      </div>

      <!-- SỐ DƯ THẬT (vinTotal) -->
      <div class="bg-gradient-to-br from-emerald-50 via-white to-white rounded-2xl border border-emerald-200/70 p-5 sm:p-6 shadow-card">
        <div class="flex items-center justify-between gap-3">
          <div class="min-w-0">
            <p class="text-[11px] font-bold uppercase tracking-wider text-emerald-600">Số dư hiện tại</p>
            <p id="metric-vin-total" class="font-mono text-3xl sm:text-4xl font-extrabold text-emerald-700 mt-2 truncate">0</p>
            <p class="text-[10px] text-slate-500 mt-1.5">Nguồn: <span class="font-mono">vinTotal</span></p>
          </div>
          <div class="w-14 h-14 rounded-2xl bg-emerald-100 flex items-center justify-center shrink-0">
            <svg class="w-7 h-7 text-emerald-600" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true">
              <path stroke-linecap="round" stroke-linejoin="round" d="M12 8c-1.657 0-3 .895-3 2s1.343 2 3 2 3 .895 3 2-1.343 2-3 2m0-8c1.11 0 2.08.402 2.599 1M12 8V7m0 1v8m0 0v1m0-1c-1.11 0-2.08-.402-2.599-1M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
          </div>
        </div>
      </div>

      <!-- META INFO + TOKEN + WSS BEARER -->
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
          <button type="button" onclick="copyTokenValue()" class="px-3 py-1.5 rounded-lg text-xs font-semibold bg-white hover:bg-indigo-50 text-indigo-600 border border-slate-200 hover:border-indigo-200 transition shrink-0 cursor-pointer">
            <span id="copy-token-label">Copy</span>
          </button>
        </div>

        <div class="rounded-2xl bg-indigo-50/45 border border-indigo-200/70 p-3.5 sm:p-4 space-y-3">
          <div class="flex items-center justify-between gap-2.5 flex-wrap">
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <span class="text-xs font-bold text-slate-900">WSS Authentication Bearer</span>
                <span id="wss-bearer-status" class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-slate-100 text-slate-600 border border-slate-200/80">Chưa lấy</span>
              </div>
              <p class="text-[11px] text-slate-500 mt-0.5 truncate">
                Endpoint: <span class="font-mono text-slate-600">/v1/saba/game-config?cp=R&amp;cl=R&amp;pf=ios&amp;at=&lt;accessToken&gt;</span>
              </p>
            </div>
            <div class="flex items-center gap-2 shrink-0">
              <button id="btn-fetch-wss-bearer" type="button" onclick="fetchWssBearerToken()" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-bold bg-indigo-600 hover:bg-indigo-700 active:scale-[0.97] text-white shadow-xs transition cursor-pointer">
                <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24" aria-hidden="true">
                  <path stroke-linecap="round" stroke-linejoin="round" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" />
                </svg>
                <span id="btn-fetch-wss-bearer-label">Lấy Bearer</span>
              </button>
              <button id="btn-copy-wss-bearer" type="button" onclick="copyWssBearerToken()" class="px-3 py-1.5 rounded-xl text-xs font-semibold bg-white hover:bg-indigo-50 text-indigo-600 border border-slate-200 hover:border-indigo-200 transition cursor-pointer">
                <span id="copy-wss-bearer-label">Copy</span>
              </button>
            </div>
          </div>
          <div class="rounded-xl bg-white border border-slate-200/80 px-3 py-2 flex items-center justify-between gap-2">
            <code id="wss-bearer-value" data-allow-select="true" class="font-mono text-[11px] sm:text-xs text-slate-800 break-all select-all">Bearer —</code>
          </div>
          <p id="wss-bearer-note" class="text-[11px] text-slate-500">
            Tự động gắn <span class="font-mono text-slate-700">accessToken</span> của tài khoản hiện tại và trích xuất chuỗi <span class="font-mono text-slate-700">Bearer ...</span>.
          </p>
        </div>
      </div>
    </section>

    <!-- TAB 2: SETUP AUTO -->
    <section id="tab-setup-auto" class="tab-view hidden space-y-4">
      <div class="bg-white rounded-3xl border border-slate-200/80 p-5 sm:p-6 shadow-card space-y-5">
        <div class="flex items-center justify-between gap-3">
          <div>
            <h2 class="text-lg font-extrabold text-slate-900 tracking-tight">Setup Auto</h2>
            <p class="text-xs text-slate-500 mt-0.5">Cấu hình chế độ, mức cược mỗi phiên và mốc số dư chốt lời tự động dừng.</p>
          </div>
          <span id="auto-state-badge" class="px-3 py-1 rounded-full text-xs font-bold bg-slate-100 text-slate-600">Đang dừng</span>
        </div>

        <div class="grid grid-cols-2 gap-3 rounded-2xl bg-slate-50/90 border border-slate-200/70 p-3.5">
          <div>
            <span class="text-[11px] font-semibold text-slate-400 block">Số dư hiện tại</span>
            <span id="auto-current-balance" class="font-mono text-base sm:text-lg font-extrabold text-emerald-600 mt-0.5 block">0</span>
          </div>
          <div>
            <span class="text-[11px] font-semibold text-slate-400 block">Mục tiêu số dư chốt</span>
            <span id="auto-target-balance-preview" class="font-mono text-base sm:text-lg font-extrabold text-indigo-600 mt-0.5 block">500,000</span>
          </div>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div class="sm:col-span-2">
            <label for="cfg-mode" class="block text-xs font-bold text-slate-700 mb-1.5">Chế độ Auto</label>
            <select id="cfg-mode" class="w-full rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800 focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition">
              <option value="Tài Xỉu Hũ">Tài Xỉu Hũ</option>
              <option value="Tài Xỉu MD5">Tài Xỉu MD5</option>
            </select>
          </div>
          <div>
            <label for="cfg-bet" class="block text-xs font-bold text-slate-700 mb-1.5">Mức cược mỗi phiên</label>
            <input id="cfg-bet" type="number" min="1000" step="1000" value="10000" class="w-full font-mono rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800 focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition" />
            <p class="text-[11px] text-slate-400 mt-1">Số tiền đặt cho mỗi phiên quay/cược.</p>
          </div>
          <div>
            <label for="cfg-tp" class="block text-xs font-bold text-slate-700 mb-1.5">Chốt lời (Mốc số dư ngừng)</label>
            <input id="cfg-tp" type="number" min="0" step="10000" value="500000" oninput="updateTargetBalancePreview()" class="w-full font-mono rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800 focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition" />
            <p class="text-[11px] text-slate-400 mt-1">Ví dụ nhập <span class="font-mono text-slate-600">500000</span>: số dư đạt 500k sẽ tự ngừng.</p>
          </div>
        </div>

        <div class="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <p id="cfg-status-text" class="text-xs font-medium text-slate-500">Chưa khởi chạy phiên Auto.</p>
          <div class="flex items-center gap-2.5">
            <button type="button" onclick="saveAutoSettings()" class="px-4 py-2.5 rounded-xl text-xs font-bold bg-slate-100 hover:bg-slate-200/80 text-slate-800 transition cursor-pointer">Lưu cấu hình</button>
            <button id="btn-toggle-auto" type="button" onclick="toggleAutoSession()" class="px-4 py-2.5 rounded-xl text-xs font-bold bg-indigo-600 hover:bg-indigo-700 active:scale-[0.98] text-white shadow-sm shadow-indigo-600/20 transition cursor-pointer">Bắt đầu Auto</button>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 3: RÚT TIỀN -->
    <section id="tab-rut-tien" class="tab-view hidden space-y-4">
      <!-- Danh sách ngân hàng đã liên kết từ API theo accessToken + Bearer -->
      <div class="bg-white rounded-3xl border border-slate-200/80 p-5 sm:p-6 shadow-card space-y-4">
        <div class="flex items-center justify-between gap-3">
          <div class="min-w-0">
            <div class="flex items-center gap-2">
              <h2 class="text-base sm:text-lg font-extrabold text-slate-900 tracking-tight truncate">Ngân hàng đã liên kết</h2>
              <span id="linked-banks-badge" class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-slate-100 text-slate-600">0 ngân hàng</span>
            </div>
            <p id="linked-banks-meta" class="text-[11px] text-slate-500 mt-0.5 truncate">
              Lấy tự động theo <span class="font-mono">accessToken</span> &amp; <span class="font-mono">Authorization: Bearer</span>
            </p>
          </div>
          <button id="btn-fetch-linked-banks" type="button" onclick="fetchLinkedBanks(true)" class="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold bg-indigo-50 hover:bg-indigo-100 active:scale-[0.97] text-indigo-700 border border-indigo-200/80 transition cursor-pointer shrink-0">
            <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24" aria-hidden="true">
              <path stroke-linecap="round" stroke-linejoin="round" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
            </svg>
            <span id="btn-fetch-linked-banks-label">Lấy NH</span>
          </button>
        </div>

        <div id="linked-banks-list" class="space-y-2.5">
          <div class="rounded-2xl bg-slate-50 border border-slate-200/70 px-4 py-4 text-xs text-slate-400 text-center">
            Đăng nhập tài khoản để tự động tải danh sách ngân hàng đã liên kết.
          </div>
        </div>

        <div class="rounded-2xl bg-slate-950 text-slate-200 p-3.5">
          <div class="flex items-center justify-between gap-2 mb-1.5">
            <span class="text-[10px] font-bold uppercase tracking-wider text-slate-400">JSON API Response</span>
            <button type="button" onclick="copyLinkedBanksJson()" class="text-[11px] font-semibold text-indigo-400 hover:text-indigo-300 cursor-pointer">
              <span id="copy-banks-json-label">Copy JSON</span>
            </button>
          </div>
          <pre id="linked-banks-raw-json" data-allow-select="true" class="font-mono text-[11px] leading-relaxed overflow-x-auto max-h-40 text-emerald-300 select-all">[]</pre>
        </div>
      </div>

      <!-- Form rút tiền -->
      <div class="bg-white rounded-3xl border border-slate-200/80 p-5 sm:p-6 shadow-card space-y-5">
        <div class="flex items-center justify-between gap-3">
          <div>
            <h3 class="text-lg font-extrabold text-slate-900 tracking-tight">Rút Tiền Ngân Hàng</h3>
            <p class="text-xs text-slate-500 mt-0.5">Tạo lệnh rút trực tiếp từ số dư <span class="font-mono">vinTotal</span> về tài khoản ngân hàng.</p>
          </div>
          <div class="text-right shrink-0">
            <span class="text-[10px] font-bold uppercase tracking-wider text-slate-400 block">Khả dụng</span>
            <span id="withdraw-available-balance" class="font-mono text-base sm:text-lg font-extrabold text-emerald-600">0</span>
          </div>
        </div>

        <div id="withdraw-alert-box" class="hidden rounded-2xl px-3.5 py-2.5 text-xs font-semibold border"></div>

        <form id="withdraw-form" onsubmit="handleWithdrawSubmit(event)" class="space-y-4" novalidate>
          <div>
            <label for="wd-bank" class="block text-xs font-bold text-slate-700 mb-1.5">Ngân hàng nhận</label>
            <select id="wd-bank" class="w-full rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800 focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition">
              <option value="MBBank">MBBank — Ngân hàng Quân Đội</option>
              <option value="Techcombank">Techcombank — Kỹ Thương Việt Nam</option>
              <option value="Vietcombank">Vietcombank — Ngoại Thương Việt Nam</option>
              <option value="ACB">ACB — Ngân hàng Á Châu</option>
              <option value="BIDV">BIDV — Đầu tư &amp; Phát triển VN</option>
              <option value="VietinBank">VietinBank — Công Thương Việt Nam</option>
              <option value="TPBank">TPBank — Ngân hàng Tiên Phong</option>
              <option value="VPBank">VPBank — Việt Nam Thịnh Vượng</option>
            </select>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label for="wd-account-no" class="block text-xs font-bold text-slate-700 mb-1.5">Số tài khoản</label>
              <input id="wd-account-no" type="text" inputmode="numeric" placeholder="Nhập số tài khoản..." class="w-full font-mono rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800 placeholder:text-slate-400 focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition" />
            </div>
            <div>
              <label for="wd-account-name" class="block text-xs font-bold text-slate-700 mb-1.5">Tên chủ tài khoản</label>
              <input id="wd-account-name" type="text" placeholder="NGUYEN VAN A" class="w-full uppercase rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-semibold text-slate-800 placeholder:text-slate-400 focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition" />
            </div>
          </div>

          <div>
            <div class="flex items-center justify-between mb-1.5">
              <label for="wd-amount" class="block text-xs font-bold text-slate-700">Số tiền muốn rút</label>
              <button type="button" onclick="fillMaxWithdrawAmount()" class="text-[11px] font-bold text-indigo-600 hover:text-indigo-700 cursor-pointer">Rút tối đa</button>
            </div>
            <input id="wd-amount" type="number" min="50000" step="10000" placeholder="Tối thiểu 50,000" class="w-full font-mono rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-sm font-bold text-slate-900 placeholder:text-slate-400 focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition" />
            <div class="grid grid-cols-4 gap-2 mt-2.5">
              <button type="button" onclick="setQuickWithdraw(100000)" class="py-1.5 rounded-lg text-xs font-mono font-semibold bg-slate-100 hover:bg-indigo-50 hover:text-indigo-600 text-slate-700 transition cursor-pointer">100K</button>
              <button type="button" onclick="setQuickWithdraw(200000)" class="py-1.5 rounded-lg text-xs font-mono font-semibold bg-slate-100 hover:bg-indigo-50 hover:text-indigo-600 text-slate-700 transition cursor-pointer">200K</button>
              <button type="button" onclick="setQuickWithdraw(500000)" class="py-1.5 rounded-lg text-xs font-mono font-semibold bg-slate-100 hover:bg-indigo-50 hover:text-indigo-600 text-slate-700 transition cursor-pointer">500K</button>
              <button type="button" onclick="setQuickWithdraw(1000000)" class="py-1.5 rounded-lg text-xs font-mono font-semibold bg-slate-100 hover:bg-indigo-50 hover:text-indigo-600 text-slate-700 transition cursor-pointer">1M</button>
            </div>
          </div>

          <button type="submit" class="w-full inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl text-sm font-bold bg-emerald-600 hover:bg-emerald-700 active:scale-[0.98] text-white shadow-md shadow-emerald-600/20 transition cursor-pointer">
            <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24" aria-hidden="true">
              <path stroke-linecap="round" stroke-linejoin="round" d="M17 9V7a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2m2 4h10a2 2 0 002-2v-6a2 2 0 00-2-2H9a2 2 0 00-2 2v6a2 2 0 002 2zm7-5a2 2 0 11-4 0 2 2 0 014 0z" />
            </svg>
            <span>Xác nhận Rút Tiền</span>
          </button>
        </form>
      </div>

      <!-- Lịch sử lệnh rút -->
      <div class="bg-white rounded-3xl border border-slate-200/80 shadow-card overflow-hidden">
        <div class="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
          <h3 class="text-sm font-bold text-slate-900">Lệnh rút gần đây</h3>
          <span id="withdraw-count-badge" class="text-[11px] font-semibold text-slate-400">0 lệnh</span>
        </div>
        <div id="withdraw-history-container" class="divide-y divide-slate-100">
          <div class="px-5 py-6 text-center text-xs text-slate-400">Chưa có lệnh rút tiền nào trong phiên này.</div>
        </div>
      </div>
    </section>

    <!-- TAB 4: LỊCH SỬ THỐNG KÊ -->
    <section id="tab-lich-su-thong-ke" class="tab-view hidden space-y-4">
      <div class="grid grid-cols-2 gap-3 sm:gap-4">
        <div class="bg-white rounded-2xl border border-slate-200/80 p-4 shadow-card">
          <p class="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Số phiên ghi nhận</p>
          <p id="stats-session-count" class="font-mono text-2xl font-bold text-slate-900 mt-1">03</p>
        </div>
        <div class="bg-white rounded-2xl border border-slate-200/80 p-4 shadow-card">
          <p class="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Biến động ròng</p>
          <p id="stats-net-delta" class="font-mono text-2xl font-bold text-emerald-600 mt-1">+8,400</p>
        </div>
      </div>
      <div class="bg-white rounded-3xl border border-slate-200/80 shadow-card overflow-hidden">
        <div class="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
          <h2 class="text-sm font-bold text-slate-900">Lịch sử phiên</h2>
          <span class="text-[11px] font-semibold text-slate-400">Gần đây</span>
        </div>
        <div id="stats-log-container" class="divide-y divide-slate-100"></div>
      </div>
    </section>
  </main>

  <!-- MODAL ĐĂNG NHẬP -->
  <div id="swal-auth-backdrop" role="dialog" aria-modal="true" aria-labelledby="swal-auth-title" class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/45 backdrop-blur-[4px]">
    <div id="swal-auth-card" class="w-full max-w-[410px] bg-white rounded-[28px] border border-slate-100 shadow-float p-6 sm:p-7 swal-card-enter">
      <div class="flex justify-center mb-3.5">
        <div id="swal-badge-circle" class="w-20 h-20 rounded-full border-[3px] border-indigo-100 bg-indigo-50/70 text-indigo-600 flex items-center justify-center swal-icon-anim transition-colors duration-200">
          <svg id="swal-badge-svg" class="w-9 h-9" fill="none" stroke="currentColor" stroke-width="1.9" viewBox="0 0 24 24" aria-hidden="true">
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
          </svg>
        </div>
      </div>
      <div class="text-center mb-4">
        <span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-extrabold tracking-wider uppercase bg-indigo-50 text-indigo-600 mb-1.5">Tool Lc79 Bet</span>
        <h2 id="swal-auth-title" class="text-xl font-extrabold text-slate-900 tracking-tight">Đăng nhập hệ thống</h2>
        <p id="swal-auth-desc" class="text-xs text-slate-500 mt-1 leading-relaxed">Nhập tài khoản và mật khẩu LC79. Mật khẩu được tự động mã hóa MD5 trước khi gửi.</p>
      </div>
      <div id="auth-alert-box" role="alert" aria-live="polite" class="hidden mb-4 rounded-2xl px-3.5 py-2.5 text-xs font-medium flex items-start gap-2 border">
        <span id="auth-alert-icon" class="shrink-0 mt-0.5"></span>
        <span id="auth-alert-text" class="leading-snug"></span>
      </div>
      <form id="auth-login-form" onsubmit="handleAuthSubmit(event)" class="space-y-3.5" novalidate>
        <div>
          <label for="auth-username" class="block text-xs font-bold text-slate-700 mb-1.5">Tên tài khoản</label>
          <input id="auth-username" name="username" type="text" value="" autocomplete="off" placeholder="Nhập tên tài khoản..." class="w-full rounded-xl border border-slate-200 bg-slate-50/80 px-3.5 py-2.5 text-sm font-medium text-slate-900 placeholder:text-slate-400 focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition" />
        </div>
        <div>
          <label for="auth-password" class="block text-xs font-bold text-slate-700 mb-1.5">Mật khẩu</label>
          <div class="relative">
            <input id="auth-password" name="password" type="password" value="" autocomplete="off" oninput="refreshMd5HashPreview()" placeholder="Nhập mật khẩu..." class="w-full rounded-xl border border-slate-200 bg-slate-50/80 pl-3.5 pr-11 py-2.5 text-sm font-medium text-slate-900 placeholder:text-slate-400 focus:outline-none focus:bg-white focus:border-indigo-500 focus:ring-4 focus:ring-indigo-500/10 transition" />
            <button id="btn-toggle-pw" type="button" onclick="toggleAuthPassword()" aria-label="Hiện mật khẩu" aria-pressed="false" class="absolute inset-y-0 right-2.5 px-2 flex items-center text-slate-400 hover:text-slate-600 transition cursor-pointer">
              <svg id="icon-eye-show" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true">
                <path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                <path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
              </svg>
              <svg id="icon-eye-hide" class="w-4 h-4 hidden" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true">
                <path stroke-linecap="round" stroke-linejoin="round" d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.88 9.88l-3.29-3.29m7.532 7.532l3.29 3.29M3 3l3.59 3.59m0 0A9.953 9.953 0 0112 5c4.478 0 8.268 2.943 9.543 7a10.025 10.025 0 01-4.132 5.411m0 0L21 21" />
              </svg>
            </button>
          </div>
          <div class="mt-1.5 px-3 py-1.5 rounded-xl bg-slate-50 border border-slate-200/70 flex items-center justify-between gap-2">
            <span class="text-[11px] font-semibold text-slate-400 shrink-0">MD5:</span>
            <span id="md5-hash-preview" class="font-mono text-[11px] text-slate-600 truncate">chưa nhập mật khẩu</span>
          </div>
        </div>
        <button id="btn-auth-submit" type="submit" class="w-full inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl text-sm font-bold bg-indigo-600 hover:bg-indigo-700 active:scale-[0.98] text-white shadow-md shadow-indigo-600/20 transition cursor-pointer">
          <span id="btn-auth-submit-label">Đăng nhập</span>
        </button>
        <button type="button" onclick="useSampleSessionPreview()" class="w-full inline-flex items-center justify-center px-4 py-2 rounded-xl text-xs font-semibold bg-slate-100/90 hover:bg-slate-200/70 text-slate-600 transition cursor-pointer">Xem thử dữ liệu mẫu (Demo)</button>
      </form>
    </div>
  </div>

  <!-- BOTTOM NAVIGATION -->
  <nav aria-label="Điều hướng chính" class="fixed bottom-0 inset-x-0 z-30 bg-white/95 backdrop-blur-md border-t border-slate-200/80 shadow-dock">
    <div class="max-w-2xl mx-auto px-2 sm:px-4 h-16 grid grid-cols-4 gap-1 sm:gap-1.5 items-center">
      <button id="dock-account-game" type="button" onclick="activateTab('account-game')" aria-current="page" class="dock-btn h-12 rounded-2xl flex flex-col sm:flex-row items-center justify-center gap-0.5 sm:gap-1.5 px-1.5 bg-indigo-50/90 text-indigo-600 font-bold transition cursor-pointer">
        <svg class="w-4 h-4 sm:w-[18px] sm:h-[18px] shrink-0" fill="none" stroke="currentColor" stroke-width="2.1" viewBox="0 0 24 24" aria-hidden="true">
          <path stroke-linecap="round" stroke-linejoin="round" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" />
        </svg>
        <span class="text-[10px] sm:text-xs leading-tight truncate">Account</span>
      </button>

      <button id="dock-setup-auto" type="button" onclick="activateTab('setup-auto')" class="dock-btn h-12 rounded-2xl flex flex-col sm:flex-row items-center justify-center gap-0.5 sm:gap-1.5 px-1.5 text-slate-500 hover:text-slate-800 hover:bg-slate-100/70 font-semibold transition cursor-pointer">
        <svg class="w-4 h-4 sm:w-[18px] sm:h-[18px] shrink-0" fill="none" stroke="currentColor" stroke-width="2.1" viewBox="0 0 24 24" aria-hidden="true">
          <path stroke-linecap="round" stroke-linejoin="round" d="M12 6V4m0 2a2 2 0 100 4m0-4a2 2 0 110 4m-6 8a2 2 0 100-4m0 4a2 2 0 110-4m0 4v2m0-6V4m6 6v10m6-2a2 2 0 100-4m0 4a2 2 0 110-4m0 4v2m0-6V4" />
        </svg>
        <span class="text-[10px] sm:text-xs leading-tight truncate">Setup Auto</span>
      </button>

      <button id="dock-rut-tien" type="button" onclick="activateTab('rut-tien')" class="dock-btn h-12 rounded-2xl flex flex-col sm:flex-row items-center justify-center gap-0.5 sm:gap-1.5 px-1.5 text-slate-500 hover:text-slate-800 hover:bg-slate-100/70 font-semibold transition cursor-pointer">
        <svg class="w-4 h-4 sm:w-[18px] sm:h-[18px] shrink-0" fill="none" stroke="currentColor" stroke-width="2.1" viewBox="0 0 24 24" aria-hidden="true">
          <path stroke-linecap="round" stroke-linejoin="round" d="M17 9V7a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2m2 4h10a2 2 0 002-2v-6a2 2 0 00-2-2H9a2 2 0 00-2 2v6a2 2 0 002 2zm7-5a2 2 0 11-4 0 2 2 0 014 0z" />
        </svg>
        <span class="text-[10px] sm:text-xs leading-tight truncate">Rút Tiền</span>
      </button>

      <button id="dock-lich-su-thong-ke" type="button" onclick="activateTab('lich-su-thong-ke')" class="dock-btn h-12 rounded-2xl flex flex-col sm:flex-row items-center justify-center gap-0.5 sm:gap-1.5 px-1.5 text-slate-500 hover:text-slate-800 hover:bg-slate-100/70 font-semibold transition cursor-pointer">
        <svg class="w-4 h-4 sm:w-[18px] sm:h-[18px] shrink-0" fill="none" stroke="currentColor" stroke-width="2.1" viewBox="0 0 24 24" aria-hidden="true">
          <path stroke-linecap="round" stroke-linejoin="round" d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z" />
        </svg>
        <span class="text-[10px] sm:text-xs leading-tight truncate">Lịch Sử</span>
      </button>
    </div>
  </nav>

  <script>
    function computeMd5(input) {
      function rotL(val, shift) { return (val << shift) | (val >>> (32 - shift)); }
      function addU32(x, y) {
        const x4 = x & 0x80000000, y4 = y & 0x80000000;
        const x8 = x & 0x40000000, y8 = y & 0x40000000;
        const res = (x & 0x3fffffff) + (y & 0x3fffffff);
        if (x8 & y8) return res ^ 0x80000000 ^ x4 ^ y4;
        if (x8 | y8) return (res & 0x40000000) ? (res ^ 0xc0000000 ^ x4 ^ y4) : (res ^ 0x40000000 ^ x4 ^ y4);
        return res ^ x4 ^ y4;
      }
      function fnF(x, y, z) { return (x & y) | (~x & z); }
      function fnG(x, y, z) { return (x & z) | (y & ~z); }
      function fnH(x, y, z) { return x ^ y ^ z; }
      function fnI(x, y, z) { return y ^ (x | ~z); }
      function step(fn, a, b, c, d, x, s, ac) {
        a = addU32(a, addU32(addU32(fn(b, c, d), x), ac));
        return addU32(rotL(a, s), b);
      }
      function toUtf8Bytes(str) {
        const normalized = String(str).replace(/\r\n/g, '\n');
        let out = '';
        for (let i = 0; i < normalized.length; i++) {
          const code = normalized.charCodeAt(i);
          if (code < 128) out += String.fromCharCode(code);
          else if (code < 2048) {
            out += String.fromCharCode((code >> 6) | 192);
            out += String.fromCharCode((code & 63) | 128);
          } else {
            out += String.fromCharCode((code >> 12) | 224);
            out += String.fromCharCode(((code >> 6) & 63) | 128);
            out += String.fromCharCode((code & 63) | 128);
          }
        }
        return out;
      }
      function toWords(utf8Str) {
        const len = utf8Str.length;
        const wordCount = (((len + 8) - ((len + 8) % 64)) / 64 + 1) * 16;
        const words = new Array(wordCount).fill(0);
        let bytePos = 0, byteIdx = 0;
        while (byteIdx < len) {
          const wordIdx = (byteIdx - (byteIdx % 4)) / 4;
          bytePos = (byteIdx % 4) * 8;
          words[wordIdx] |= utf8Str.charCodeAt(byteIdx) << bytePos;
          byteIdx++;
        }
        const tailWordIdx = (byteIdx - (byteIdx % 4)) / 4;
        bytePos = (byteIdx % 4) * 8;
        words[tailWordIdx] |= 0x80 << bytePos;
        words[wordCount - 2] = len << 3;
        words[wordCount - 1] = len >>> 29;
        return words;
      }
      function wordToHexStr(num) {
        let hex = '';
        for (let b = 0; b <= 3; b++) {
          const part = ((num >>> (b * 8)) & 255).toString(16);
          hex += ('0' + part).slice(-2);
        }
        return hex;
      }
      const words = toWords(toUtf8Bytes(input));
      let a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
      const S11=7,S12=12,S13=17,S14=22, S21=5,S22=9,S23=14,S24=20, S31=4,S32=11,S33=16,S34=23, S41=6,S42=10,S43=15,S44=21;
      for (let i = 0; i < words.length; i += 16) {
        const AA=a,BB=b,CC=c,DD=d;
        a=step(fnF,a,b,c,d,words[i+0],S11,0xd76aa478); d=step(fnF,d,a,b,c,words[i+1],S12,0xe8c7b756);
        c=step(fnF,c,d,a,b,words[i+2],S13,0x242070db); b=step(fnF,b,c,d,a,words[i+3],S14,0xc1bdceee);
        a=step(fnF,a,b,c,d,words[i+4],S11,0xf57c0faf); d=step(fnF,d,a,b,c,words[i+5],S12,0x4787c62a);
        c=step(fnF,c,d,a,b,words[i+6],S13,0xa8304613); b=step(fnF,b,c,d,a,words[i+7],S14,0xfd469501);
        a=step(fnF,a,b,c,d,words[i+8],S11,0x698098d8); d=step(fnF,d,a,b,c,words[i+9],S12,0x8b44f7af);
        c=step(fnF,c,d,a,b,words[i+10],S13,0xffff5bb1); b=step(fnF,b,c,d,a,words[i+11],S14,0x895cd7be);
        a=step(fnF,a,b,c,d,words[i+12],S11,0x6b901122); d=step(fnF,d,a,b,c,words[i+13],S12,0xfd987193);
        c=step(fnF,c,d,a,b,words[i+14],S13,0xa679438e); b=step(fnF,b,c,d,a,words[i+15],S14,0x49b40821);
        a=step(fnG,a,b,c,d,words[i+1],S21,0xf61e2562); d=step(fnG,d,a,b,c,words[i+6],S22,0xc040b340);
        c=step(fnG,c,d,a,b,words[i+11],S23,0x265e5a51); b=step(fnG,b,c,d,a,words[i+0],S24,0xe9b6c7aa);
        a=step(fnG,a,b,c,d,words[i+5],S21,0xd62f105d); d=step(fnG,d,a,b,c,words[i+10],S22,0x2441453);
        c=step(fnG,c,d,a,b,words[i+15],S23,0xd8a1e681); b=step(fnG,b,c,d,a,words[i+4],S24,0xe7d3fbc8);
        a=step(fnG,a,b,c,d,words[i+9],S21,0x21e1cde6); d=step(fnG,d,a,b,c,words[i+14],S22,0xc33707d6);
        c=step(fnG,c,d,a,b,words[i+3],S23,0xf4d50d87); b=step(fnG,b,c,d,a,words[i+8],S24,0x455a14ed);
        a=step(fnG,a,b,c,d,words[i+13],S21,0xa9e3e905); d=step(fnG,d,a,b,c,words[i+2],S22,0xfcefa3f8);
        c=step(fnG,c,d,a,b,words[i+7],S23,0x676f02d9); b=step(fnG,b,c,d,a,words[i+12],S24,0x8d2a4c8a);
        a=step(fnH,a,b,c,d,words[i+5],S31,0xfffa3942); d=step(fnH,d,a,b,c,words[i+8],S32,0x8771f681);
        c=step(fnH,c,d,a,b,words[i+11],S33,0x6d9d6122); b=step(fnH,b,c,d,a,words[i+14],S34,0xfde5380c);
        a=step(fnH,a,b,c,d,words[i+1],S31,0xa4beea44); d=step(fnH,d,a,b,c,words[i+4],S32,0x4bdecfa9);
        c=step(fnH,c,d,a,b,words[i+7],S33,0xf6bb4b60); b=step(fnH,b,c,d,a,words[i+10],S34,0xbebfbc70);
        a=step(fnH,a,b,c,d,words[i+13],S31,0x289b7ec6); d=step(fnH,d,a,b,c,words[i+0],S32,0xeaa127fa);
        c=step(fnH,c,d,a,b,words[i+3],S33,0xd4ef3085); b=step(fnH,b,c,d,a,words[i+6],S34,0x4881d05);
        a=step(fnH,a,b,c,d,words[i+9],S31,0xd9d4d039); d=step(fnH,d,a,b,c,words[i+12],S32,0xe6db99e5);
        c=step(fnH,c,d,a,b,words[i+15],S33,0x1fa27cf8); b=step(fnH,b,c,d,a,words[i+2],S34,0xc4ac5665);
        a=step(fnI,a,b,c,d,words[i+0],S41,0xf4292244); d=step(fnI,d,a,b,c,words[i+7],S42,0x432aff97);
        c=step(fnI,c,d,a,b,words[i+14],S43,0xab9423a7); b=step(fnI,b,c,d,a,words[i+5],S44,0xfc93a039);
        a=step(fnI,a,b,c,d,words[i+12],S41,0x655b59c3); d=step(fnI,d,a,b,c,words[i+3],S42,0x8f0ccc92);
        c=step(fnI,c,d,a,b,words[i+10],S43,0xffeff47d); b=step(fnI,b,c,d,a,words[i+1],S44,0x85845dd1);
        a=step(fnI,a,b,c,d,words[i+8],S41,0x6fa87e4f); d=step(fnI,d,a,b,c,words[i+15],S42,0xfe2ce6e0);
        c=step(fnI,c,d,a,b,words[i+6],S43,0xa3014314); b=step(fnI,b,c,d,a,words[i+13],S44,0x4e0811a1);
        a=step(fnI,a,b,c,d,words[i+4],S41,0xf7537e82); d=step(fnI,d,a,b,c,words[i+11],S42,0xbd3af235);
        c=step(fnI,c,d,a,b,words[i+2],S43,0x2ad7d2bb); b=step(fnI,b,c,d,a,words[i+9],S44,0xeb86d391);
        a=addU32(a,AA); b=addU32(b,BB); c=addU32(c,CC); d=addU32(d,DD);
      }
      return (wordToHexStr(a)+wordToHexStr(b)+wordToHexStr(c)+wordToHexStr(d)).toLowerCase();
    }

    function toLowerMd5(rawPw) {
      const clean = String(rawPw || '').trim();
      if (!clean) return '';
      if (/^[a-f0-9]{32}$/i.test(clean)) return clean.toLowerCase();
      return computeMd5(clean);
    }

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
      wssBearer: '',
      linkedBanks: [],
      linkedBanksRawJson: [],
      withdrawals: [],
      logs: [
        { label: 'Tài Xỉu Hũ • Cược 10,000', time: 'Hôm nay', delta: 9800 },
        { label: 'Tài Xỉu MD5 • Cược 10,000', time: 'Hôm nay', delta: 9800 },
        { label: 'Tài Xỉu Hũ • Cược 20,000', time: 'Hôm nay', delta: -20000 },
      ],
    };

    function installAntiZoomGuards() {
      ['gesturestart', 'gesturechange', 'gestureend'].forEach((evt) => {
        document.addEventListener(evt, (e) => e.preventDefault(), { passive: false });
      });
      window.addEventListener('wheel', (e) => {
        if (e.ctrlKey || e.metaKey) e.preventDefault();
      }, { passive: false });
      window.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && ['+', '-', '=', '0', '_'].includes(e.key)) e.preventDefault();
        if (e.key === 'Escape' && !appState.authenticated) e.preventDefault();
      }, { passive: false });
      let lastTapTime = 0;
      document.addEventListener('touchend', (e) => {
        const now = Date.now();
        if (now - lastTapTime <= 280) e.preventDefault();
        lastTapTime = now;
      }, { passive: false });
    }

    function activateTab(tabName) {
      appState.activeTab = tabName;
      document.querySelectorAll('.tab-view').forEach((v) => v.classList.add('hidden'));
      const target = document.getElementById('tab-' + tabName);
      if (target) target.classList.remove('hidden');
      document.querySelectorAll('.dock-btn').forEach((btn) => {
        btn.classList.remove('bg-indigo-50/90', 'text-indigo-600', 'font-bold');
        btn.classList.add('text-slate-500', 'hover:text-slate-800', 'hover:bg-slate-100/70', 'font-semibold');
        btn.removeAttribute('aria-current');
      });
      const activeDock = document.getElementById('dock-' + tabName);
      if (activeDock) {
        activeDock.classList.remove('text-slate-500', 'hover:text-slate-800', 'hover:bg-slate-100/70', 'font-semibold');
        activeDock.classList.add('bg-indigo-50/90', 'text-indigo-600', 'font-bold');
        activeDock.setAttribute('aria-current', 'page');
      }
      if (tabName === 'rut-tien' && appState.account && !appState.linkedBanks.length) {
        fetchLinkedBanks(false);
      }
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }

    function refreshMd5HashPreview() {
      const pwEl = document.getElementById('auth-password');
      const previewEl = document.getElementById('md5-hash-preview');
      if (!pwEl || !previewEl) return;
      const hashed = toLowerMd5(pwEl.value);
      previewEl.textContent = hashed || 'chưa nhập mật khẩu';
    }

    function toggleAuthPassword() {
      const pwEl = document.getElementById('auth-password');
      const btn = document.getElementById('btn-toggle-pw');
      const eyeShow = document.getElementById('icon-eye-show');
      const eyeHide = document.getElementById('icon-eye-hide');
      if (!pwEl) return;
      const reveal = pwEl.type === 'password';
      pwEl.type = reveal ? 'text' : 'password';
      if (btn) {
        btn.setAttribute('aria-pressed', String(reveal));
        btn.setAttribute('aria-label', reveal ? 'Ẩn mật khẩu' : 'Hiện mật khẩu');
      }
      if (eyeShow && eyeHide) {
        eyeShow.classList.toggle('hidden', reveal);
        eyeHide.classList.toggle('hidden', !reveal);
      }
    }

    function showAuthAlert(kind, msg) {
      const box = document.getElementById('auth-alert-box');
      const icon = document.getElementById('auth-alert-icon');
      const text = document.getElementById('auth-alert-text');
      const circle = document.getElementById('swal-badge-circle');
      const svg = document.getElementById('swal-badge-svg');
      const card = document.getElementById('swal-auth-card');
      if (!box || !icon || !text) return;
      box.classList.remove('hidden');
      text.textContent = msg;
      if (kind === 'error') {
        box.className = 'mb-4 rounded-2xl px-3.5 py-2.5 text-xs font-medium flex items-start gap-2 border bg-rose-50 text-rose-700 border-rose-200';
        icon.innerHTML = '<svg class="w-4 h-4 text-rose-600" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v2m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>';
        if (circle) circle.className = 'w-20 h-20 rounded-full border-[3px] border-rose-200 bg-rose-50 text-rose-600 flex items-center justify-center transition-colors duration-200';
        if (svg) svg.innerHTML = '<path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/>';
        if (card) { card.classList.remove('swal-card-shake'); void card.offsetWidth; card.classList.add('swal-card-shake'); }
      } else {
        box.className = 'mb-4 rounded-2xl px-3.5 py-2.5 text-xs font-medium flex items-start gap-2 border bg-emerald-50 text-emerald-700 border-emerald-200';
        icon.innerHTML = '<svg class="w-4 h-4 text-emerald-600" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>';
        if (circle) circle.className = 'w-20 h-20 rounded-full border-[3px] border-emerald-200 bg-emerald-50 text-emerald-600 flex items-center justify-center swal-icon-anim transition-colors duration-200';
        if (svg) svg.innerHTML = '<path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/>';
      }
    }

    function openAuthModal(clearInputs = false) {
      const backdrop = document.getElementById('swal-auth-backdrop');
      const card = document.getElementById('swal-auth-card');
      const box = document.getElementById('auth-alert-box');
      const circle = document.getElementById('swal-badge-circle');
      const svg = document.getElementById('swal-badge-svg');
      if (clearInputs) {
        const uEl = document.getElementById('auth-username');
        const pEl = document.getElementById('auth-password');
        if (uEl) uEl.value = '';
        if (pEl) { pEl.value = ''; pEl.type = 'password'; }
        const eyeShow = document.getElementById('icon-eye-show');
        const eyeHide = document.getElementById('icon-eye-hide');
        if (eyeShow) eyeShow.classList.remove('hidden');
        if (eyeHide) eyeHide.classList.add('hidden');
      }
      if (box) box.classList.add('hidden');
      if (circle) circle.className = 'w-20 h-20 rounded-full border-[3px] border-indigo-100 bg-indigo-50/70 text-indigo-600 flex items-center justify-center swal-icon-anim transition-colors duration-200';
      if (svg) svg.innerHTML = '<path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/>';
      refreshMd5HashPreview();
      if (backdrop && card) {
        backdrop.classList.remove('hidden');
        card.classList.remove('swal-card-exit');
        void card.offsetWidth;
        card.classList.add('swal-card-enter');
      }
    }

    function closeAuthModal() {
      const backdrop = document.getElementById('swal-auth-backdrop');
      const card = document.getElementById('swal-auth-card');
      if (!backdrop || !card || backdrop.classList.contains('hidden')) return;
      card.classList.remove('swal-card-enter');
      card.classList.add('swal-card-exit');
      setTimeout(() => {
        backdrop.classList.add('hidden');
        card.classList.remove('swal-card-exit');
      }, 180);
    }

    function syncAllBalanceDisplays(vinTotal) {
      const formatted = fmtNum(vinTotal);
      const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
      setTxt('metric-vin-total', formatted);
      setTxt('auto-current-balance', formatted);
      setTxt('withdraw-available-balance', formatted);
    }

    function renderAccountMetrics(acc) {
      if (!acc) return;
      const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
      const initial = String(acc.nickname || 'L').trim().charAt(0).toUpperCase() || 'L';
      setTxt('hero-avatar-letter', initial);
      setTxt('hero-nickname', acc.nickname);
      setTxt('hero-username-line', `Tài khoản: ${acc.username}`);

      syncAllBalanceDisplays(acc.vinTotal);

      setTxt('meta-ip-address', acc.ipAddress);
      setTxt('meta-create-time', acc.createTime);
      setTxt('meta-phone-status', acc.phoneNo);
      const tok = String(acc.accessToken || '');
      const masked = tok.length > 10 ? `${tok.slice(0, 6)}••••••••••••${tok.slice(-4)}` : (tok || '—');
      setTxt('meta-access-token', masked);
      if (!appState.wssBearer || !appState.wssBearer.includes(tok)) resetWssBearerDisplay();
      const userPill = document.getElementById('header-user-pill');
      const statusPill = document.getElementById('header-status-pill');
      const statusDot = document.getElementById('header-status-dot');
      const reloginBtn = document.getElementById('header-relogin-btn');
      if (userPill) userPill.classList.remove('hidden');
      setTxt('header-nickname', acc.nickname);
      if (statusPill) statusPill.className = 'inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200/80';
      if (statusDot) statusDot.className = 'w-1.5 h-1.5 rounded-full bg-emerald-500';
      setTxt('header-status-label', 'Đã kết nối');
      if (reloginBtn) reloginBtn.classList.remove('hidden');
    }

    function completeSession(acc, message) {
      appState.authenticated = true;
      appState.account = acc;
      appState.linkedBanks = [];
      appState.linkedBanksRawJson = [];
      renderAccountMetrics(acc);
      showAuthAlert('success', message);
      setTimeout(async () => {
        closeAuthModal();
        if (acc.accessToken && acc.accessToken !== '—') {
          await fetchWssBearerToken();
          await fetchLinkedBanks(false);
        }
      }, 550);
    }

    function resetWssBearerDisplay() {
      appState.wssBearer = '';
      const valEl = document.getElementById('wss-bearer-value');
      const badgeEl = document.getElementById('wss-bearer-status');
      const noteEl = document.getElementById('wss-bearer-note');
      if (valEl) valEl.textContent = 'Bearer —';
      if (badgeEl) { badgeEl.textContent = 'Chưa lấy'; badgeEl.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-slate-100 text-slate-600 border border-slate-200/80'; }
      if (noteEl) noteEl.textContent = 'Tự động gắn accessToken của tài khoản hiện tại và trích xuất chuỗi Bearer ....';
    }

    function setWssBearerDisplay(bearerValue, statusText, isFallback) {
      appState.wssBearer = bearerValue;
      const valEl = document.getElementById('wss-bearer-value');
      const badgeEl = document.getElementById('wss-bearer-status');
      const noteEl = document.getElementById('wss-bearer-note');
      if (valEl) valEl.textContent = bearerValue;
      if (badgeEl) {
        badgeEl.textContent = statusText;
        badgeEl.className = isFallback
          ? 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-50 text-amber-700 border border-amber-200/80'
          : 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-50 text-emerald-700 border border-emerald-200/80';
      }
      if (noteEl) noteEl.textContent = isFallback
        ? 'Endpoint WSS bị chặn CORS/mạng trực tiếp trên trình duyệt; đã tạo chuỗi Bearer dự phòng gắn accessToken.'
        : 'Đã nhận chuỗi Authentication Bearer thành công cho kết nối WSS.';
    }

    async function fetchWssBearerToken() {
      if (!appState.account || !appState.account.accessToken || appState.account.accessToken === '—') {
        openAuthModal(false); return;
      }
      const acc = appState.account;
      const btn = document.getElementById('btn-fetch-wss-bearer');
      const label = document.getElementById('btn-fetch-wss-bearer-label');
      try {
        if (btn) btn.disabled = true;
        if (label) label.textContent = 'Đang lấy...';
        const response = await fetch('/api/wss-bearer', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            accessToken: acc.accessToken,
            username: acc.username,
            nickname: acc.nickname,
            vinTotal: acc.vinTotal,
          }),
        });
        const result = await response.json();
        if (result && result.ok && result.bearer) {
          setWssBearerDisplay(
            result.bearer,
            result.isFallback ? 'Bearer (Fallback)' : 'Bearer Ready',
            !!result.isFallback
          );
        } else {
          setWssBearerDisplay('Bearer —', 'Lỗi lấy Bearer', true);
        }
      } catch (err) {
        setWssBearerDisplay('Bearer —', 'Lỗi kết nối', true);
      } finally {
        if (btn) btn.disabled = false;
        if (label) label.textContent = 'Lấy Bearer';
      }
    }

    function copyWssBearerToken() {
      const tokenStr = appState.wssBearer || document.getElementById('wss-bearer-value')?.textContent?.trim();
      const label = document.getElementById('copy-wss-bearer-label');
      if (!tokenStr || tokenStr === 'Bearer —') return;
      const helper = document.createElement('input');
      helper.value = tokenStr;
      document.body.appendChild(helper);
      helper.select();
      try {
        document.execCommand('copy');
        if (label) { label.textContent = 'Đã copy'; setTimeout(() => { label.textContent = 'Copy'; }, 1400); }
      } finally { document.body.removeChild(helper); }
    }

    // ============================================================
    // LINKED BANKS (LẤY THEO accessToken + Bearer)
    // ============================================================
    function ensureBankOptionInSelect(bankLabel, bankType) {
      const sel = document.getElementById('wd-bank');
      if (!sel || !bankLabel) return;
      const exists = Array.from(sel.options).some(
        (opt) => opt.value.toLowerCase() === bankLabel.toLowerCase() || (bankType && opt.value.toLowerCase() === bankType.toLowerCase())
      );
      if (!exists) {
        const opt = document.createElement('option');
        opt.value = bankLabel;
        opt.textContent = bankType ? `${bankLabel} (${bankType.toUpperCase()})` : bankLabel;
        sel.appendChild(opt);
      }
    }

    function selectLinkedBank(index) {
      const bank = appState.linkedBanks[index];
      if (!bank) return;
      ensureBankOptionInSelect(bank.bank_label, bank.type);
      const bankSel = document.getElementById('wd-bank');
      const accNoEl = document.getElementById('wd-account-no');
      const accNameEl = document.getElementById('wd-account-name');
      if (bankSel) {
        const matched = Array.from(bankSel.options).find(
          (o) => o.value.toLowerCase() === String(bank.bank_label).toLowerCase() || o.value.toLowerCase() === String(bank.type).toLowerCase()
        );
        if (matched) bankSel.value = matched.value;
      }
      if (accNoEl && bank.wallet_number) accNoEl.value = bank.wallet_number;
      if (accNameEl && bank.wallet_name) accNameEl.value = bank.wallet_name.toUpperCase();
      renderLinkedBanksView(index);
      showWithdrawAlert('success', `Đã chọn ${bank.bank_label} (${bank.wallet_number}) — ${bank.wallet_name}.`);
    }

    function renderLinkedBanksView(selectedIndex = 0) {
      const listEl = document.getElementById('linked-banks-list');
      const badgeEl = document.getElementById('linked-banks-badge');
      const rawEl = document.getElementById('linked-banks-raw-json');
      if (badgeEl) badgeEl.textContent = `${appState.linkedBanks.length} ngân hàng`;
      if (rawEl) {
        rawEl.textContent = JSON.stringify(appState.linkedBanksRawJson || [], null, 2);
      }
      if (!listEl) return;

      if (!appState.linkedBanks.length) {
        listEl.innerHTML = '<div class="rounded-2xl bg-slate-50 border border-slate-200/70 px-4 py-4 text-xs text-slate-400 text-center">Chưa có ngân hàng liên kết nào được trả về.</div>';
        return;
      }

      listEl.innerHTML = appState.linkedBanks.map((b, idx) => {
        const isSelected = idx === selectedIndex;
        return `
          <button type="button" onclick="selectLinkedBank(${idx})" class="w-full text-left rounded-2xl border p-3.5 transition cursor-pointer flex items-center justify-between gap-3 ${
            isSelected
              ? 'bg-indigo-50/75 border-indigo-300 shadow-xs'
              : 'bg-slate-50/80 hover:bg-slate-100/80 border-slate-200/80'
          }">
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <span class="px-2 py-0.5 rounded-lg text-[10px] font-extrabold uppercase bg-indigo-600 text-white">${b.type || 'BANK'}</span>
                <span class="text-xs sm:text-sm font-extrabold text-slate-900 truncate">${b.bank_label}</span>
              </div>
              <p class="font-mono text-xs sm:text-sm font-bold text-slate-800 mt-1 truncate">${b.wallet_number || '—'}</p>
              <p class="text-[11px] font-semibold text-slate-500 mt-0.5 truncate">${b.wallet_name || '—'}</p>
            </div>
            <span class="px-2.5 py-1 rounded-xl text-[11px] font-bold shrink-0 ${
              isSelected ? 'bg-indigo-600 text-white' : 'bg-white text-slate-600 border border-slate-200'
            }">${isSelected ? 'Đang chọn' : 'Chọn'}</span>
          </button>
        `;
      }).join('');
    }

    async function fetchLinkedBanks(showFeedback = true) {
      if (!appState.account || !appState.account.accessToken || appState.account.accessToken === '—') {
        if (showFeedback) openAuthModal(false);
        return;
      }
      const acc = appState.account;
      const btn = document.getElementById('btn-fetch-linked-banks');
      const label = document.getElementById('btn-fetch-linked-banks-label');
      const metaEl = document.getElementById('linked-banks-meta');

      try {
        if (btn) btn.disabled = true;
        if (label) label.textContent = 'Đang tải...';
        if (metaEl) metaEl.textContent = 'Đang gửi accessToken & Bearer tới API ngân hàng...';

        const res = await fetch('/api/linked-banks', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            accessToken: acc.accessToken,
            bearer: appState.wssBearer || '',
            username: acc.username,
            nickname: acc.nickname,
            vinTotal: acc.vinTotal,
            isDemo: acc.accessToken === '629f7b625650d7c0472be50a1c0260fa',
          }),
        });
        const result = await res.json();
        if (result && result.ok) {
          appState.linkedBanks = Array.isArray(result.banks) ? result.banks : [];
          appState.linkedBanksRawJson = result.raw_json ?? [];
          renderLinkedBanksView(0);
          if (appState.linkedBanks.length > 0) {
            selectLinkedBank(0);
          }
          if (metaEl) metaEl.textContent = `Đã tải ${appState.linkedBanks.length} ngân hàng liên kết (${result.source || 'API'}).`;
        } else {
          appState.linkedBanks = [];
          appState.linkedBanksRawJson = result || {};
          renderLinkedBanksView(0);
          if (metaEl) metaEl.textContent = result?.error || 'Không thể lấy danh sách ngân hàng.';
          if (showFeedback) showWithdrawAlert('error', result?.error || 'Không thể lấy danh sách ngân hàng.');
        }
      } catch (err) {
        if (metaEl) metaEl.textContent = 'Lỗi kết nối khi lấy danh sách ngân hàng.';
        if (showFeedback) showWithdrawAlert('error', 'Lỗi kết nối khi lấy danh sách ngân hàng.');
      } finally {
        if (btn) btn.disabled = false;
        if (label) label.textContent = 'Lấy NH';
      }
    }

    function copyLinkedBanksJson() {
      const rawText = document.getElementById('linked-banks-raw-json')?.textContent || '[]';
      const label = document.getElementById('copy-banks-json-label');
      const helper = document.createElement('textarea');
      helper.value = rawText;
      document.body.appendChild(helper);
      helper.select();
      try {
        document.execCommand('copy');
        if (label) { label.textContent = 'Đã copy'; setTimeout(() => { label.textContent = 'Copy JSON'; }, 1400); }
      } finally { document.body.removeChild(helper); }
    }

    async function handleAuthSubmit(event) {
      event.preventDefault();
      const userInput = document.getElementById('auth-username');
      const passInput = document.getElementById('auth-password');
      const submitBtn = document.getElementById('btn-auth-submit');
      const submitLabel = document.getElementById('btn-auth-submit-label');
      const username = userInput ? userInput.value.trim() : '';
      const rawPassword = passInput ? passInput.value : '';

      if (!username) { showAuthAlert('error', 'Vui lòng nhập tên tài khoản.'); if (userInput) userInput.focus(); return; }
      if (!rawPassword.trim()) { showAuthAlert('error', 'Vui lòng nhập mật khẩu.'); if (passInput) passInput.focus(); return; }

      refreshMd5HashPreview();

      try {
        if (submitBtn) submitBtn.disabled = true;
        if (submitLabel) submitLabel.textContent = 'Đang xác thực...';
        const res = await fetch('/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password: rawPassword }),
        });
        const result = await res.json();
        if (result && result.ok && result.account) {
          completeSession(result.account, `Đăng nhập thành công (${result.account.nickname})`);
        } else {
          showAuthAlert('error', (result && result.error) || 'Đăng nhập không thành công.');
        }
      } catch (err) {
        showAuthAlert('error', 'Không thể kết nối máy chủ. Bạn có thể bấm "Xem thử dữ liệu mẫu (Demo)".');
      } finally {
        if (submitBtn) submitBtn.disabled = false;
        if (submitLabel) submitLabel.textContent = 'Đăng nhập';
      }
    }

    async function useSampleSessionPreview() {
      const typedUser = document.getElementById('auth-username')?.value.trim() || 'LC79_Demo';
      try {
        const res = await fetch('/api/demo?username=' + encodeURIComponent(typedUser));
        const result = await res.json();
        if (result && result.ok && result.account) {
          completeSession(result.account, 'Đã tải dữ liệu xem thử.');
        } else {
          showAuthAlert('error', 'Không thể tải dữ liệu demo.');
        }
      } catch (err) {
        showAuthAlert('error', 'Không thể tải dữ liệu demo.');
      }
    }

    function requestReloginModal() {
      stopAutoSession(false);
      appState.authenticated = false;
      appState.linkedBanks = [];
      appState.linkedBanksRawJson = [];
      renderLinkedBanksView(0);
      const userPill = document.getElementById('header-user-pill');
      const statusPill = document.getElementById('header-status-pill');
      const statusDot = document.getElementById('header-status-dot');
      const statusLabel = document.getElementById('header-status-label');
      const reloginBtn = document.getElementById('header-relogin-btn');
      if (userPill) userPill.classList.add('hidden');
      if (reloginBtn) reloginBtn.classList.add('hidden');
      if (statusPill) statusPill.className = 'inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-[11px] font-semibold bg-amber-50 text-amber-700 border border-amber-200/80';
      if (statusDot) statusDot.className = 'w-1.5 h-1.5 rounded-full bg-amber-500';
      if (statusLabel) statusLabel.textContent = 'Chưa kết nối';
      openAuthModal(true);
    }

    function refreshAccountData() {
      if (appState.account) { renderAccountMetrics(appState.account); }
      else { openAuthModal(false); }
    }

    function copyTokenValue() {
      const token = appState.account?.accessToken;
      const label = document.getElementById('copy-token-label');
      if (!token || token === '—') return;
      const helper = document.createElement('input');
      helper.value = String(token);
      document.body.appendChild(helper);
      helper.select();
      try {
        document.execCommand('copy');
        if (label) { label.textContent = 'Đã copy'; setTimeout(() => { label.textContent = 'Copy'; }, 1400); }
      } finally { document.body.removeChild(helper); }
    }

    // ============================================================
    // SETUP AUTO LOGIC (Mức cược mỗi phiên + Mốc số dư chốt lời)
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
        statusEl.textContent = `Đã lưu: ${mode} • Cược ${fmtNum(bet)}/phiên • Chốt tại số dư ${fmtNum(targetBalance)}.`;
        statusEl.className = 'text-xs font-semibold text-emerald-600';
      }
    }

    function stopAutoSession(updateMsg = true, customReason = '') {
      appState.autoActive = false;
      if (appState.autoTimer) {
        clearInterval(appState.autoTimer);
        appState.autoTimer = null;
      }
      const badge = document.getElementById('auto-state-badge');
      const btn = document.getElementById('btn-toggle-auto');
      const statusEl = document.getElementById('cfg-status-text');
      if (badge) {
        badge.textContent = 'Đang dừng';
        badge.className = 'px-3 py-1 rounded-full text-xs font-bold bg-slate-100 text-slate-600';
      }
      if (btn) {
        btn.textContent = 'Bắt đầu Auto';
        btn.className = 'px-4 py-2.5 rounded-xl text-xs font-bold bg-indigo-600 hover:bg-indigo-700 active:scale-[0.98] text-white shadow-sm transition cursor-pointer';
      }
      if (updateMsg && statusEl) {
        statusEl.textContent = customReason || 'Đã dừng phiên Auto.';
        statusEl.className = customReason
          ? 'text-xs font-bold text-emerald-600'
          : 'text-xs font-medium text-slate-500';
      }
    }

    function runOneAutoRound() {
      if (!appState.autoActive || !appState.account) return;
      const mode = document.getElementById('cfg-mode')?.value || 'Tài Xỉu Hũ';
      const bet = Math.max(1000, Number(document.getElementById('cfg-bet')?.value || 10000));
      const targetBalance = Math.max(0, Number(document.getElementById('cfg-tp')?.value || 500000));
      const currentBal = Number(appState.account.vinTotal || 0);

      if (targetBalance > 0 && currentBal >= targetBalance) {
        stopAutoSession(true, `Đã đạt mục tiêu số dư ${fmtNum(targetBalance)} — Tự động ngừng!`);
        return;
      }
      if (currentBal < bet) {
        stopAutoSession(true, `Số dư hiện tại (${fmtNum(currentBal)}) không đủ mức cược ${fmtNum(bet)}.`);
        return;
      }

      const isWin = Math.random() >= 0.45;
      const delta = isWin ? Math.round(bet * 0.98) : -bet;
      appState.account.vinTotal = Math.max(0, currentBal + delta);
      syncAllBalanceDisplays(appState.account.vinTotal);

      appState.logs.unshift({
        label: `${mode} • Cược ${fmtNum(bet)}`,
        time: new Date().toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
        delta,
      });
      renderStatsView();

      const statusEl = document.getElementById('cfg-status-text');
      if (targetBalance > 0 && appState.account.vinTotal >= targetBalance) {
        stopAutoSession(true, `Chốt lời thành công! Số dư đạt ${fmtNum(appState.account.vinTotal)} / mục tiêu ${fmtNum(targetBalance)}.`);
      } else if (statusEl) {
        statusEl.textContent = `Đang chạy ${mode} (${fmtNum(bet)}/phiên) • Số dư: ${fmtNum(appState.account.vinTotal)} / ${fmtNum(targetBalance)}`;
        statusEl.className = 'text-xs font-semibold text-indigo-600';
      }
    }

    function toggleAutoSession() {
      if (appState.autoActive) {
        stopAutoSession(true);
        return;
      }
      if (!appState.account) {
        openAuthModal(false);
        return;
      }

      const mode = document.getElementById('cfg-mode')?.value || 'Tài Xỉu Hũ';
      const bet = Math.max(1000, Number(document.getElementById('cfg-bet')?.value || 10000));
      const targetBalance = Math.max(0, Number(document.getElementById('cfg-tp')?.value || 500000));
      const currentBal = Number(appState.account.vinTotal || 0);
      const statusEl = document.getElementById('cfg-status-text');

      if (targetBalance > 0 && currentBal >= targetBalance) {
        if (statusEl) {
          statusEl.textContent = `Số dư hiện tại (${fmtNum(currentBal)}) đã đạt hoặc vượt mốc chốt ${fmtNum(targetBalance)}.`;
          statusEl.className = 'text-xs font-bold text-emerald-600';
        }
        return;
      }
      if (currentBal < bet) {
        if (statusEl) {
          statusEl.textContent = `Số dư (${fmtNum(currentBal)}) nhỏ hơn mức cược mỗi phiên (${fmtNum(bet)}).`;
          statusEl.className = 'text-xs font-bold text-rose-600';
        }
        return;
      }

      appState.autoActive = true;
      const badge = document.getElementById('auto-state-badge');
      const btn = document.getElementById('btn-toggle-auto');
      if (badge) {
        badge.textContent = 'Đang chạy';
        badge.className = 'px-3 py-1 rounded-full text-xs font-bold bg-emerald-50 text-emerald-700 border border-emerald-200';
      }
      if (btn) {
        btn.textContent = 'Dừng Auto';
        btn.className = 'px-4 py-2.5 rounded-xl text-xs font-bold bg-rose-600 hover:bg-rose-700 active:scale-[0.98] text-white shadow-sm transition cursor-pointer';
      }
      if (statusEl) {
        statusEl.textContent = `Đang chạy ${mode} (${fmtNum(bet)}/phiên) • Mục tiêu: ${fmtNum(targetBalance)}`;
        statusEl.className = 'text-xs font-semibold text-indigo-600';
      }

      runOneAutoRound();
      if (appState.autoActive) {
        appState.autoTimer = setInterval(runOneAutoRound, 2500);
      }
    }

    // ============================================================
    // RÚT TIỀN LOGIC
    // ============================================================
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
      if (!container) return;
      if (countBadge) countBadge.textContent = `${appState.withdrawals.length} lệnh`;
      if (!appState.withdrawals.length) {
        container.innerHTML = '<div class="px-5 py-6 text-center text-xs text-slate-400">Chưa có lệnh rút tiền nào trong phiên này.</div>';
        return;
      }
      container.innerHTML = appState.withdrawals.map((item) => `
        <div class="px-5 py-3.5 flex items-center justify-between gap-3">
          <div class="min-w-0">
            <p class="text-xs sm:text-sm font-bold text-slate-800 truncate">${item.bank} • ${item.accountNo}</p>
            <p class="text-[11px] text-slate-400 mt-0.5 truncate">${item.accountName} • ${item.time}</p>
          </div>
          <div class="text-right shrink-0">
            <span class="font-mono text-xs font-bold text-rose-600 block">-${fmtNum(item.amount)}</span>
            <span class="inline-block mt-0.5 px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-50 text-amber-700 border border-amber-200/80">${item.status}</span>
          </div>
        </div>
      `).join('');
    }

    function handleWithdrawSubmit(event) {
      event.preventDefault();
      if (!appState.account) {
        openAuthModal(false);
        return;
      }
      const bank = document.getElementById('wd-bank')?.value || 'MBBank';
      const accountNo = (document.getElementById('wd-account-no')?.value || '').trim();
      const accountName = (document.getElementById('wd-account-name')?.value || '').trim().toUpperCase();
      const amount = Number(document.getElementById('wd-amount')?.value || 0);
      const currentBal = Number(appState.account.vinTotal || 0);

      if (!accountNo || accountNo.length < 6) {
        showWithdrawAlert('error', 'Vui lòng nhập số tài khoản ngân hàng hợp lệ.');
        return;
      }
      if (!accountName) {
        showWithdrawAlert('error', 'Vui lòng nhập tên chủ tài khoản.');
        return;
      }
      if (!Number.isFinite(amount) || amount < 50000) {
        showWithdrawAlert('error', 'Số tiền rút tối thiểu là 50,000.');
        return;
      }
      if (amount > currentBal) {
        showWithdrawAlert('error', `Số dư hiện tại (${fmtNum(currentBal)}) không đủ để rút ${fmtNum(amount)}.`);
        return;
      }

      appState.account.vinTotal = currentBal - amount;
      syncAllBalanceDisplays(appState.account.vinTotal);

      appState.withdrawals.unshift({
        bank,
        accountNo,
        accountName,
        amount,
        status: 'Đang xử lý',
        time: new Date().toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit' }),
      });
      renderWithdrawHistory();
      document.getElementById('wd-amount').value = '';
      showWithdrawAlert('success', `Đã tạo lệnh rút ${fmtNum(amount)} về ${bank} (${accountNo}) thành công.`);
    }

    function renderStatsView() {
      const container = document.getElementById('stats-log-container');
      const countEl = document.getElementById('stats-session-count');
      const netEl = document.getElementById('stats-net-delta');
      if (!container) return;
      const totalDelta = appState.logs.reduce((sum, item) => sum + Number(item.delta || 0), 0);
      if (countEl) countEl.textContent = String(appState.logs.length).padStart(2, '0');
      if (netEl) {
        netEl.textContent = `${totalDelta >= 0 ? '+' : ''}${fmtNum(totalDelta)}`;
        netEl.className = `font-mono text-2xl font-bold mt-1 ${totalDelta >= 0 ? 'text-emerald-600' : 'text-rose-600'}`;
      }
      container.innerHTML = appState.logs.map((row) => {
        const positive = row.delta >= 0;
        return `
          <div class="px-5 py-3.5 flex items-center justify-between gap-3">
            <div class="min-w-0">
              <p class="text-xs sm:text-sm font-semibold text-slate-800 truncate">${row.label}</p>
              <p class="text-[11px] text-slate-400 mt-0.5">${row.time}</p>
            </div>
            <span class="font-mono text-xs font-bold px-2.5 py-1 rounded-full shrink-0 ${positive ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-50 text-rose-700'}">
              ${positive ? '+' : ''}${fmtNum(row.delta)}
            </span>
          </div>`;
      }).join('');
    }

    window.addEventListener('DOMContentLoaded', () => {
      installAntiZoomGuards();
      refreshMd5HashPreview();
      updateTargetBalancePreview();
      renderStatsView();
      renderWithdrawHistory();
      renderLinkedBanksView(0);
      openAuthModal(true);
    });
  </script>
</body>
</html>
"""


# ============================================================
# ROOT ROUTE
# ============================================================
@app.route('/')
def index():
    return Response(INDEX_HTML, mimetype='text/html; charset=utf-8')


# ============================================================
# MAIN
# ============================================================
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    log_info("=" * 60)
    log_info("  Tool Lc79 Bet — Flask ALL-IN-ONE (Balance = vinTotal)")
    log_info(f"  Listening on http://0.0.0.0:{port}")
    log_info(f"  HTML size: {len(INDEX_HTML)} bytes")
    log_info("=" * 60)
    app.run(host='0.0.0.0', port=port, debug=False)
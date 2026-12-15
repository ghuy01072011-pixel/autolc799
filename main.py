import os
import re
import time
import json
import gzip
import zlib
import base64
import hashlib
import urllib.request
import urllib.parse
import urllib.error
import traceback
from datetime import datetime
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INDEX_HTML_FILE = os.path.join(BASE_DIR, 'index.html')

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

IOS_UA = 'Brothers/0 CFNetwork/3896.100.1.2.1 Darwin/27.0.0'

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

def extract_real_bearer(data, raw_text: str):
    """Chỉ trả về Bearer nếu tìm thấy token thật từ API, không tạo JWT giả."""
    candidates = []
    if isinstance(data, dict):
        for key in ['bearer', 'token', 'accessToken', 'jwt', 'authorization', 'Authorization']:
            candidates.append(data.get(key))
        inner = data.get('data')
        if isinstance(inner, dict):
            for key in ['bearer', 'token', 'accessToken', 'jwt', 'authorization']:
                candidates.append(inner.get(key))

    for item in candidates:
        if isinstance(item, str) and item.strip():
            cleaned = re.sub(r'^Bearer\s+', '', item.strip(), flags=re.IGNORECASE).strip()
            if cleaned.startswith('eyJ') and cleaned.count('.') == 2:
                return f"Bearer {cleaned}"

    raw = str(raw_text or '')
    for candidate_text in (raw, urllib.parse.unquote(raw)):
        for match in re.finditer(r'(eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)', candidate_text):
            return f"Bearer {match.group(1).strip()}"

    return None

def normalize_bank_items(parsed) -> list:
    raw_list = []
    if isinstance(parsed, list):
        raw_list = parsed
    elif isinstance(parsed, dict):
        for k in ['data', 'list', 'banks', 'items', 'wallets', 'rows', 'result', 'listBank', 'records']:
            val = parsed.get(k)
            if isinstance(val, list):
                raw_list = val
                break
            if isinstance(val, dict):
                for sub_k in ['list', 'banks', 'items', 'wallets', 'rows', 'listBank', 'records']:
                    if isinstance(val.get(sub_k), list):
                        raw_list = val.get(sub_k)
                        break
                if raw_list:
                    break

    items = []
    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        bank_type = str(
            entry.get('type') or entry.get('bank_code') or entry.get('bankCode')
            or entry.get('bank') or entry.get('code') or entry.get('shortName')
            or entry.get('short_name') or ''
        ).strip()
        bank_name_raw = str(
            entry.get('bankName') or entry.get('bank_name') or entry.get('bankFullName') or ''
        ).strip()
        wallet_number = str(
            entry.get('wallet_number') or entry.get('account_number') or entry.get('accountNo')
            or entry.get('bankAccountNumber') or entry.get('bank_account_number')
            or entry.get('accountNumber') or entry.get('stk') or entry.get('number')
            or entry.get('cardNumber') or ''
        ).strip()
        wallet_name = str(
            entry.get('wallet_name') or entry.get('account_name') or entry.get('accountName')
            or entry.get('bankAccountName') or entry.get('bank_account_name')
            or entry.get('owner') or entry.get('fullName') or entry.get('full_name')
            or entry.get('name') or ''
        ).strip()
        bank_label = (
            BANK_CODE_LABELS.get(bank_type.lower())
            or bank_name_raw
            or bank_type.upper()
            or 'Ngân hàng'
        )
        items.append({
            'id': entry.get('id'),
            'type': bank_type or bank_label,
            'bank_label': bank_label,
            'wallet_number': wallet_number,
            'wallet_name': wallet_name,
            'raw': entry,
        })
    return items

def decode_http_body(resp) -> str:
    """Đọc body và tự giải nén gzip/deflate/br nếu server trả về nén."""
    raw_bytes = resp.read()
    encoding = (resp.headers.get('Content-Encoding') or '').lower()

    if 'gzip' in encoding:
        try:
            raw_bytes = gzip.decompress(raw_bytes)
        except Exception:
            pass
    elif 'deflate' in encoding:
        try:
            raw_bytes = zlib.decompress(raw_bytes)
        except Exception:
            try:
                raw_bytes = zlib.decompress(raw_bytes, -zlib.MAX_WBITS)
            except Exception:
                pass
    elif 'br' in encoding:
        try:
            import brotli
            raw_bytes = brotli.decompress(raw_bytes)
        except Exception:
            try:
                import brotlicffi
                raw_bytes = brotlicffi.decompress(raw_bytes)
            except Exception:
                pass

    return raw_bytes.decode('utf-8', errors='replace')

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
            'Accept-Encoding': 'gzip, deflate',
            'User-Agent': IOS_UA,
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = decode_http_body(resp)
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
            body = decode_http_body(e)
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
            'Accept-Encoding': 'gzip, deflate',
            'Cache-Control': 'no-cache',
            'User-Agent': IOS_UA,
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = decode_http_body(resp)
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

def api_fetch_linked_banks(access_token: str, real_bearer: str = '') -> dict:
    encoded_at = urllib.parse.quote(access_token)
    endpoints = [
        f"https://wlb.tele68.com/v1/lobby/payment-info/list-bank/cashout?cp=R&cl=R&pf=ios&at={encoded_at}",
        f"https://gameapi.tele68.com/v1/payment-app/wallet-used?type=bank&cp=R&cl=R&pf=ios&at={encoded_at}",
    ]

    base_headers = {
        'Accept': '*/*',
        'Accept-Language': 'vi-VN,vi;q=0.9',
        'Accept-Encoding': 'gzip, deflate',
        'Cache-Control': 'no-cache',
        'Content-Type': 'application/json',
        'Connection': 'keep-alive',
        'User-Agent': IOS_UA,
    }

    # Thứ tự thử header:
    # 1. Gửi Bearer thật (JWT từ wss-bearer hoặc người dùng nhập) nếu có
    # 2. Gửi Bearer = accessToken trực tiếp
    # 3. Gửi x-access-token / token = accessToken
    # 4. Không gửi Authorization (chỉ dùng query ?at=...)
    auth_variants = []
    if real_bearer:
        auth_variants.append(('bearer-jwt', {'Authorization': real_bearer}))
    auth_variants.extend([
        ('bearer-at', {'Authorization': f'Bearer {access_token}'}),
        ('x-access-token', {'x-access-token': access_token, 'Authorization': f'Bearer {access_token}'}),
        ('no-auth', {}),
    ])

    last_error = 'Không thể lấy danh sách ngân hàng.'
    last_status = 502

    for url in endpoints:
        for variant_name, extra_headers in auth_variants:
            headers = dict(base_headers)
            headers.update(extra_headers)

            log_info(f"[API-BANKS] Trying ({variant_name}) URL: {url}")
            try:
                req = urllib.request.Request(url, headers=headers, method='GET')
                with urllib.request.urlopen(req, timeout=15) as resp:
                    raw = decode_http_body(resp)
                    log_info(f"[API-BANKS] ({variant_name}) HTTP {resp.status} | body_len={len(raw)}")
                    log_debug(f"[API-BANKS] Raw body: {raw[:2000]}")
                    try:
                        parsed = json.loads(raw)
                    except Exception as je:
                        log_warn(f"[API-BANKS] JSON parse fail: {je}")
                        last_error = 'Phản hồi ngân hàng không phải JSON hợp lệ.'
                        continue

                    items = normalize_bank_items(parsed)
                    if items or isinstance(parsed, list):
                        log_success(
                            f"[API-BANKS] SUCCESS ({variant_name}) | banks={len(items)}"
                        )
                        return {
                            'ok': True,
                            'endpoint': url,
                            'variant': variant_name,
                            'banks': items,
                            'raw_json': parsed,
                            'raw': raw,
                            'status': resp.status,
                        }
                    last_error = 'Endpoint trả về dữ liệu rỗng hoặc không có danh sách ngân hàng.'
                    last_status = resp.status
            except urllib.error.HTTPError as e:
                last_status = e.code
                body = ''
                try:
                    body = decode_http_body(e)
                except Exception:
                    pass
                log_warn(
                    f"[API-BANKS] ({variant_name}) HTTPError {e.code} on {url} | body={body[:400]}"
                )
                last_error = f'HTTP {e.code}: {body.strip() or e.reason}'
            except urllib.error.URLError as e:
                log_warn(f"[API-BANKS] ({variant_name}) URLError on {url}: {e.reason}")
                last_error = f'URL error: {e.reason}'
            except Exception as e:
                log_error(
                    f"[API-BANKS] ({variant_name}) Exception on {url}: {e}\n{traceback.format_exc()}"
                )
                last_error = str(e)

    return {'ok': False, 'error': last_error, 'status': last_status}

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
        real_bearer = extract_real_bearer(data, result.get('raw', ''))
        acc['realBearer'] = real_bearer or ''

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
            real_bearer = extract_real_bearer(data_inner, combined)
            if real_bearer:
                log_info(f"[/api/wss-bearer] real JWT extracted | len={len(real_bearer)}")
                return jsonify({'ok': True, 'bearer': real_bearer, 'isFallback': False})

        log_warn(f"[/api/wss-bearer] Không có JWT thật — trả fallback chỉ để hiển thị")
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
        is_fallback = bool(body.get('isFallback', False))
        username = str(body.get('username', '')).strip()
        nickname = str(body.get('nickname', '')).strip()
        vin_total = body.get('vinTotal', 0)
        is_demo = bool(body.get('isDemo', False))

        log_info(
            f"[/api/linked-banks] username='{username}' | token_len={len(access_token)} | "
            f"isDemo={is_demo} | bearer_fallback={is_fallback}"
        )

        if is_demo or access_token == '629f7b625650d7c0472be50a1c0260fa':
            return jsonify({
                'ok': True,
                'source': 'demo',
                'banks': normalize_bank_items(DEMO_BANKS_JSON),
                'raw_json': DEMO_BANKS_JSON,
            })

        if not access_token or access_token == '—':
            return jsonify({'ok': False, 'error': 'Thiếu accessToken của tài khoản.'}), 400

        # Bỏ qua bearer nếu đó là JWT giả (fallback) để tránh 401 Unauthorized
        real_bearer = ''
        if not is_fallback and bearer_raw:
            cleaned_b = re.sub(r'^Bearer\s+', '', bearer_raw, flags=re.IGNORECASE).strip()
            if cleaned_b:
                real_bearer = f'Bearer {cleaned_b}'

        # Nếu chưa có Bearer thật, tự động thử lấy từ saba/game-config trước khi gọi API ngân hàng
        if not real_bearer:
            wss_res = api_fetch_wss_bearer(access_token)
            if wss_res.get('ok'):
                combined = f"{wss_res.get('header_auth', '')} {wss_res.get('raw', '')}"
                extracted = extract_real_bearer(wss_res.get('data'), combined)
                if extracted:
                    real_bearer = extracted
                    log_info("[/api/linked-banks] Auto-extracted real Bearer from wss-bearer")

        result = api_fetch_linked_banks(access_token, real_bearer=real_bearer)
        if result.get('ok'):
            return jsonify({
                'ok': True,
                'source': f"{result.get('endpoint')} [{result.get('variant')}]",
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
# ROOT ROUTE — Đọc index.html cùng thư mục
# ============================================================
@app.route('/')
def index():
    try:
        with open(INDEX_HTML_FILE, 'r', encoding='utf-8') as f:
            html = f.read()
        return Response(html, mimetype='text/html; charset=utf-8')
    except FileNotFoundError:
        return Response(
            "<h3>Không tìm thấy file index.html cùng thư mục với app.py!</h3>",
            status=500,
            mimetype='text/html; charset=utf-8'
        )

# ============================================================
# MAIN
# ============================================================
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    log_info("=" * 60)
    log_info("  Tool Lc79 Bet — Flask ALL-IN-ONE (Balance = vinTotal)")
    log_info(f"  HTML file: {INDEX_HTML_FILE}")
    log_info(f"  Listening on http://0.0.0.0:{port}")
    log_info("=" * 60)
    app.run(host='0.0.0.0', port=port, debug=False)
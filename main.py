#!/usr/bin/env python3
"""
LC79 Auto Betting Tool — Full Stack
====================================
Flask server + embedded HTML UI

Run:   pip install flask requests websocket-client && python main.py
Open:  http://localhost:5000
"""

import hashlib
import base64
import json
import threading
import time
import requests
import websocket
from urllib.parse import urlencode
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

# ══════════════════════════════════════════════════════════
# CONFIG
# ══════════════════════════════════════════════════════════
LOGIN_URL      = "https://apifo88daigia.tele68.com/api"
WSS_CONFIG_URL = "https://athirdparty.tele68.com/v1/saba/game-config"
IOS_UA         = "Brothers/0 CFNetwork/3896.100.1.2.1 Darwin/27.0.0"

# Auto-bet global state
_state = {
    "running":   False,
    "connected": False,
    "ws":        None,
    "messages":  [],
    "error":     None,
    "wssUrl":    None,
}
_lock = threading.Lock()


# ══════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════
def md5(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def decode_session_key(sk: str) -> dict:
    """base64(sessionKey) → dict user info."""
    try:
        pad = "=" * (-len(sk) % 4)
        return json.loads(base64.b64decode(sk + pad).decode("utf-8"))
    except Exception as e:
        return {"_error": str(e), "_raw": sk[:80]}


# ══════════════════════════════════════════════════════════
# ROUTES
# ══════════════════════════════════════════════════════════
@app.route("/")
def index():
    return Response(HTML, mimetype="text/html")


@app.route("/api/login", methods=["POST"])
def api_login():
    """Proxy login LC79 — MD5 password + decode sessionKey."""
    b = request.get_json() or {}
    un = (b.get("username") or "").strip()
    pw = b.get("password") or ""
    if not un or not pw:
        return jsonify({"ok": False, "message": "Thiếu username/password"}), 400

    pw_md5 = md5(pw)
    params = {"c": "3", "un": un, "pw": pw_md5,
              "cp": "R", "cl": "R", "pf": "ios", "at": ""}
    url = f"{LOGIN_URL}?{urlencode(params)}"

    try:
        r = requests.get(url, timeout=15,
                         headers={"Accept": "application/json"})
        data = r.json()
    except Exception as e:
        return jsonify({"ok": False, "message": f"Network: {e}"}), 500

    if not data.get("success"):
        return jsonify({
            "ok": False,
            "message": f"Login failed: code={data.get('errorCode')}",
            "raw": data,
        }), 400

    return jsonify({
        "ok":           True,
        "md5":          pw_md5,
        "accessToken":  data.get("accessToken"),
        "sessionKey":   data.get("sessionKey"),
        "sessionInfo":  decode_session_key(data.get("sessionKey", "")),
        "raw":          data,
    })


@app.route("/api/wss-token", methods=["POST"])
def api_wss_token():
    """Proxy game-config — gửi IOS UA + Bearer JWT chuẩn."""
    b = request.get_json() or {}
    at  = b.get("accessToken")
    jwt = b.get("bearerJwt") or at   # fallback nếu không có JWT riêng
    cp  = b.get("cp", "R")
    cl  = b.get("cl", "R")
    pf  = b.get("pf", "ios")

    if not at:
        return jsonify({"ok": False, "message": "Thiếu accessToken"}), 400

    url = f"{WSS_CONFIG_URL}?{urlencode({'cp': cp, 'cl': cl, 'pf': pf, 'at': at})}"
    headers = {
        "Host":            "athirdparty.tele68.com",
        "Content-Type":    "application/json",
        "User-Agent":      IOS_UA,
        "Connection":      "keep-alive",
        "Accept":          "*/*",
        "Accept-Language": "vi-VN,vi;q=0.9",
        "Authorization":   f"Bearer {jwt}",
        "Cache-Control":   "no-cache",
    }

    try:
        r = requests.get(url, headers=headers, timeout=15)
        try:
            data = r.json()
        except Exception:
            data = {"_status": r.status_code, "_raw": r.text[:500]}
        return jsonify({"ok": r.ok, "status": r.status_code, "data": data})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@app.route("/api/autobet/start", methods=["POST"])
def api_autobet_start():
    """Bắt đầu WSS auto-bet trên backend."""
    b = request.get_json() or {}
    wss_url  = b.get("wssUrl")
    token    = b.get("token") or ""
    username = b.get("username") or ""

    if not wss_url and token:
        wss_url = f"wss://ws-saba.tele68.com/websocket?token={token}"
    if not wss_url:
        return jsonify({"ok": False, "message": "Thiếu wssUrl/token"}), 400

    with _lock:
        if _state["running"]:
            return jsonify({"ok": False, "message": "Đang chạy rồi"})
        _state.update({
            "running": True, "connected": False, "error": None,
            "messages": [], "wssUrl": wss_url, "ws": None,
        })

    def on_open(ws):
        with _lock:
            _state["connected"] = True
        try:
            ws.send(json.dumps({"cmd": "login", "token": token, "username": username}))
            ws.send(json.dumps({"cmd": "subscribe", "game": "SABA"}))
        except Exception as e:
            with _lock:
                _state["error"] = str(e)

    def on_msg(ws, msg):
        with _lock:
            _state["messages"].append({"t": time.time(), "msg": msg[:500]})
            if len(_state["messages"]) > 200:
                _state["messages"] = _state["messages"][-200:]

    def on_err(ws, err):
        with _lock:
            _state["error"] = str(err)

    def on_close(ws, code, msg):
        with _lock:
            _state["connected"] = False
            _state["running"]   = False

    ws = websocket.WebSocketApp(
        wss_url,
        on_open=on_open, on_message=on_msg,
        on_error=on_err, on_close=on_close,
    )
    with _lock:
        _state["ws"] = ws
    threading.Thread(
        target=lambda: ws.run_forever(ping_interval=20, ping_timeout=10),
        daemon=True,
    ).start()
    return jsonify({"ok": True, "wssUrl": wss_url})


@app.route("/api/autobet/stop", methods=["POST"])
def api_autobet_stop():
    with _lock:
        ws = _state.get("ws")
        _state["running"]   = False
        _state["connected"] = False
    if ws:
        try:
            ws.close()
        except Exception:
            pass
    return jsonify({"ok": True})


@app.route("/api/autobet/status", methods=["GET"])
def api_autobet_status():
    with _lock:
        return jsonify({
            "running":   _state["running"],
            "connected": _state["connected"],
            "error":     _state["error"],
            "wssUrl":    _state["wssUrl"],
            "messages":  _state["messages"][-50:],
        })


@app.route("/api/autobet/send", methods=["POST"])
def api_autobet_send():
    """Gửi payload bất kỳ xuống WSS (dùng cho lệnh bet)."""
    b = request.get_json() or {}
    payload = b.get("payload")
    if not payload:
        return jsonify({"ok": False, "message": "Thiếu payload"}), 400
    with _lock:
        ws = _state.get("ws")
        if not ws or not _state["connected"]:
            return jsonify({"ok": False, "message": "Chưa connect"}), 400
    try:
        ws.send(json.dumps(payload))
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


# ══════════════════════════════════════════════════════════
# HTML UI (embedded)
# ══════════════════════════════════════════════════════════
HTML = r'''<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>LC79 TOOL · Auto Bet</title>
<script src="https://cdn.tailwindcss.com"></script>
<style>
  html, body { touch-action: manipulation; overscroll-behavior: none; }
  input, textarea { font-size: 16px !important; }
  .selectable { user-select: all; -webkit-user-select: all; }
</style>
</head>
<body class="bg-[#0b0f19] text-slate-200 min-h-screen p-3 pb-8">

<!-- ═════════ LOGIN CARD ═════════ -->
<div id="auth-container" class="max-w-md mx-auto bg-[#131a2a] rounded-2xl p-4 border border-slate-800/90 shadow-xl">
  <div class="flex items-center gap-2.5 mb-4">
    <div class="w-9 h-9 rounded-xl bg-gradient-to-br from-amber-400 to-orange-600 flex items-center justify-center text-slate-950 font-extrabold text-xs">LC</div>
    <div>
      <h1 class="text-sm font-bold text-white">LC79 TOOL</h1>
      <p class="text-[10px] text-slate-400">Login + WSS Auto Bet</p>
    </div>
  </div>

  <div class="space-y-3">
    <div>
      <label class="block text-xs text-slate-300 mb-1">Tài khoản <code class="text-amber-400">un</code></label>
      <input id="username" type="text" value="HuyDaiXuLc79" autocomplete="username"
        class="w-full px-3 py-2 bg-[#0b0f19] border border-slate-700/80 rounded-xl text-white focus:outline-none focus:border-amber-500">
    </div>

    <div>
      <label class="block text-xs text-slate-300 mb-1">Mật khẩu (plain → tự MD5)</label>
      <input id="password" type="password" placeholder="Mật khẩu..."
        class="w-full px-3 py-2 bg-[#0b0f19] border border-slate-700/80 rounded-xl text-white focus:outline-none focus:border-amber-500">
      <p class="mt-1 text-[10px] text-slate-500">
        MD5 live: <span id="md5-preview" class="font-mono text-amber-400">d41d8cd98f00b204e9800998ecf8427e</span>
      </p>
    </div>

    <button id="btn-login"
      class="w-full py-2.5 bg-gradient-to-r from-amber-500 to-orange-600 hover:from-amber-400 hover:to-orange-500 text-slate-950 font-bold text-sm rounded-xl active:scale-[0.98] transition-all disabled:opacity-60">
      Đăng nhập LC79
    </button>

    <div id="login-alert" class="hidden p-2.5 rounded-xl text-xs"></div>
  </div>
</div>

<!-- ═════════ DASHBOARD ═════════ -->
<div id="dashboard" class="hidden max-w-md mx-auto space-y-3">

  <!-- User card -->
  <div class="bg-[#131a2a] rounded-2xl p-4 border border-slate-800/90 shadow-xl">
    <div class="flex justify-between items-start gap-2">
      <div class="min-w-0">
        <h2 id="nickname" class="text-white font-bold text-sm truncate">-</h2>
        <p class="text-[10px] text-slate-400 font-mono truncate">
          <span id="ip-addr">-</span> · <span id="create-time">-</span>
        </p>
      </div>
      <button onclick="logout()" class="shrink-0 px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 text-rose-400 border border-rose-500/30 text-[11px] font-semibold">
        Thoát
      </button>
    </div>

    <div class="grid grid-cols-3 gap-2 mt-3">
      <div class="p-2.5 bg-[#0b0f19] rounded-xl border border-slate-800">
        <div class="text-[10px] text-slate-400">Vin</div>
        <div id="vin" class="text-amber-400 font-bold text-sm font-mono">-</div>
      </div>
      <div class="p-2.5 bg-[#0b0f19] rounded-xl border border-slate-800">
        <div class="text-[10px] text-slate-400">Xu</div>
        <div id="xu" class="text-cyan-400 font-bold text-sm font-mono">-</div>
      </div>
      <div class="p-2.5 bg-[#0b0f19] rounded-xl border border-slate-800">
        <div class="text-[10px] text-slate-400">VIP</div>
        <div id="vip" class="text-emerald-400 font-bold text-sm font-mono">-</div>
      </div>
    </div>

    <div class="mt-2 p-2.5 bg-[#0b0f19] rounded-xl border border-slate-800">
      <div class="flex items-center justify-between mb-1">
        <span class="text-[10px] text-slate-400">accessToken (<code class="text-cyan-400">at</code>)</span>
        <button onclick="copyText('access-token-display')" class="text-[10px] text-cyan-400 hover:underline">Copy</button>
      </div>
      <div id="access-token-display" class="font-mono text-[10px] text-emerald-400 break-all selectable">-</div>
    </div>
  </div>

  <!-- WSS Token card -->
  <div class="bg-[#131a2a] rounded-2xl p-4 border border-slate-800/90 shadow-xl space-y-3">
    <h3 class="text-white font-bold text-sm">🔌 Get WSS Token</h3>

    <div>
      <div class="flex items-center justify-between mb-1">
        <label class="text-[11px] text-slate-300">Authorization Bearer JWT</label>
        <button onclick="fillSampleJwt()" class="text-[10px] text-amber-400 hover:text-amber-300">JWT mẫu</button>
      </div>
      <textarea id="jwt" rows="3" placeholder="eyJhbGciOi..."
        class="w-full p-2.5 bg-[#0b0f19] border border-slate-700/80 rounded-xl font-mono text-[11px] text-amber-200 focus:outline-none focus:border-cyan-500 resize-none"></textarea>
    </div>

    <button id="btn-wss"
      class="w-full py-2.5 bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-bold text-sm rounded-xl active:scale-[0.98] disabled:opacity-60">
      Get WSS Token
    </button>

    <div id="wss-result" class="hidden p-3 bg-emerald-950/30 border border-emerald-500/40 rounded-xl space-y-2">
      <div class="flex items-center justify-between">
        <span class="text-[11px] text-emerald-400 font-bold">✅ WSS Token OK</span>
        <button onclick="copyText('wss-url-display')" class="text-[10px] bg-emerald-500 text-slate-950 px-2 py-0.5 rounded font-bold">Copy URL</button>
      </div>
      <div id="wss-url-display" class="font-mono text-[10px] text-emerald-300 break-all bg-[#0b0f19] p-2 rounded-lg selectable"></div>
      <details class="text-[10px]">
        <summary class="text-slate-400 cursor-pointer">Raw JSON response</summary>
        <pre id="wss-raw-json" class="mt-1 p-2 bg-[#0b0f19] border border-slate-800 rounded font-mono text-[9.5px] text-slate-300 overflow-x-auto max-h-32"></pre>
      </details>
    </div>

    <div id="wss-alert" class="hidden p-2.5 rounded-xl text-xs"></div>
  </div>

  <!-- Auto-Bet card -->
  <div class="bg-[#131a2a] rounded-2xl p-4 border border-slate-800/90 shadow-xl space-y-3">
    <div class="flex justify-between items-center">
      <h3 class="text-white font-bold text-sm">⚡ Auto Bet</h3>
      <span id="autobet-status" class="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-400">IDLE</span>
    </div>

    <div class="grid grid-cols-2 gap-2">
      <button id="btn-start" onclick="startAutoBet()"
        class="py-2 bg-emerald-500 hover:bg-emerald-400 active:scale-95 text-slate-950 font-bold text-xs rounded-xl disabled:opacity-60">
        ▶ Start
      </button>
      <button onclick="stopAutoBet()"
        class="py-2 bg-rose-500/20 hover:bg-rose-500/30 active:scale-95 text-rose-400 font-bold text-xs rounded-xl border border-rose-500/30">
        ■ Stop
      </button>
    </div>

    <div>
      <div class="text-[10px] text-slate-400 mb-1">Live messages (last 30)</div>
      <div id="messages" class="bg-[#0b0f19] border border-slate-800 rounded-xl p-2 font-mono text-[10px] text-slate-300 h-44 overflow-y-auto space-y-1">
        <div class="text-slate-600">Chưa có message...</div>
      </div>
    </div>

    <!-- Manual bet sender (dev) -->
    <details class="text-[10px]">
      <summary class="text-slate-400 cursor-pointer">Gửi lệnh thủ công</summary>
      <div class="mt-2 space-y-1.5">
        <textarea id="manual-payload" rows="3" placeholder='{"cmd":"bet","amount":10,"side":"B"}'
          class="w-full p-2 bg-[#0b0f19] border border-slate-700 rounded-lg font-mono text-[10px] text-amber-200"></textarea>
        <button onclick="sendManual()" class="w-full py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 font-bold rounded-lg border border-cyan-500/30">
          Send
        </button>
      </div>
    </details>
  </div>
</div>

<script>
// ════════════════════════════════════════════════════════════
// STATE + CONST
// ════════════════════════════════════════════════════════════
const SAMPLE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJjb2RlIjowLCJtZXNzYWdlIjoiU3VjY2VzcyIsIm5pY2tOYW1lIjoiSHV5RGFpWHVMYzc5TmV0IiwiYWNjZXNzVG9rZW4iOiI2MjlmN2I2MjU2NTBkN2MwNDcyYmU1MGExYzAyNjBmYSIsImlzTG9naW4iOnRydWUsIm1vbmV5Ijo4MCwiaWQiOiI4NjUxODAyIiwidXNlcm5hbWUiOiJodXlkYWl4dWxjNzkiLCJpYXQiOjE3OTcyNjEwODUsImV4cCI6MTc5NzI4OTg4NX0.2ENFt_z8Wcjn3l7a4k_X0wF4qFUKfmZuhdioCA_w-nQ";

let session    = null;
let pollTimer  = null;

// ════════════════════════════════════════════════════════════
// LOGIN
// ════════════════════════════════════════════════════════════
async function login() {
  const btn     = document.getElementById('btn-login');
  const alertEl = document.getElementById('login-alert');
  const un      = document.getElementById('username').value.trim();
  const pw      = document.getElementById('password').value;

  if (!un || !pw) {
    showAlert(alertEl, 'error', 'Vui lòng nhập tài khoản và mật khẩu.');
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Đang đăng nhập...';
  alertEl.classList.add('hidden');

  try {
    const r = await fetch('/api/login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ username: un, password: pw })
    });
    const d = await r.json();

    if (!d.ok) {
      showAlert(alertEl, 'error', '❌ ' + (d.message || 'Login thất bại'));
      return;
    }

    session = d;
    renderSession(d);
  } catch (e) {
    showAlert(alertEl, 'error', '❌ ' + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Đăng nhập LC79';
  }
}

function renderSession(d) {
  const info = d.sessionInfo || {};
  document.getElementById('nickname').textContent    = info.nickname    || '-';
  document.getElementById('ip-addr').textContent     = info.ipAddress   || '-';
  document.getElementById('create-time').textContent = info.createTime  || '-';
  document.getElementById('vin').textContent         = info.vinTotal    ?? 0;
  document.getElementById('xu').textContent          = info.xuTotal     ?? 0;
  document.getElementById('vip').textContent         = 'VIP ' + (d.raw?.curLevel ?? '-');
  document.getElementById('access-token-display').textContent = d.accessToken || '-';

  document.getElementById('auth-container').classList.add('hidden');
  document.getElementById('dashboard').classList.remove('hidden');

  // Auto-fill JWT mẫu nếu trống
  if (!document.getElementById('jwt').value.trim()) {
    document.getElementById('jwt').value = SAMPLE_JWT;
  }
}

// ════════════════════════════════════════════════════════════
// WSS TOKEN
// ════════════════════════════════════════════════════════════
function fillSampleJwt() {
  document.getElementById('jwt').value = SAMPLE_JWT;
}

async function getWssToken() {
  if (!session) return;
  const btn     = document.getElementById('btn-wss');
  const alertEl = document.getElementById('wss-alert');

  btn.disabled = true;
  btn.textContent = 'Đang lấy...';
  alertEl.classList.add('hidden');

  try {
    const jwt = document.getElementById('jwt').value.trim().replace(/^Bearer\s+/i, '');
    const r = await fetch('/api/wss-token', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        accessToken: session.accessToken,
        bearerJwt:   jwt
      })
    });
    const d = await r.json();

    if (!d.ok) {
      showAlert(alertEl, 'error', '❌ ' + (d.message || 'Không lấy được token'));
      return;
    }

    const dd = d.data?.data || d.data || {};
    const wssUrl = dd.wssUrl || dd.wsUrl || dd.url ||
      (dd.token ? `wss://ws-saba.tele68.com/websocket?token=${dd.token}` : null);

    if (!wssUrl) {
      showAlert(alertEl, 'error', '⚠️ Response không có wssUrl/token. Xem Raw JSON bên dưới.');
      document.getElementById('wss-raw-json').textContent = JSON.stringify(d.data, null, 2);
      document.getElementById('wss-result').classList.remove('hidden');
      return;
    }

    document.getElementById('wss-url-display').textContent = wssUrl;
    document.getElementById('wss-raw-json').textContent = JSON.stringify(d.data, null, 2);
    document.getElementById('wss-result').classList.remove('hidden');

    // Lưu lại để start autobet
    session.wssUrl = wssUrl;
    session.wssToken = dd.token || '';
  } catch (e) {
    showAlert(alertEl, 'error', '❌ ' + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Get WSS Token';
  }
}

// ════════════════════════════════════════════════════════════
// AUTO BET
// ════════════════════════════════════════════════════════════
async function startAutoBet() {
  const wssUrl = document.getElementById('wss-url-display').textContent.trim();
  if (!wssUrl || wssUrl === '-') {
    alert('Chưa có WSS URL. Bấm "Get WSS Token" trước.');
    return;
  }

  const btn = document.getElementById('btn-start');
  btn.disabled = true;

  try {
    const r = await fetch('/api/autobet/start', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        wssUrl,
        username: document.getElementById('username').value.trim(),
        token: session?.wssToken || ''
      })
    });
    const d = await r.json();
    if (!d.ok) {
      alert(d.message);
      return;
    }
    startPolling();
  } finally {
    btn.disabled = false;
  }
}

async function stopAutoBet() {
  await fetch('/api/autobet/stop', { method: 'POST' });
  stopPolling();
}

async function sendManual() {
  const raw = document.getElementById('manual-payload').value.trim();
  if (!raw) return;
  try {
    const payload = JSON.parse(raw);
    const r = await fetch('/api/autobet/send', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ payload })
    });
    const d = await r.json();
    if (!d.ok) alert(d.message);
  } catch (e) {
    alert('JSON không hợp lệ: ' + e.message);
  }
}

function startPolling() {
  if (pollTimer) return;
  pollTimer = setInterval(async () => {
    try {
      const r = await fetch('/api/autobet/status');
      const d = await r.json();
      updateAutoBetStatus(d);
    } catch (e) {}
  }, 1500);
}

function stopPolling() {
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  setStatusBadge('IDLE', 'bg-slate-800 text-slate-400');
}

function updateAutoBetStatus(d) {
  if (d.connected) {
    setStatusBadge('● LIVE', 'bg-emerald-500/20 text-emerald-400');
  } else if (d.running) {
    setStatusBadge('◌ CONNECTING', 'bg-amber-500/20 text-amber-400');
  } else if (d.error) {
    setStatusBadge('✕ ERROR', 'bg-rose-500/20 text-rose-400');
  } else {
    setStatusBadge('IDLE', 'bg-slate-800 text-slate-400');
  }

  const msgBox = document.getElementById('messages');
  const msgs   = d.messages || [];

  if (msgs.length === 0) {
    msgBox.innerHTML = '<div class="text-slate-600">Chưa có message...</div>';
  } else {
    msgBox.innerHTML = msgs.slice(-30).reverse().map(m => {
      const t = new Date(m.t * 1000).toLocaleTimeString('vi-VN');
      return `<div><span class="text-slate-500">${t}</span> <span class="text-cyan-300 break-all">${escapeHtml(m.msg)}</span></div>`;
    }).join('');
  }
}

function setStatusBadge(text, cls) {
  const el = document.getElementById('autobet-status');
  el.textContent = text;
  el.className = 'px-2 py-0.5 rounded text-[10px] font-mono ' + cls;
}

// ════════════════════════════════════════════════════════════
// UTILS
// ════════════════════════════════════════════════════════════
function escapeHtml(s) {
  return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function showAlert(el, type, msg) {
  el.className = 'p-2.5 rounded-xl text-xs ' +
    (type === 'error'
      ? 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
      : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30');
  el.textContent = msg;
  el.classList.remove('hidden');
}

function copyText(id) {
  const t = document.getElementById(id).textContent.trim();
  if (!t || t === '-') return;
  navigator.clipboard.writeText(t).then(() => {
    // Toast đơn giản
    const el = document.getElementById(id);
    const orig = el.style.background;
    el.style.background = 'rgba(16,185,129,0.2)';
    setTimeout(() => el.style.background = orig, 400);
  });
}

function logout() {
  stopAutoBet();
  document.getElementById('dashboard').classList.add('hidden');
  document.getElementById('auth-container').classList.remove('hidden');
  session = null;
}

// ════════════════════════════════════════════════════════════
// LIVE MD5 PREVIEW
// ════════════════════════════════════════════════════════════
// MD5 mini lib (dùng để show live preview khi gõ password)
// Copy từ main.py không có — dùng btoa để hiển thị tạm, hoặc gọi server.
// Ở đây: hiển thị placeholder — server tự băm.

// ════════════════════════════════════════════════════════════
// WIRING
// ════════════════════════════════════════════════════════════
document.getElementById('btn-login').addEventListener('click', login);
document.getElementById('btn-wss').addEventListener('click', getWssToken);

document.addEventListener('keydown', e => {
  if (e.key === 'Enter' &&
      !document.getElementById('auth-container').classList.contains('hidden')) {
    login();
  }
});
</script>
</body>
</html>
'''


# ══════════════════════════════════════════════════════════
# ENTRY
# ══════════════════════════════════════════════════════════
if __name__ == "__main__":
    print("=" * 60)
    print("  🚀 LC79 Auto Betting Tool")
    print("  → http://localhost:5000")
    print("  (Nếu cần LAN: http://<your-ip>:5000)")
    print("=" * 60)
    app.run(host="0.0.0.0", port=5000, debug=False)
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tool Lc79 Bet — Bản Python đầy đủ
Chuyển đổi 1:1 từ HTML/JS gốc, giữ nguyên mọi chức năng + log đầy đủ.
Yêu cầu: Python 3.8+, tkinter (có sẵn trên đa số hệ điều hành)
"""

import sys
import re
import json
import time
import base64
import random
import hashlib
import urllib.request
import urllib.parse
import urllib.error
import threading
import traceback
from datetime import datetime

import tkinter as tk
from tkinter import ttk, scrolledtext


# ============================================================
# LOGGING — Ghi log đầy đủ, không ăn bớt
# ============================================================

class Logger:
    """Logger ghi ra console + widget UI. Giữ toàn bộ log trong bộ nhớ."""

    def __init__(self):
        self.text_widget = None
        self.logs = []
        self._lock = threading.Lock()

    def log(self, level: str, msg: str):
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        line = f"[{ts}] [{level:7s}] {msg}"
        with self._lock:
            self.logs.append(line)
        print(line, flush=True)
        w = self.text_widget
        if w is not None:
            try:
                w.after(0, lambda: (w.insert("end", line + "\n"), w.see("end")))
            except Exception:
                pass

    def info(self, msg):    self.log("INFO", msg)
    def warn(self, msg):    self.log("WARN", msg)
    def error(self, msg):   self.log("ERROR", msg)
    def debug(self, msg):   self.log("DEBUG", msg)
    def success(self, msg): self.log("SUCCESS", msg)


LOGGER = Logger()


# ============================================================
# CORE FUNCTIONS (tương đương JS)
# ============================================================

HEX32_RE = re.compile(r'^[a-f0-9]{32}$', re.IGNORECASE)


def compute_md5(input_str: str) -> str:
    """MD5 chuẩn: 32 ký tự hex lowercase."""
    return hashlib.md5(str(input_str).encode('utf-8')).hexdigest().lower()


def to_lower_md5(raw_pw: str) -> str:
    """Tương đương toLowerMd5() trong JS."""
    clean = str(raw_pw or '').strip()
    if not clean:
        return ''
    if HEX32_RE.match(clean):
        return clean.lower()
    return compute_md5(clean)


def parse_session_key(b64: str) -> dict:
    """Tương đương parseSessionKey() — decode base64 → JSON."""
    if not b64 or not isinstance(b64, str):
        return {}
    try:
        normalized = b64.replace('-', '+').replace('_', '/')
        pad = (-len(normalized)) % 4
        if pad:
            normalized += '=' * pad
        raw = base64.b64decode(normalized)
        text = raw.decode('utf-8')
        return json.loads(text)
    except Exception as e:
        LOGGER.warn(f"parse_session_key FAILED: {e} | raw='{b64[:80]}'")
        return {}


def fmt_num(n) -> str:
    """Format số kiểu vi-VN (phân cách nghìn bằng dấu chấm)."""
    try:
        val = float(n)
        if val != val or abs(val) == float('inf'):
            return "0"
        return f"{int(round(val)):,}".replace(',', '.')
    except Exception:
        return "0"


def to_base64_url(s) -> str:
    """Base64URL encoding (không padding) — tương đương toBase64Url()."""
    data = s.encode('utf-8') if isinstance(s, str) else s
    return base64.b64encode(data).decode('ascii').replace('+', '-').replace('/', '_').rstrip('=')


def build_fallback_jwt(acc: dict) -> str:
    """Tạo JWT dự phòng khi API WSS không trả Bearer."""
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
        "money": acc.get('xuTotal', 0),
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
    """Tương đương buildAccountSummary() — gộp decode sessionKey + payload."""
    decoded = parse_session_key(payload.get('sessionKey', ''))
    ratios_raw = payload.get('levelRatio') or [0, 10, 50, 100, 500, 1000, 5000, 15000, 50000]
    ratios = [float(v) if v else 0.0 for v in ratios_raw]
    if not ratios:
        ratios = [0, 10, 50, 100, 500, 1000, 5000, 15000, 50000]

    cur_level = int(payload.get('curLevel', 0) or 0)
    cur_level = max(0, min(cur_level, len(ratios) - 1))
    next_threshold = ratios[cur_level + 1] if cur_level < len(ratios) - 1 else ratios[-1]

    return {
        'username': username,
        'nickname': decoded.get('nickname') or username,
        'curLevel': cur_level,
        'nextLevelThreshold': next_threshold,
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
    """Trích xuất Bearer token từ response. Trả về (bearer_str, is_fallback)."""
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


# ============================================================
# API CALLS
# ============================================================

def api_login(username: str, md5_password: str) -> dict:
    """Gọi API đăng nhập."""
    endpoint = (
        f"https://apifo88daigia.tele68.com/api?"
        f"c=3&un={urllib.parse.quote(username)}"
        f"&pw={urllib.parse.quote(md5_password)}"
        f"&cp=R&cl=R&pf=ios&at="
    )
    LOGGER.info(f"[API-LOGIN] Request URL: {endpoint}")
    try:
        req = urllib.request.Request(endpoint, headers={
            'Accept': '*/*',
            'Accept-Language': 'vi-VN,vi;q=0.9',
            'User-Agent': 'Mozilla/5.0 (Tool Lc79 Bet Python)',
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode('utf-8', errors='replace')
            LOGGER.info(f"[API-LOGIN] HTTP {resp.status} | body_len={len(raw)}")
            LOGGER.debug(f"[API-LOGIN] Raw body (first 2000 chars): {raw[:2000]}")
            try:
                data = json.loads(raw)
            except Exception as je:
                LOGGER.warn(f"[API-LOGIN] JSON parse fail: {je}")
                data = {}
            return {'ok': True, 'data': data, 'raw': raw, 'status': resp.status}
    except urllib.error.HTTPError as e:
        LOGGER.error(f"[API-LOGIN] HTTPError: {e.code} {e.reason}")
        try:
            body = e.read().decode('utf-8', errors='replace')
            LOGGER.debug(f"[API-LOGIN] Error body: {body[:1000]}")
        except Exception:
            body = ''
        return {'ok': False, 'error': f'HTTP {e.code}', 'raw': body, 'status': e.code}
    except urllib.error.URLError as e:
        LOGGER.error(f"[API-LOGIN] URLError: {e.reason}")
        return {'ok': False, 'error': f'URL error: {e.reason}'}
    except Exception as e:
        LOGGER.error(f"[API-LOGIN] Exception: {e}\n{traceback.format_exc()}")
        return {'ok': False, 'error': str(e)}


def api_fetch_wss_bearer(access_token: str) -> dict:
    """Gọi API lấy WSS Bearer."""
    url = (
        f"https://athirdparty.tele68.com/v1/saba/game-config?"
        f"cp=R&cl=R&pf=ios&at={urllib.parse.quote(access_token)}"
    )
    LOGGER.info(f"[API-WSS] Request URL: {url}")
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
            LOGGER.info(f"[API-WSS] HTTP {resp.status} | "
                        f"body_len={len(raw)} | "
                        f"header_auth={'yes' if header_auth else 'no'}")
            LOGGER.debug(f"[API-WSS] header_auth={header_auth[:120]}")
            LOGGER.debug(f"[API-WSS] Raw body (first 2000 chars): {raw[:2000]}")
            try:
                parsed = json.loads(raw)
            except Exception as je:
                LOGGER.warn(f"[API-WSS] JSON parse fail: {je}")
                parsed = None
            return {
                'ok': True, 'data': parsed, 'raw': raw,
                'header_auth': header_auth, 'status': resp.status,
            }
    except urllib.error.HTTPError as e:
        LOGGER.error(f"[API-WSS] HTTPError: {e.code} {e.reason}")
        try:
            body = e.read().decode('utf-8', errors='replace')
            LOGGER.debug(f"[API-WSS] Error body: {body[:1000]}")
        except Exception:
            body = ''
        return {'ok': False, 'error': f'HTTP {e.code}', 'raw': body, 'status': e.code}
    except urllib.error.URLError as e:
        LOGGER.error(f"[API-WSS] URLError: {e.reason}")
        return {'ok': False, 'error': f'URL error: {e.reason}'}
    except Exception as e:
        LOGGER.error(f"[API-WSS] Exception: {e}\n{traceback.format_exc()}")
        return {'ok': False, 'error': str(e)}


# ============================================================
# DEMO DATA (giữ nguyên như bản JS)
# ============================================================

DEMO_LC79_PAYLOAD = {
    "success": True,
    "errorCode": "0",
    "timer": 0,
    "sessionKey": (
        "eyJuaWNrbmFtZSI6IkxDNzlfTWVtYmVyIiwiYXZhdGFyIjoiMCIsInZpblRvdGFsIjow"
        "LCJ4dVRvdGFsIjoxMjUwMDAsIndpblRvdGFsIjozODQwMCwidmlwcG9pbnQiOjI0NTAs"
        "InZpcHBvaW50U2F2ZSI6MjQ1MCwiY3JlYXRlVGltZSI6IjI0LTA2LTIwMjYiLCJpcEFk"
        "ZHJlc3MiOiIxMTYuOTkuMjQ5LjEwNyIsInBob25lTm8iOm51bGx9"
    ),
    "accessToken": "629f7b625650d7c0472be50a1c0260fa",
    "curLevel": 5,
    "levelRatio": [0, 10, 50, 100, 500, 1000, 5000, 15000, 50000],
}


# ============================================================
# APP STATE
# ============================================================

class AppState:
    def __init__(self):
        self.authenticated = False
        self.active_tab = 'account-game'
        self.auto_active = False
        self.account = None
        self.wss_bearer = ''
        self.logs = [
            {"label": "Tài Xỉu Chuẩn • Cược 1.000", "time": "Hôm nay", "delta": 4900},
            {"label": "Mini Poker Auto • Cược 1.000", "time": "Hôm nay", "delta": 5500},
            {"label": "Slot Nổ Hũ • Cược 2.000", "time": "Hôm nay", "delta": -2000},
        ]


STATE = AppState()


# ============================================================
# MAIN UI APP
# ============================================================

class App(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("Tool Lc79 Bet — Quản Lý & Auto")
        self.geometry("960x860")
        self.minsize(720, 640)
        self.configure(bg="#F8FAFC")

        self.login_dialog = None
        self._build_ui()
        LOGGER.info("UI built successfully.")
        self._show_login_dialog(clear_inputs=True)
        LOGGER.info("Login dialog opened on startup.")

    # --------------------------------------------------------
    # UI BUILD
    # --------------------------------------------------------
    def _build_ui(self):
        self._build_header()

        style = ttk.Style()
        try:
            style.theme_use('clam')
        except Exception:
            pass
        style.configure('TNotebook', background="#F8FAFC", borderwidth=0)
        style.configure('TNotebook.Tab',
                        padding=[16, 8],
                        font=("Segoe UI", 10, "bold"))

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=10)

        self.tab_account = tk.Frame(self.notebook, bg="#F8FAFC")
        self.tab_setup   = tk.Frame(self.notebook, bg="#F8FAFC")
        self.tab_stats   = tk.Frame(self.notebook, bg="#F8FAFC")
        self.tab_logs    = tk.Frame(self.notebook, bg="#F8FAFC")

        self.notebook.add(self.tab_account, text="  Account Game  ")
        self.notebook.add(self.tab_setup,   text="  Setup Auto  ")
        self.notebook.add(self.tab_stats,   text="  Lịch Sử Thống Kê  ")
        self.notebook.add(self.tab_logs,    text="  📋 Logs  ")

        self._build_account_tab()
        self._build_setup_tab()
        self._build_stats_tab()
        self._build_logs_tab()

    def _build_header(self):
        header = tk.Frame(self, bg="white", height=64)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        # Brand
        brand = tk.Frame(header, bg="white")
        brand.pack(side="left", padx=15)
        tk.Label(brand, text="⚡", font=("Segoe UI", 18),
                 bg="#EEF2FF", fg="#4F46E5", width=2).pack(side="left", padx=(0, 8))
        bcol = tk.Frame(brand, bg="white")
        bcol.pack(side="left")
        tk.Label(bcol, text="Tool Lc79 Bet",
                 font=("Segoe UI", 12, "bold"),
                 bg="white", fg="#0F172A").pack(anchor="w")
        tk.Label(bcol, text="LC79 Control Suite",
                 font=("Segoe UI", 8), bg="white", fg="#64748B").pack(anchor="w")

        # Right side pills
        self.header_status_pill = tk.Label(
            header, text="● Chưa kết nối",
            font=("Segoe UI", 9, "bold"),
            bg="#FEF3C7", fg="#B45309", padx=10, pady=4
        )
        self.header_status_pill.pack(side="right", padx=8, pady=12)

        self.header_user_pill = tk.Label(
            header, text="● —",
            font=("Segoe UI", 9, "bold"),
            bg="#F1F5F9", fg="#334155", padx=10, pady=4
        )  # hidden initially

        self.header_relogin_btn = tk.Button(
            header, text="↻ Đổi Acc",
            font=("Segoe UI", 9, "bold"),
            bg="white", fg="#334155",
            relief="flat", cursor="hand2",
            command=self.request_relogin,
            padx=10, pady=4
        )  # hidden initially

        self.header_vip_chip = tk.Label(
            header, text="VIP 0",
            font=("Segoe UI", 8, "bold"),
            bg="#FEF3C7", fg="#B45309", padx=8, pady=2
        )  # hidden initially

    # --------------------------------------------------------
    # ACCOUNT TAB
    # --------------------------------------------------------
    def _build_account_tab(self):
        parent = self.tab_account

        # --- Hero card ---
        hero = tk.Frame(parent, bg="white", relief="flat",
                        highlightbackground="#E2E8F0", highlightthickness=1)
        hero.pack(fill="x", padx=15, pady=15)

        top_row = tk.Frame(hero, bg="white")
        top_row.pack(fill="x", padx=15, pady=15)

        self.hero_avatar = tk.Label(
            top_row, text="L", font=("Segoe UI", 20, "bold"),
            bg="#EEF2FF", fg="#4F46E5", width=2, height=1
        )
        self.hero_avatar.pack(side="left", padx=(0, 12))

        info_col = tk.Frame(top_row, bg="white")
        info_col.pack(side="left", fill="x", expand=True)

        name_row = tk.Frame(info_col, bg="white")
        name_row.pack(anchor="w")
        self.hero_nickname = tk.Label(
            name_row, text="—",
            font=("Segoe UI", 15, "bold"),
            bg="white", fg="#0F172A"
        )
        self.hero_nickname.pack(side="left")
        self.hero_vip_badge = tk.Label(
            name_row, text="VIP 0",
            font=("Segoe UI", 9, "bold"),
            bg="#EEF2FF", fg="#4F46E5", padx=8, pady=1
        )
        self.hero_vip_badge.pack(side="left", padx=8)

        self.hero_username_line = tk.Label(
            info_col, text="Tài khoản LC79 đang hoạt động",
            font=("Segoe UI", 9), bg="white", fg="#64748B"
        )
        self.hero_username_line.pack(anchor="w", pady=(2, 0))

        tk.Button(top_row, text="↻ Cập nhật",
                  font=("Segoe UI", 9, "bold"),
                  bg="#F1F5F9", fg="#334155",
                  relief="flat", cursor="hand2",
                  command=self.refresh_account_data,
                  padx=10, pady=4).pack(side="right")

        # --- VIP progress card ---
        vip_card = tk.Frame(hero, bg="#F8FAFC",
                            highlightbackground="#E2E8F0", highlightthickness=1)
        vip_card.pack(fill="x", padx=15, pady=(0, 15))

        prog_top = tk.Frame(vip_card, bg="#F8FAFC")
        prog_top.pack(fill="x", padx=12, pady=(10, 5))
        tk.Label(prog_top, text="Tiến trình VIP Point",
                 font=("Segoe UI", 9, "bold"),
                 bg="#F8FAFC", fg="#334155").pack(side="left")
        self.vip_progress_percent = tk.Label(
            prog_top, text="0%",
            font=("Consolas", 10, "bold"),
            bg="#F8FAFC", fg="#4F46E5"
        )
        self.vip_progress_percent.pack(side="right")

        self.vip_progress_canvas = tk.Canvas(
            vip_card, height=14, bg="#F8FAFC",
            highlightthickness=0
        )
        self.vip_progress_canvas.pack(fill="x", padx=12, pady=5)
        # Track background + progress bar
        self._vip_track = self.vip_progress_canvas.create_rectangle(
            0, 0, 0, 14, fill="#E2E8F0", outline=""
        )
        self._vip_bar = self.vip_progress_canvas.create_rectangle(
            0, 0, 0, 14, fill="#4F46E5", outline=""
        )

        prog_bot = tk.Frame(vip_card, bg="#F8FAFC")
        prog_bot.pack(fill="x", padx=12, pady=(0, 10))
        self.vip_point_detail = tk.Label(
            prog_bot, text="0 / 0 VIP Point",
            font=("Consolas", 9, "bold"),
            bg="#F8FAFC", fg="#334155"
        )
        self.vip_point_detail.pack(side="left")
        self.vip_save_detail = tk.Label(
            prog_bot, text="Lưu: 0",
            font=("Consolas", 9), bg="#F8FAFC", fg="#64748B"
        )
        self.vip_save_detail.pack(side="right")

        # --- Metrics 4 cards ---
        grid = tk.Frame(parent, bg="#F8FAFC")
        grid.pack(fill="x", padx=15, pady=5)
        for i in range(2):
            grid.columnconfigure(i, weight=1)

        self.metric_xu   = self._make_metric_card(grid, 0, 0, "Số dư (xuTotal)", "0", "#0F172A")
        self.metric_win  = self._make_metric_card(grid, 0, 1, "Tổng thắng (winTotal)", "0", "#059669")
        self.metric_vip  = self._make_metric_card(grid, 1, 0, "VIP Point hiện tại", "0", "#4F46E5")
        self.metric_next = self._make_metric_card(grid, 1, 1, "Mốc VIP kế tiếp", "0", "#B45309")

        # --- Meta info card ---
        meta = tk.Frame(parent, bg="white", relief="flat",
                        highlightbackground="#E2E8F0", highlightthickness=1)
        meta.pack(fill="x", padx=15, pady=15)

        meta_row = tk.Frame(meta, bg="white")
        meta_row.pack(fill="x", padx=15, pady=12)
        for i in range(3):
            meta_row.columnconfigure(i, weight=1)

        self.meta_ip     = self._make_meta_item(meta_row, 0, "IP đăng nhập")
        self.meta_create = self._make_meta_item(meta_row, 1, "Ngày tạo")
        self.meta_phone  = self._make_meta_item(meta_row, 2, "Liên kết SĐT")

        # Access token row
        tok_row = tk.Frame(meta, bg="#F8FAFC",
                           highlightbackground="#E2E8F0", highlightthickness=1)
        tok_row.pack(fill="x", padx=15, pady=8)
        tk.Label(tok_row, text="Access Token:",
                 font=("Segoe UI", 9), bg="#F8FAFC", fg="#64748B").pack(side="left", padx=8)
        self.meta_token = tk.Label(tok_row, text="—",
                                   font=("Consolas", 10),
                                   bg="#F8FAFC", fg="#334155")
        self.meta_token.pack(side="left", padx=8, fill="x", expand=True, anchor="w")
        tk.Button(tok_row, text="Copy",
                  font=("Segoe UI", 9, "bold"),
                  bg="white", fg="#4F46E5",
                  relief="flat", cursor="hand2",
                  command=self.copy_token).pack(side="right", padx=4)

        # WSS Bearer section
        wss = tk.Frame(meta, bg="#EEF2FF",
                       highlightbackground="#C7D2FE", highlightthickness=1)
        wss.pack(fill="x", padx=15, pady=(5, 15))

        wss_top = tk.Frame(wss, bg="#EEF2FF")
        wss_top.pack(fill="x", padx=12, pady=(10, 5))

        tk.Label(wss_top, text="WSS Authentication Bearer",
                 font=("Segoe UI", 10, "bold"),
                 bg="#EEF2FF", fg="#0F172A").pack(side="left")
        self.wss_bearer_status = tk.Label(
            wss_top, text="Chưa lấy",
            font=("Segoe UI", 8, "bold"),
            bg="#E2E8F0", fg="#475569", padx=8, pady=1
        )
        self.wss_bearer_status.pack(side="left", padx=8)

        self.btn_fetch_wss = tk.Button(
            wss_top, text="🔑 Lấy Bearer",
            font=("Segoe UI", 9, "bold"),
            bg="#4F46E5", fg="white", relief="flat",
            cursor="hand2", padx=12, pady=3,
            command=self.fetch_wss_bearer
        )
        self.btn_fetch_wss.pack(side="right", padx=2)

        tk.Button(wss_top, text="Copy",
                  font=("Segoe UI", 9, "bold"),
                  bg="white", fg="#4F46E5",
                  relief="flat", cursor="hand2",
                  padx=12, pady=3,
                  command=self.copy_wss_bearer).pack(side="right", padx=2)

        self.wss_bearer_value = tk.Label(
            wss, text="Bearer —",
            font=("Consolas", 9), bg="white", fg="#1E293B",
            wraplength=800, justify="left", anchor="w",
            padx=10, pady=8
        )
        self.wss_bearer_value.pack(fill="x", padx=12, pady=8)

        self.wss_bearer_note = tk.Label(
            wss,
            text="Tự động gắn accessToken của tài khoản hiện tại và trích xuất chuỗi Bearer ...",
            font=("Segoe UI", 8), bg="#EEF2FF", fg="#64748B",
            wraplength=800, justify="left"
        )
        self.wss_bearer_note.pack(fill="x", padx=12, pady=(0, 10))

    def _make_metric_card(self, parent, row, col, label, value, color):
        card = tk.Frame(parent, bg="white", relief="flat",
                        highlightbackground="#E2E8F0", highlightthickness=1)
        card.grid(row=row, column=col, sticky="nsew", padx=5, pady=5)
        tk.Label(card, text=label.upper(),
                 font=("Segoe UI", 8, "bold"),
                 bg="white", fg="#94A3B8").pack(anchor="w", padx=12, pady=(10, 2))
        val = tk.Label(card, text=value,
                       font=("Consolas", 18, "bold"),
                       bg="white", fg=color)
        val.pack(anchor="w", padx=12, pady=(0, 10))
        return val

    def _make_meta_item(self, parent, col, label):
        f = tk.Frame(parent, bg="#F8FAFC",
                     highlightbackground="#E2E8F0", highlightthickness=1)
        f.grid(row=0, column=col, sticky="ew", padx=5)
        tk.Label(f, text=label,
                 font=("Segoe UI", 8), bg="#F8FAFC", fg="#94A3B8").pack(anchor="w", padx=8, pady=(6, 0))
        val = tk.Label(f, text="—",
                       font=("Consolas", 10, "bold"),
                       bg="#F8FAFC", fg="#1E293B")
        val.pack(anchor="w", padx=8, pady=(0, 6))
        return val

    # --------------------------------------------------------
    # SETUP TAB
    # --------------------------------------------------------
    def _build_setup_tab(self):
        parent = self.tab_setup

        card = tk.Frame(parent, bg="white", relief="flat",
                        highlightbackground="#E2E8F0", highlightthickness=1)
        card.pack(fill="x", padx=15, pady=15)

        top = tk.Frame(card, bg="white")
        top.pack(fill="x", padx=15, pady=12)
        tk.Label(top, text="Setup Auto",
                 font=("Segoe UI", 14, "bold"),
                 bg="white", fg="#0F172A").pack(side="left")
        self.auto_state_badge = tk.Label(
            top, text="Đang dừng",
            font=("Segoe UI", 9, "bold"),
            bg="#F1F5F9", fg="#475569", padx=10, pady=2
        )
        self.auto_state_badge.pack(side="right")

        form = tk.Frame(card, bg="white")
        form.pack(fill="x", padx=15, pady=10)
        for i in range(2):
            form.columnconfigure(i, weight=1)

        tk.Label(form, text="Chế độ Auto",
                 font=("Segoe UI", 9, "bold"),
                 bg="white", fg="#334155").grid(row=0, column=0, sticky="w", padx=5, pady=(5, 2))
        self.cfg_mode = ttk.Combobox(form, values=[
            "Tài Xỉu Chuẩn", "Mini Poker Auto", "Slot Nổ Hũ"
        ], font=("Segoe UI", 10))
        self.cfg_mode.set("Tài Xỉu Chuẩn")
        self.cfg_mode.grid(row=1, column=0, sticky="ew", padx=5, pady=5)

        tk.Label(form, text="Mức cược cơ bản",
                 font=("Segoe UI", 9, "bold"),
                 bg="white", fg="#334155").grid(row=0, column=1, sticky="w", padx=5, pady=(5, 2))
        self.cfg_bet = tk.Entry(form, font=("Consolas", 10))
        self.cfg_bet.insert(0, "1000")
        self.cfg_bet.grid(row=1, column=1, sticky="ew", padx=5, pady=5)

        tk.Label(form, text="Chốt lời mục tiêu (+)",
                 font=("Segoe UI", 9, "bold"),
                 bg="white", fg="#334155").grid(row=2, column=0, sticky="w", padx=5, pady=(10, 2))
        self.cfg_tp = tk.Entry(form, font=("Consolas", 10))
        self.cfg_tp.insert(0, "20000")
        self.cfg_tp.grid(row=3, column=0, sticky="ew", padx=5, pady=5)

        tk.Label(form, text="Cắt lỗ tối đa (-)",
                 font=("Segoe UI", 9, "bold"),
                 bg="white", fg="#334155").grid(row=2, column=1, sticky="w", padx=5, pady=(10, 2))
        self.cfg_sl = tk.Entry(form, font=("Consolas", 10))
        self.cfg_sl.insert(0, "10000")
        self.cfg_sl.grid(row=3, column=1, sticky="ew", padx=5, pady=5)

        bot = tk.Frame(card, bg="white")
        bot.pack(fill="x", padx=15, pady=12)
        self.cfg_status_text = tk.Label(
            bot, text="Chưa khởi chạy phiên Auto.",
            font=("Segoe UI", 9), bg="white", fg="#64748B"
        )
        self.cfg_status_text.pack(side="left")

        self.btn_toggle_auto = tk.Button(
            bot, text="Bắt đầu Auto",
            font=("Segoe UI", 10, "bold"),
            bg="#4F46E5", fg="white", relief="flat",
            cursor="hand2", padx=15, pady=6,
            command=self.toggle_auto_session
        )
        self.btn_toggle_auto.pack(side="right", padx=5)

        tk.Button(bot, text="Lưu cấu hình",
                  font=("Segoe UI", 10, "bold"),
                  bg="#F1F5F9", fg="#334155", relief="flat",
                  cursor="hand2", padx=15, pady=6,
                  command=self.save_auto_settings).pack(side="right", padx=5)

    # --------------------------------------------------------
    # STATS TAB
    # --------------------------------------------------------
    def _build_stats_tab(self):
        parent = self.tab_stats

        stats_row = tk.Frame(parent, bg="#F8FAFC")
        stats_row.pack(fill="x", padx=15, pady=15)
        for i in range(2):
            stats_row.columnconfigure(i, weight=1)

        c1 = tk.Frame(stats_row, bg="white", relief="flat",
                      highlightbackground="#E2E8F0", highlightthickness=1)
        c1.grid(row=0, column=0, sticky="nsew", padx=5)
        tk.Label(c1, text="SỐ PHIÊN GHI NHẬN",
                 font=("Segoe UI", 8, "bold"),
                 bg="white", fg="#94A3B8").pack(anchor="w", padx=12, pady=(10, 2))
        self.stats_session_count = tk.Label(
            c1, text="03",
            font=("Consolas", 20, "bold"),
            bg="white", fg="#0F172A"
        )
        self.stats_session_count.pack(anchor="w", padx=12, pady=(0, 10))

        c2 = tk.Frame(stats_row, bg="white", relief="flat",
                      highlightbackground="#E2E8F0", highlightthickness=1)
        c2.grid(row=0, column=1, sticky="nsew", padx=5)
        tk.Label(c2, text="BIẾN ĐỘNG RÒNG",
                 font=("Segoe UI", 8, "bold"),
                 bg="white", fg="#94A3B8").pack(anchor="w", padx=12, pady=(10, 2))
        self.stats_net_delta = tk.Label(
            c2, text="+8.400",
            font=("Consolas", 20, "bold"),
            bg="white", fg="#059669"
        )
        self.stats_net_delta.pack(anchor="w", padx=12, pady=(0, 10))

        self.stats_history_frame = tk.Frame(
            parent, bg="white", relief="flat",
            highlightbackground="#E2E8F0", highlightthickness=1
        )
        self.stats_history_frame.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        tk.Label(self.stats_history_frame, text="Lịch sử phiên",
                 font=("Segoe UI", 10, "bold"),
                 bg="white", fg="#0F172A").pack(anchor="w", padx=15, pady=10)

        self.stats_list_inner = tk.Frame(self.stats_history_frame, bg="white")
        self.stats_list_inner.pack(fill="both", expand=True, padx=15, pady=(0, 10))

        self.render_stats_view()

    # --------------------------------------------------------
    # LOGS TAB
    # --------------------------------------------------------
    def _build_logs_tab(self):
        parent = self.tab_logs
        tk.Label(parent, text="Nhật ký hoạt động đầy đủ (không cắt bớt)",
                 font=("Segoe UI", 11, "bold"),
                 bg="#F8FAFC", fg="#0F172A").pack(anchor="w", padx=15, pady=(15, 5))

        self.log_text = scrolledtext.ScrolledText(
            parent, font=("Consolas", 9),
            bg="#0F172A", fg="#E2E8F0",
            insertbackground="white", wrap="word"
        )
        self.log_text.pack(fill="both", expand=True, padx=15, pady=(5, 5))

        LOGGER.text_widget = self.log_text
        # Replay previous logs
        for line in LOGGER.logs:
            self.log_text.insert("end", line + "\n")
        self.log_text.see("end")

        btn_row = tk.Frame(parent, bg="#F8FAFC")
        btn_row.pack(fill="x", padx=15, pady=(0, 10))
        tk.Button(btn_row, text="Clear logs",
                  font=("Segoe UI", 9, "bold"),
                  bg="#F1F5F9", fg="#334155",
                  relief="flat", cursor="hand2",
                  command=self.clear_logs).pack(side="right")

    def clear_logs(self):
        self.log_text.delete("1.0", "end")
        LOGGER.logs.clear()
        LOGGER.info("Logs cleared.")

    # --------------------------------------------------------
    # LOGIN DIALOG
    # --------------------------------------------------------
    def _show_login_dialog(self, clear_inputs=False):
        if self.login_dialog is not None:
            try:
                self.login_dialog.destroy()
            except Exception:
                pass

        dlg = tk.Toplevel(self)
        dlg.title("Đăng nhập hệ thống — Tool Lc79 Bet")
        dlg.geometry("440x560")
        dlg.configure(bg="white")
        dlg.resizable(False, False)
        dlg.transient(self)
        dlg.grab_set()
        dlg.protocol("WM_DELETE_WINDOW", lambda: None)  # Không cho đóng

        # Icon
        icon_canvas = tk.Canvas(dlg, width=90, height=90,
                                bg="white", highlightthickness=0)
        icon_canvas.pack(pady=(22, 5))
        icon_canvas.create_oval(5, 5, 85, 85, fill="#EEF2FF",
                                outline="#C7D2FE", width=3)
        icon_canvas.create_text(45, 45, text="🔒",
                                font=("Segoe UI", 28))

        tk.Label(dlg, text="ĐĂNG NHẬP HỆ THỐNG",
                 font=("Segoe UI", 15, "bold"),
                 bg="white", fg="#0F172A").pack(pady=(5, 2))
        tk.Label(dlg,
                 text="Nhập tài khoản và mật khẩu LC79.\n"
                      "Mật khẩu được tự động mã hóa MD5 trước khi gửi.",
                 font=("Segoe UI", 9), bg="white", fg="#64748B",
                 justify="center").pack(pady=(0, 15))

        # Alert holder
        alert_holder = tk.Frame(dlg, bg="white")
        alert_holder.pack(fill="x", padx=30, pady=(0, 10))
        self.login_alert_label = tk.Label(
            alert_holder, text="",
            font=("Segoe UI", 9),
            bg="white", wraplength=370, justify="left"
        )
        self.login_alert_label.pack(fill="x")

        # Username
        tk.Label(dlg, text="Tên tài khoản",
                 font=("Segoe UI", 9, "bold"),
                 bg="white", fg="#334155").pack(anchor="w", padx=30)
        self.login_user_entry = tk.Entry(dlg, font=("Segoe UI", 11))
        self.login_user_entry.pack(fill="x", padx=30, pady=(2, 10))
        self.login_user_entry.insert(0, "")

        # Password
        tk.Label(dlg, text="Mật khẩu",
                 font=("Segoe UI", 9, "bold"),
                 bg="white", fg="#334155").pack(anchor="w", padx=30)
        self.login_pass_entry = tk.Entry(dlg, font=("Segoe UI", 11), show="•")
        self.login_pass_entry.pack(fill="x", padx=30, pady=(2, 5))
        self.login_pass_entry.bind("<KeyRelease>",
                                   lambda e: self._update_md5_preview())

        # MD5 preview
        md5_row = tk.Frame(dlg, bg="#F8FAFC",
                           highlightbackground="#E2E8F0", highlightthickness=1)
        md5_row.pack(fill="x", padx=30, pady=(0, 12))
        tk.Label(md5_row, text="MD5:",
                 font=("Segoe UI", 9, "bold"),
                 bg="#F8FAFC", fg="#94A3B8").pack(side="left", padx=6, pady=5)
        self.login_md5_preview = tk.Label(
            md5_row, text="chưa nhập mật khẩu",
            font=("Consolas", 9),
            bg="#F8FAFC", fg="#475569"
        )
        self.login_md5_preview.pack(side="left", padx=6, pady=5,
                                    fill="x", expand=True)

        # Buttons
        self.login_submit_btn = tk.Button(
            dlg, text="Đăng nhập",
            font=("Segoe UI", 11, "bold"),
            bg="#4F46E5", fg="white", relief="flat",
            cursor="hand2", pady=9,
            command=self._handle_login_submit
        )
        self.login_submit_btn.pack(fill="x", padx=30, pady=(0, 8))

        tk.Button(dlg, text="Xem thử dữ liệu mẫu (Demo)",
                  font=("Segoe UI", 9, "bold"),
                  bg="#F1F5F9", fg="#475569",
                  relief="flat", cursor="hand2", pady=7,
                  command=self._use_sample_session
                  ).pack(fill="x", padx=30, pady=(0, 20))

        self.login_dialog = dlg
        self.login_pass_entry.focus_set()
        LOGGER.info("Login dialog ready.")
        LOGGER.info("Vui lòng nhập tài khoản/mật khẩu hoặc bấm 'Xem thử Demo'.")

        if clear_inputs:
            self.login_user_entry.delete(0, "end")
            self.login_pass_entry.delete(0, "end")
            self._update_md5_preview()

    def _update_md5_preview(self):
        pw = self.login_pass_entry.get()
        hashed = to_lower_md5(pw)
        self.login_md5_preview.config(
            text=hashed if hashed else "chưa nhập mật khẩu"
        )

    def _show_login_alert(self, kind: str, msg: str):
        if kind == 'error':
            self.login_alert_label.config(text=f"❌ {msg}",
                                          bg="#FEF2F2", fg="#B91C1C")
        elif kind == 'success':
            self.login_alert_label.config(text=f"✅ {msg}",
                                          bg="#ECFDF5", fg="#047857")
        else:
            self.login_alert_label.config(text=msg,
                                          bg="#F8FAFC", fg="#475569")

    def _handle_login_submit(self):
        username = self.login_user_entry.get().strip()
        raw_password = self.login_pass_entry.get()

        LOGGER.info(f"=== Login submit: username='{username}' | "
                    f"password_len={len(raw_password)} ===")

        if not username:
            LOGGER.warn("Empty username — abort.")
            self._show_login_alert('error', 'Vui lòng nhập tên tài khoản.')
            self.login_user_entry.focus_set()
            return
        if not raw_password.strip():
            LOGGER.warn("Empty password — abort.")
            self._show_login_alert('error', 'Vui lòng nhập mật khẩu.')
            self.login_pass_entry.focus_set()
            return

        md5_pass = to_lower_md5(raw_password)
        LOGGER.info(f"MD5 password computed: {md5_pass}")
        self._update_md5_preview()

        self.login_submit_btn.config(text="Đang xác thực...", state="disabled")

        def worker():
            result = api_login(username, md5_pass)
            self.after(0, lambda: self._on_login_result(username, result))

        threading.Thread(target=worker, daemon=True).start()

    def _on_login_result(self, username: str, result: dict):
        self.login_submit_btn.config(text="Đăng nhập", state="normal")
        LOGGER.info(f"Login result: ok={result.get('ok')} | "
                    f"error={result.get('error', '')} | "
                    f"status={result.get('status', '')}")

        if result.get('ok'):
            data = result.get('data') or {}
            LOGGER.info(f"Response keys: {list(data.keys()) if isinstance(data, dict) else type(data).__name__}")
            try:
                LOGGER.debug(f"Response JSON: "
                             f"{json.dumps(data, ensure_ascii=False)[:1500]}")
            except Exception:
                LOGGER.debug(f"Response raw: {result.get('raw', '')[:1500]}")

            if isinstance(data, dict) and data.get('success') and \
                    str(data.get('errorCode', '0')) == '0':
                acc = build_account_summary(username, data)
                LOGGER.success(
                    f"LOGIN SUCCESS | nickname={acc['nickname']} | "
                    f"xuTotal={acc['xuTotal']} | winTotal={acc['winTotal']} | "
                    f"vippoint={acc['vippoint']} | VIP={acc['curLevel']} | "
                    f"nextLevel={acc['nextLevelThreshold']}"
                )
                self._complete_session(acc, f"Đăng nhập thành công ({acc['nickname']})")
            else:
                err_code = (data.get('errorCode', 'unknown')
                            if isinstance(data, dict) else 'unknown')
                LOGGER.warn(f"LOGIN FAILED | errorCode={err_code}")
                self._show_login_alert(
                    'error',
                    f'Đăng nhập không thành công (mã lỗi: {err_code}).'
                )
        else:
            LOGGER.error(f"Login request failed: {result.get('error')}")
            self._show_login_alert(
                'error',
                'Không thể kết nối trực tiếp tới máy chủ API. '
                'Bạn có thể bấm "Xem thử dữ liệu mẫu (Demo)".'
            )

    def _complete_session(self, acc: dict, message: str):
        STATE.authenticated = True
        STATE.account = acc
        LOGGER.info(f"Session authenticated: user={acc['username']}, "
                    f"nickname={acc['nickname']}")
        self._render_account_metrics(acc)
        self._show_login_alert('success', message)

        def close_later():
            try:
                self.login_dialog.grab_release()
                self.login_dialog.destroy()
            except Exception as e:
                LOGGER.warn(f"Close login dialog fail: {e}")
            self.login_dialog = None
            if acc.get('accessToken') and acc['accessToken'] != '—':
                LOGGER.info("Auto-fetching WSS bearer after login...")
                self.fetch_wss_bearer()

        self.after(550, close_later)

    def _use_sample_session(self):
        typed_user = self.login_user_entry.get().strip() or 'LC79_Demo'
        LOGGER.info(f"Using demo session | user='{typed_user}'")
        acc = build_account_summary(typed_user, DEMO_LC79_PAYLOAD)
        try:
            LOGGER.debug(
                "Demo account: " +
                json.dumps({k: v for k, v in acc.items() if k != 'levelRatio'},
                           ensure_ascii=False)
            )
        except Exception:
            pass
        self._complete_session(acc, 'Đã tải dữ liệu xem thử.')

    def _render_account_metrics(self, acc: dict):
        LOGGER.info("Rendering account metrics...")
        initial = (acc.get('nickname') or 'L').strip().upper()[:1] or 'L'
        self.hero_avatar.config(text=initial)
        self.hero_nickname.config(text=acc['nickname'])
        self.hero_vip_badge.config(text=f"VIP {acc['curLevel']}")
        self.hero_username_line.config(text=f"Tài khoản: {acc['username']}")

        self.metric_xu.config(text=fmt_num(acc['xuTotal']))
        self.metric_win.config(text=fmt_num(acc['winTotal']))
        self.metric_vip.config(text=fmt_num(acc['vippoint']))
        self.metric_next.config(text=fmt_num(acc['nextLevelThreshold']))

        target = max(1, acc['nextLevelThreshold'])
        pct = min(100, max(0, round((acc['vippoint'] / target) * 1000) / 10))
        self.vip_progress_percent.config(text=f"{pct}%")
        self.vip_point_detail.config(
            text=f"{fmt_num(acc['vippoint'])} / "
                 f"{fmt_num(acc['nextLevelThreshold'])} VIP Point"
        )
        self.vip_save_detail.config(text=f"Lưu: {fmt_num(acc['vippointSave'])}")

        # Update progress bar
        self.vip_progress_canvas.update_idletasks()
        w = self.vip_progress_canvas.winfo_width()
        if w < 2:
            w = 400
        self.vip_progress_canvas.coords(self._vip_track, 0, 0, w, 14)
        self.vip_progress_canvas.coords(self._vip_bar, 0, 0, int(w * pct / 100), 14)

        self.meta_ip.config(text=acc['ipAddress'])
        self.meta_create.config(text=acc['createTime'])
        self.meta_phone.config(text=acc['phoneNo'])

        tok = str(acc.get('accessToken', ''))
        masked = (f"{tok[:6]}••••••••••••{tok[-4:]}"
                  if len(tok) > 10 else (tok or '—'))
        self.meta_token.config(text=masked)

        if not STATE.wss_bearer or tok not in STATE.wss_bearer:
            self._reset_wss_bearer_display()

        # Header update
        self.header_user_pill.config(text=f"● {acc['nickname']}")
        if not self.header_user_pill.winfo_ismapped():
            self.header_user_pill.pack(side="right", padx=8, pady=12, before=self.header_status_pill)
        self.header_vip_chip.config(text=f"VIP {acc['curLevel']}")
        if not self.header_vip_chip.winfo_ismapped():
            self.header_vip_chip.pack(side="right", padx=4, pady=12, before=self.header_status_pill)
        self.header_status_pill.config(text="● Đã kết nối",
                                       bg="#ECFDF5", fg="#047857")
        if not self.header_relogin_btn.winfo_ismapped():
            self.header_relogin_btn.pack(side="right", padx=4, pady=12,
                                         before=self.header_user_pill)
        LOGGER.info("Account metrics rendered OK.")

    def _reset_wss_bearer_display(self):
        STATE.wss_bearer = ''
        self.wss_bearer_value.config(text="Bearer —")
        self.wss_bearer_status.config(text="Chưa lấy",
                                       bg="#E2E8F0", fg="#475569")
        self.wss_bearer_note.config(
            text="Tự động gắn accessToken của tài khoản hiện tại và trích xuất chuỗi Bearer ...."
        )

    # --------------------------------------------------------
    # WSS BEARER
    # --------------------------------------------------------
    def fetch_wss_bearer(self):
        if (not STATE.account or
                not STATE.account.get('accessToken') or
                STATE.account['accessToken'] == '—'):
            LOGGER.warn("fetch_wss_bearer: no access token available")
            self._show_login_alert('error',
                                   'Chưa có access token. Vui lòng đăng nhập lại.')
            return

        acc = STATE.account
        self.btn_fetch_wss.config(text="Đang lấy...", state="disabled")
        LOGGER.info("fetch_wss_bearer: calling API...")

        def worker():
            result = api_fetch_wss_bearer(acc['accessToken'])
            self.after(0, lambda: self._on_wss_result(result, acc))

        threading.Thread(target=worker, daemon=True).start()

    def _on_wss_result(self, result: dict, acc: dict):
        self.btn_fetch_wss.config(text="🔑 Lấy Bearer", state="normal")

        if result.get('ok'):
            data = result.get('data')
            raw = result.get('raw', '')
            header_auth = result.get('header_auth', '')
            combined = f"{header_auth} {raw}"
            bearer_value, is_fallback = extract_bearer_from_payload(data, combined, acc)
            LOGGER.info(f"WSS bearer extracted | is_fallback={is_fallback} | "
                        f"length={len(bearer_value)}")
            LOGGER.debug(f"Bearer preview: {bearer_value[:120]}...")
            self._set_wss_bearer_display(
                bearer_value,
                'Bearer (Fallback)' if is_fallback else 'Bearer Ready',
                is_fallback
            )
        else:
            LOGGER.warn(f"WSS API failed: {result.get('error')} — using fallback JWT")
            fallback = f"Bearer {build_fallback_jwt(acc)}"
            self._set_wss_bearer_display(fallback, 'Bearer (Fallback)', True)

    def _set_wss_bearer_display(self, bearer_value: str,
                                status_text: str, is_fallback: bool):
        STATE.wss_bearer = bearer_value
        self.wss_bearer_value.config(text=bearer_value)
        if is_fallback:
            self.wss_bearer_status.config(text=status_text,
                                           bg="#FEF3C7", fg="#B45309")
            self.wss_bearer_note.config(
                text="Endpoint WSS bị chặn CORS/mạng trực tiếp trên trình duyệt; "
                     "đã tạo chuỗi Bearer dự phòng gắn accessToken."
            )
        else:
            self.wss_bearer_status.config(text=status_text,
                                           bg="#ECFDF5", fg="#047857")
            self.wss_bearer_note.config(
                text="Đã nhận chuỗi Authentication Bearer thành công cho kết nối WSS."
            )

    def copy_wss_bearer(self):
        if not STATE.wss_bearer or STATE.wss_bearer == "Bearer —":
            LOGGER.warn("copy_wss_bearer: nothing to copy")
            return
        self.clipboard_clear()
        self.clipboard_append(STATE.wss_bearer)
        LOGGER.info(f"Copied WSS bearer (len={len(STATE.wss_bearer)}) to clipboard.")

    def copy_token(self):
        if not STATE.account:
            return
        tok = STATE.account.get('accessToken', '')
        if not tok or tok == '—':
            LOGGER.warn("copy_token: no token")
            return
        self.clipboard_clear()
        self.clipboard_append(str(tok))
        LOGGER.info(f"Copied accessToken (len={len(str(tok))}) to clipboard.")

    def request_relogin(self):
        LOGGER.info("User requested re-login.")
        STATE.authenticated = False
        try:
            self.header_user_pill.pack_forget()
            self.header_vip_chip.pack_forget()
            self.header_relogin_btn.pack_forget()
        except Exception:
            pass
        self.header_status_pill.config(text="● Chưa kết nối",
                                       bg="#FEF3C7", fg="#B45309")
        self._show_login_dialog(clear_inputs=True)

    def refresh_account_data(self):
        LOGGER.info("Refreshing account data (user action).")
        if STATE.account:
            self._render_account_metrics(STATE.account)
            LOGGER.info("Account data re-rendered.")
        else:
            LOGGER.warn("No account loaded — showing login dialog.")
            self._show_login_dialog(clear_inputs=False)

    # --------------------------------------------------------
    # SETUP AUTO
    # --------------------------------------------------------
    def save_auto_settings(self):
        try:
            mode = self.cfg_mode.get() or "Tài Xỉu Chuẩn"
            bet = int(self.cfg_bet.get() or 1000)
            tp = int(self.cfg_tp.get() or 20000)
            sl = int(self.cfg_sl.get() or 10000)
        except ValueError as e:
            LOGGER.error(f"Invalid config value: {e}")
            self.cfg_status_text.config(text="Giá trị không hợp lệ.",
                                         fg="#B91C1C")
            return

        LOGGER.info(f"SAVE CONFIG | mode={mode} | bet={bet} | tp={tp} | sl={sl}")
        self.cfg_status_text.config(
            text=f"Đã lưu: {mode} • Cược {fmt_num(bet)} "
                 f"(+{fmt_num(tp)} / -{fmt_num(sl)})",
            fg="#059669"
        )

    def toggle_auto_session(self):
        STATE.auto_active = not STATE.auto_active
        try:
            mode = self.cfg_mode.get() or "Tài Xỉu Chuẩn"
            bet = max(100, int(self.cfg_bet.get() or 1000))
        except ValueError:
            mode = "Tài Xỉu Chuẩn"
            bet = 1000

        if STATE.auto_active:
            LOGGER.success(f"AUTO STARTED | mode={mode} | bet={bet}")
            self.auto_state_badge.config(text="Đang chạy",
                                           bg="#ECFDF5", fg="#047857")
            self.btn_toggle_auto.config(text="Dừng Auto", bg="#E11D48")
            self.cfg_status_text.config(
                text=f"Đang chạy {mode} ({fmt_num(bet)}).", fg="#4F46E5"
            )

            delta = bet if random.random() >= 0.45 else -bet
            STATE.logs.insert(0, {
                "label": f"{mode} • Cược {fmt_num(bet)}",
                "time": "Vừa xong",
                "delta": delta,
            })
            LOGGER.info(f"New session logged | delta={delta} | "
                        f"total_sessions={len(STATE.logs)}")
            self.render_stats_view()
        else:
            LOGGER.info("AUTO STOPPED")
            self.auto_state_badge.config(text="Đang dừng",
                                           bg="#F1F5F9", fg="#475569")
            self.btn_toggle_auto.config(text="Bắt đầu Auto", bg="#4F46E5")
            self.cfg_status_text.config(text="Đã dừng phiên Auto.",
                                         fg="#64748B")

    # --------------------------------------------------------
    # STATS
    # --------------------------------------------------------
    def render_stats_view(self):
        total_delta = sum(item['delta'] for item in STATE.logs)
        self.stats_session_count.config(text=str(len(STATE.logs)).zfill(2))
        sign = '+' if total_delta >= 0 else ''
        self.stats_net_delta.config(
            text=f"{sign}{fmt_num(total_delta)}",
            fg="#059669" if total_delta >= 0 else "#E11D48"
        )

        for w in self.stats_list_inner.winfo_children():
            w.destroy()

        for row in STATE.logs:
            item_frame = tk.Frame(self.stats_list_inner, bg="white")
            item_frame.pack(fill="x", pady=4)

            left = tk.Frame(item_frame, bg="white")
            left.pack(side="left", fill="x", expand=True)

            tk.Label(left, text=row['label'],
                     font=("Segoe UI", 10, "bold"),
                     bg="white", fg="#1E293B").pack(anchor="w")
            tk.Label(left, text=row['time'],
                     font=("Segoe UI", 8),
                     bg="white", fg="#94A3B8").pack(anchor="w")

            positive = row['delta'] >= 0
            tk.Label(
                item_frame,
                text=f"{'+' if positive else ''}{fmt_num(row['delta'])}",
                font=("Consolas", 10, "bold"),
                bg="#ECFDF5" if positive else "#FEF2F2",
                fg="#047857" if positive else "#B91C1C",
                padx=10, pady=3
            ).pack(side="right")


# ============================================================
# MAIN ENTRY
# ============================================================

def main():
    LOGGER.info("==============================================")
    LOGGER.info("  Tool Lc79 Bet — Python Edition")
    LOGGER.info(f"  Python: {sys.version.split()[0]}")
    LOGGER.info(f"  Platform: {sys.platform}")
    LOGGER.info("==============================================")

    try:
        app = App()
        LOGGER.info("Mainloop starting...")
        app.mainloop()
    except Exception as e:
        LOGGER.error(f"FATAL: {e}\n{traceback.format_exc()}")
        raise

    LOGGER.info("==============================================")
    LOGGER.info("  Tool Lc79 Bet — Application closed")
    LOGGER.info(f"  Total log lines: {len(LOGGER.logs)}")
    LOGGER.info("==============================================")


if __name__ == "__main__":
    main()
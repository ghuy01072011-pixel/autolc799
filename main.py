import base64
import hashlib
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk


DEFAULT_LOGIN_ENDPOINT = "https://apifo88daigia.tele68.com/api"
DEFAULT_WSS_TOKEN_ENDPOINT = "https://athirdparty.tele68.com/v1/saba/game-config"
DEFAULT_USER_AGENT = "Brothers/0 CFNetwork/3896.100.1.2.1 Darwin/27.0.0"


def to_md5(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    if len(raw) == 32 and all(c in "0123456789abcdefABCDEF" for c in raw):
        return raw.lower()
    return hashlib.md5(raw.encode("utf-8")).hexdigest()


def decode_base64_json(b64_str: str):
    if not b64_str:
        return None
    cleaned = b64_str.strip()
    padding = "=" * ((4 - len(cleaned) % 4) % 4)
    decoded_bytes = base64.urlsafe_b64decode(cleaned + padding)
    return json.loads(decoded_bytes.decode("utf-8", errors="replace"))


def decode_jwt_payload(bearer_or_token: str):
    token = (bearer_or_token or "").strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) < 2:
        return None
    return decode_base64_json(parts[1])


def format_timestamp_vn(ts) -> str:
    if not isinstance(ts, (int, float)):
        return "-"
    try:
        local_tm = time.localtime(ts)
        return time.strftime("%d/%m/%Y %H:%M:%S", local_tm)
    except Exception:
        return str(ts)


class LC79ToolApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("LC79 TOOL • Python Console")
        self.geometry("430x690")
        self.minsize(400, 620)
        self.resizable(True, True)

        # Color Palette - Crisp Slate & Emerald/Indigo Studio Theme
        self.colors = {
            "bg": "#0b1120",
            "card": "#111827",
            "card_alt": "#162033",
            "border": "#24324a",
            "text": "#f1f5f9",
            "muted": "#94a3b8",
            "accent": "#3b82f6",
            "accent_hover": "#2563eb",
            "success": "#10b981",
            "warning": "#f59e0b",
            "danger": "#ef4444",
            "input_bg": "#090e1a",
        }

        self.configure(bg=self.colors["bg"])

        # State variables (no prefilled credentials/tokens)
        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.md5_var = tk.StringVar(value="-")
        self.show_pw_var = tk.BooleanVar(value=False)

        self.login_url_var = tk.StringVar(value=DEFAULT_LOGIN_ENDPOINT)
        self.cp_var = tk.StringVar(value="R")
        self.cl_var = tk.StringVar(value="R")
        self.pf_var = tk.StringVar(value="ios")
        self.at_var = tk.StringVar(value="")

        self.access_token_var = tk.StringVar(value="-")
        self.nickname_var = tk.StringVar(value="-")
        self.balance_var = tk.StringVar(value="-")
        self.level_var = tk.StringVar(value="-")

        self.wss_url_var = tk.StringVar(value=DEFAULT_WSS_TOKEN_ENDPOINT)
        self.bearer_var = tk.StringVar()
        self.ua_var = tk.StringVar(value=DEFAULT_USER_AGENT)
        self.status_var = tk.StringVar(value="Sẵn sàng")

        self._setup_styles()
        self._build_ui()

        self.password_var.trace_add("write", lambda *_: self._refresh_md5())
        self.access_token_var.trace_add("write", lambda *_: self._refresh_wss_preview())
        self.bearer_var.trace_add("write", lambda *_: self._refresh_jwt_info())
        self.wss_url_var.trace_add("write", lambda *_: self._refresh_wss_preview())

    def _setup_styles(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            "Dark.TNotebook",
            background=self.colors["bg"],
            borderwidth=0,
            tabmargins=[0, 0, 0, 0],
        )
        style.configure(
            "Dark.TNotebook.Tab",
            background=self.colors["card"],
            foreground=self.colors["muted"],
            padding=[14, 8],
            font=("Segoe UI", 9, "bold"),
            borderwidth=0,
        )
        style.map(
            "Dark.TNotebook.Tab",
            background=[("selected", self.colors["card_alt"])],
            foreground=[("selected", self.colors["text"])],
        )

    def _build_ui(self):
        # Top Header Bar
        header = tk.Frame(self, bg=self.colors["card"], padx=14, pady=12)
        header.pack(fill="x")

        title_row = tk.Frame(header, bg=self.colors["card"])
        title_row.pack(fill="x")

        tk.Label(
            title_row,
            text="LC79 AUTO TOOL",
            bg=self.colors["card"],
            fg=self.colors["text"],
            font=("Segoe UI", 13, "bold"),
        ).pack(side="left")

        self.status_badge = tk.Label(
            title_row,
            textvariable=self.status_var,
            bg="#172554",
            fg="#93c5fd",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=2,
        )
        self.status_badge.pack(side="right")

        tk.Label(
            header,
            text="Đăng nhập MD5 • Giải mã Session • Lấy Token WSS",
            bg=self.colors["card"],
            fg=self.colors["muted"],
            font=("Segoe UI", 8),
        ).pack(anchor="w", pady=(2, 0))

        tk.Frame(self, bg=self.colors["border"], height=1).pack(fill="x")

        # Tabs
        self.notebook = ttk.Notebook(self, style="Dark.TNotebook")
        self.notebook.pack(fill="both", expand=True, padx=10, pady=10)

        self.tab_login = tk.Frame(self.notebook, bg=self.colors["bg"])
        self.tab_wss = tk.Frame(self.notebook, bg=self.colors["bg"])

        self.notebook.add(self.tab_login, text="1. Đăng nhập & MD5")
        self.notebook.add(self.tab_wss, text="2. Get Token WSS")

        self._build_login_tab()
        self._build_wss_tab()

    def _make_card(self, parent, title: str):
        outer = tk.Frame(
            parent,
            bg=self.colors["card"],
            highlightbackground=self.colors["border"],
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        outer.pack(fill="x", pady=(0, 8))
        tk.Label(
            outer,
            text=title.upper(),
            bg=self.colors["card"],
            fg=self.colors["muted"],
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(0, 6))
        return outer

    def _make_entry(self, parent, var: tk.StringVar, show: str = ""):
        entry = tk.Entry(
            parent,
            textvariable=var,
            show=show,
            bg=self.colors["input_bg"],
            fg=self.colors["text"],
            insertbackground=self.colors["text"],
            relief="flat",
            font=("Consolas", 10),
            highlightbackground=self.colors["border"],
            highlightcolor=self.colors["accent"],
            highlightthickness=1,
        )
        entry.pack(fill="x", ipady=6)
        return entry

    def _make_button(self, parent, text: str, command, bg: str, fg: str = "#ffffff"):
        btn = tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground=bg,
            activeforeground=fg,
            relief="flat",
            bd=0,
            cursor="hand2",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=7,
        )
        return btn

    def _build_login_tab(self):
        # Credentials Card
        cred_card = self._make_card(self.tab_login, "Thông tin đăng nhập")

        tk.Label(
            cred_card,
            text="Tài khoản (un)",
            bg=self.colors["card"],
            fg=self.colors["text"],
            font=("Segoe UI", 9),
        ).pack(anchor="w")
        self._make_entry(cred_card, self.username_var)

        pw_header = tk.Frame(cred_card, bg=self.colors["card"])
        pw_header.pack(fill="x", pady=(8, 0))
        tk.Label(
            pw_header,
            text="Mật khẩu / Mã MD5 (pw)",
            bg=self.colors["card"],
            fg=self.colors["text"],
            font=("Segoe UI", 9),
        ).pack(side="left")

        tk.Checkbutton(
            pw_header,
            text="Hiện",
            variable=self.show_pw_var,
            command=self._toggle_pw,
            bg=self.colors["card"],
            fg=self.colors["muted"],
            activebackground=self.colors["card"],
            activeforeground=self.colors["text"],
            selectcolor=self.colors["input_bg"],
            font=("Segoe UI", 8),
            bd=0,
            highlightthickness=0,
        ).pack(side="right")

        self.pw_entry = self._make_entry(cred_card, self.password_var, show="*")

        # MD5 Hash Display Bar
        md5_bar = tk.Frame(
            cred_card,
            bg=self.colors["card_alt"],
            padx=8,
            pady=6,
        )
        md5_bar.pack(fill="x", pady=(8, 0))

        tk.Label(
            md5_bar,
            text="MD5:",
            bg=self.colors["card_alt"],
            fg=self.colors["muted"],
            font=("Consolas", 8, "bold"),
        ).pack(side="left")

        tk.Label(
            md5_bar,
            textvariable=self.md5_var,
            bg=self.colors["card_alt"],
            fg="#6ee7b7",
            font=("Consolas", 8),
        ).pack(side="left", padx=(6, 0))

        tk.Button(
            md5_bar,
            text="Copy",
            command=lambda: self._copy_text(self.md5_var.get()),
            bg=self.colors["border"],
            fg=self.colors["text"],
            relief="flat",
            bd=0,
            cursor="hand2",
            font=("Segoe UI", 8, "bold"),
            padx=6,
            pady=1,
        ).pack(side="right")

        # API Query Params Row
        params_row = tk.Frame(cred_card, bg=self.colors["card"])
        params_row.pack(fill="x", pady=(8, 0))

        for idx, (lbl, var) in enumerate([
            ("cp", self.cp_var),
            ("cl", self.cl_var),
            ("pf", self.pf_var),
            ("at", self.at_var),
        ]):
            col = tk.Frame(params_row, bg=self.colors["card"])
            col.pack(side="left", fill="x", expand=True, padx=(0 if idx == 0 else 4, 0))
            tk.Label(
                col,
                text=lbl,
                bg=self.colors["card"],
                fg=self.colors["muted"],
                font=("Consolas", 8),
            ).pack(anchor="w")
            e = tk.Entry(
                col,
                textvariable=var,
                bg=self.colors["input_bg"],
                fg=self.colors["text"],
                insertbackground=self.colors["text"],
                relief="flat",
                font=("Consolas", 8),
                highlightbackground=self.colors["border"],
                highlightthickness=1,
            )
            e.pack(fill="x", ipady=3)

        # Action Buttons
        btn_row = tk.Frame(cred_card, bg=self.colors["card"])
        btn_row.pack(fill="x", pady=(10, 0))

        self.btn_login = self._make_button(
            btn_row,
            "ĐĂNG NHẬP API",
            self._start_login,
            self.colors["accent"],
        )
        self.btn_login.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self._make_button(
            btn_row,
            "Xóa",
            self._clear_login_inputs,
            self.colors["card_alt"],
            self.colors["muted"],
        ).pack(side="right")

        # Session Summary Card
        info_card = self._make_card(self.tab_login, "Thông tin phiên")
        grid = tk.Frame(info_card, bg=self.colors["card"])
        grid.pack(fill="x")

        rows = [
            ("Nickname:", self.nickname_var),
            ("Số dư (vin):", self.balance_var),
            ("Cấp độ:", self.level_var),
            ("accessToken:", self.access_token_var),
        ]
        for r_idx, (label, var) in enumerate(rows):
            tk.Label(
                grid,
                text=label,
                bg=self.colors["card"],
                fg=self.colors["muted"],
                font=("Segoe UI", 8),
            ).grid(row=r_idx, column=0, sticky="w", pady=2)

            tk.Label(
                grid,
                textvariable=var,
                bg=self.colors["card"],
                fg=self.colors["text"],
                font=("Consolas", 8, "bold"),
            ).grid(row=r_idx, column=1, sticky="e", pady=2, padx=(8, 0))

        grid.columnconfigure(1, weight=1)

        token_actions = tk.Frame(info_card, bg=self.colors["card"])
        token_actions.pack(fill="x", pady=(6, 0))

        tk.Button(
            token_actions,
            text="Copy accessToken",
            command=lambda: self._copy_text(self.access_token_var.get()),
            bg=self.colors["card_alt"],
            fg=self.colors["text"],
            relief="flat",
            cursor="hand2",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=4,
        ).pack(side="left")

        tk.Button(
            token_actions,
            text="Chuyển sang Get WSS →",
            command=lambda: self.notebook.select(self.tab_wss),
            bg="#064e3b",
            fg="#6ee7b7",
            relief="flat",
            cursor="hand2",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=4,
        ).pack(side="right")

        # Raw JSON Output
        out_card = self._make_card(self.tab_login, "Phản hồi JSON / Log")
        self.login_log = scrolledtext.ScrolledText(
            out_card,
            height=6,
            bg=self.colors["input_bg"],
            fg="#cbd5e1",
            insertbackground=self.colors["text"],
            relief="flat",
            font=("Consolas", 8),
            wrap="word",
        )
        self.login_log.pack(fill="both", expand=True)

    def _build_wss_tab(self):
        wss_card = self._make_card(self.tab_wss, "Cấu hình Request Get Token WSS")

        tk.Label(
            wss_card,
            text="Endpoint URL",
            bg=self.colors["card"],
            fg=self.colors["text"],
            font=("Segoe UI", 9),
        ).pack(anchor="w")
        self._make_entry(wss_card, self.wss_url_var)

        tk.Label(
            wss_card,
            text="Authorization Bearer JWT",
            bg=self.colors["card"],
            fg=self.colors["text"],
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(8, 0))
        self._make_entry(wss_card, self.bearer_var)

        self.jwt_meta_label = tk.Label(
            wss_card,
            text="JWT: Chưa nhập token",
            bg=self.colors["card"],
            fg=self.colors["muted"],
            font=("Consolas", 8),
        )
        self.jwt_meta_label.pack(anchor="w", pady=(4, 0))

        tk.Label(
            wss_card,
            text="User-Agent",
            bg=self.colors["card"],
            fg=self.colors["text"],
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(8, 0))
        self._make_entry(wss_card, self.ua_var)

        btn_row = tk.Frame(wss_card, bg=self.colors["card"])
        btn_row.pack(fill="x", pady=(10, 0))

        self.btn_get_wss = self._make_button(
            btn_row,
            "GET WSS TOKEN",
            self._start_get_wss_token,
            self.colors["success"],
        )
        self.btn_get_wss.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self._make_button(
            btn_row,
            "Copy cURL",
            self._copy_curl,
            self.colors["card_alt"],
            self.colors["text"],
        ).pack(side="right")

        # Preview Request URL
        prev_card = self._make_card(self.tab_wss, "URL Request thực tế")
        self.wss_url_preview = tk.Label(
            prev_card,
            text=self._build_wss_url(),
            bg=self.colors["input_bg"],
            fg="#93c5fd",
            font=("Consolas", 8),
            justify="left",
            wraplength=365,
            padx=8,
            pady=6,
        )
        self.wss_url_preview.pack(fill="x")

        # WSS Response Output
        res_card = self._make_card(self.tab_wss, "Kết quả Get Token WSS")
        self.wss_log = scrolledtext.ScrolledText(
            res_card,
            height=9,
            bg=self.colors["input_bg"],
            fg="#cbd5e1",
            insertbackground=self.colors["text"],
            relief="flat",
            font=("Consolas", 8),
            wrap="word",
        )
        self.wss_log.pack(fill="both", expand=True)

    def _toggle_pw(self):
        self.pw_entry.config(show="" if self.show_pw_var.get() else "*")

    def _refresh_md5(self):
        hashed = to_md5(self.password_var.get())
        self.md5_var.set(hashed if hashed else "-")

    def _clear_login_inputs(self):
        self.username_var.set("")
        self.password_var.set("")
        self.md5_var.set("-")
        self.at_var.set("")
        self._set_status("Đã xóa ô nhập", "#172554", "#93c5fd")

    def _set_status(self, text: str, bg: str, fg: str):
        self.status_var.set(text)
        self.status_badge.config(bg=bg, fg=fg)

    def _copy_text(self, value: str):
        if not value or value == "-":
            return
        self.clipboard_clear()
        self.clipboard_append(value)
        self._set_status("Đã sao chép", "#064e3b", "#6ee7b7")

    def _build_login_url(self) -> str:
        base = self.login_url_var.get().strip() or DEFAULT_LOGIN_ENDPOINT
        un = self.username_var.get().strip()
        pw = self.md5_var.get() if self.md5_var.get() != "-" else ""
        query = urllib.parse.urlencode({
            "c": "3",
            "un": un,
            "pw": pw,
            "cp": self.cp_var.get().strip() or "R",
            "cl": self.cl_var.get().strip() or "R",
            "pf": self.pf_var.get().strip() or "ios",
            "at": self.at_var.get().strip(),
        })
        sep = "&" if "?" in base else "?"
        return f"{base}{sep}{query}"

    def _build_wss_url(self) -> str:
        base = self.wss_url_var.get().strip() or DEFAULT_WSS_TOKEN_ENDPOINT
        at_val = self.at_var.get().strip()
        if not at_val and self.access_token_var.get() != "-":
            at_val = self.access_token_var.get().strip()
        query = urllib.parse.urlencode({
            "cp": self.cp_var.get().strip() or "R",
            "cl": self.cl_var.get().strip() or "R",
            "pf": self.pf_var.get().strip() or "ios",
            "at": at_val,
        })
        sep = "&" if "?" in base else "?"
        return f"{base}{sep}{query}"

    def _refresh_wss_preview(self):
        if hasattr(self, "wss_url_preview"):
            self.wss_url_preview.config(text=self._build_wss_url())

    def _refresh_jwt_info(self):
        if not hasattr(self, "jwt_meta_label"):
            return
        raw = self.bearer_var.get().strip()
        if not raw:
            self.jwt_meta_label.config(text="JWT: Chưa nhập token", fg=self.colors["muted"])
            return
        payload = decode_jwt_payload(raw)
        if not isinstance(payload, dict):
            self.jwt_meta_label.config(text="JWT: Không giải mã được payload", fg=self.colors["warning"])
            return
        user = payload.get("nickName") or payload.get("username") or "-"
        money = payload.get("money", "-")
        exp_str = format_timestamp_vn(payload.get("exp"))
        self.jwt_meta_label.config(
            text=f"JWT: {user} | Tiền: {money} | Hết hạn: {exp_str}",
            fg="#6ee7b7",
        )

    def _append_log(self, widget: scrolledtext.ScrolledText, content: str):
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, content)

    def _start_login(self):
        un = self.username_var.get().strip()
        pw_hash = self.md5_var.get()
        if not un or pw_hash == "-":
            messagebox.showwarning("Thiếu thông tin", "Vui lòng nhập tài khoản và mật khẩu.")
            return

        self.btn_login.config(state="disabled", text="ĐANG GỬI...")
        self._set_status("Đang đăng nhập...", "#1e3a8a", "#bfdbfe")
        url = self._build_login_url()

        threading.Thread(target=self._worker_login, args=(url,), daemon=True).start()

    def _worker_login(self, url: str):
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "User-Agent": self.ua_var.get().strip() or DEFAULT_USER_AGENT,
                "Accept": "*/*",
                "Connection": "keep-alive",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = resp.read().decode("utf-8", errors="replace")
            self.after(0, self._on_login_success, body)
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
            self.after(0, self._on_login_error, f"HTTP {exc.code}: {err_body}")
        except Exception as exc:
            self.after(0, self._on_login_error, str(exc))

    def _on_login_success(self, raw_body: str):
        self.btn_login.config(state="normal", text="ĐĂNG NHẬP API")
        try:
            data = json.loads(raw_body)
        except Exception:
            data = None

        pretty = json.dumps(data, indent=2, ensure_ascii=False) if data is not None else raw_body
        self._append_log(self.login_log, pretty)

        if isinstance(data, dict) and data.get("success"):
            access_token = str(data.get("accessToken") or "")
            self.access_token_var.set(access_token or "-")
            if access_token:
                self.at_var.set(access_token)
            self.level_var.set(str(data.get("curLevel", "-")))

            session_key = data.get("sessionKey")
            session_obj = decode_base64_json(session_key) if isinstance(session_key, str) else None
            if isinstance(session_obj, dict):
                self.nickname_var.set(str(session_obj.get("nickname") or "-"))
                self.balance_var.set(str(session_obj.get("vinTotal", "-")))
            self._set_status("Đăng nhập OK", "#064e3b", "#6ee7b7")
        else:
            msg = data.get("message") if isinstance(data, dict) else "Phản hồi không hợp lệ"
            self._set_status(f"Lỗi: {msg}", "#7f1d1d", "#fca5a5")

    def _on_login_error(self, err_msg: str):
        self.btn_login.config(state="normal", text="ĐĂNG NHẬP API")
        self._set_status("Lỗi kết nối", "#7f1d1d", "#fca5a5")
        self._append_log(self.login_log, f"[ERROR] {err_msg}")

    def _start_get_wss_token(self):
        token_raw = self.bearer_var.get().strip()
        if not token_raw:
            messagebox.showwarning("Thiếu Bearer Token", "Vui lòng nhập chuỗi Authorization Bearer JWT.")
            return

        auth_header = token_raw if token_raw.lower().startswith("bearer ") else f"Bearer {token_raw}"
        url = self._build_wss_url()
        ua = self.ua_var.get().strip() or DEFAULT_USER_AGENT

        self.btn_get_wss.config(state="disabled", text="ĐANG LẤY...")
        self._set_status("Đang lấy WSS Token...", "#1e3a8a", "#bfdbfe")

        threading.Thread(
            target=self._worker_get_wss,
            args=(url, auth_header, ua),
            daemon=True,
        ).start()

    def _worker_get_wss(self, url: str, auth_header: str, ua: str):
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Host": "athirdparty.tele68.com",
                "Content-Type": "application/json",
                "User-Agent": ua,
                "Connection": "keep-alive",
                "Accept": "*/*",
                "Accept-Language": "vi-VN,vi;q=0.9",
                "Authorization": auth_header,
                "Cache-Control": "no-cache",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = resp.read().decode("utf-8", errors="replace")
            self.after(0, self._on_wss_success, body)
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
            self.after(0, self._on_wss_error, f"HTTP {exc.code}: {err_body}")
        except Exception as exc:
            self.after(0, self._on_wss_error, str(exc))

    def _on_wss_success(self, raw_body: str):
        self.btn_get_wss.config(state="normal", text="GET WSS TOKEN")
        try:
            parsed = json.loads(raw_body)
            formatted = json.dumps(parsed, indent=2, ensure_ascii=False)
        except Exception:
            formatted = raw_body
        self._append_log(self.wss_log, formatted)
        self._set_status("Lấy WSS Token OK", "#064e3b", "#6ee7b7")

    def _on_wss_error(self, err_msg: str):
        self.btn_get_wss.config(state="normal", text="GET WSS TOKEN")
        self._set_status("WSS Token Lỗi", "#7f1d1d", "#fca5a5")
        self._append_log(self.wss_log, f"[ERROR] {err_msg}")

    def _copy_curl(self):
        token_raw = self.bearer_var.get().strip()
        auth_header = token_raw if token_raw.lower().startswith("bearer ") else f"Bearer {token_raw}"
        url = self._build_wss_url()
        ua = self.ua_var.get().strip() or DEFAULT_USER_AGENT
        curl_cmd = (
            f"curl -X GET '{url}' "
            f"-H 'Host: athirdparty.tele68.com' "
            f"-H 'Content-Type: application/json' "
            f"-H 'User-Agent: {ua}' "
            f"-H 'Connection: keep-alive' "
            f"-H 'Accept: */*' "
            f"-H 'Accept-Language: vi-VN,vi;q=0.9' "
            f"-H 'Authorization: {auth_header}' "
            f"-H 'Cache-Control: no-cache'"
        )
        self._copy_text(curl_cmd)


if __name__ == "__main__":
    app = LC79ToolApp()
    app.mainloop()

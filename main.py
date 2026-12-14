import base64
import hashlib
import json
import os
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


API_LOGIN_BASE = "https://apifo88daigia.tele68.com/api"
API_WSS_CONFIG_BASE = "https://athirdparty.tele68.com/v1/saba/game-config"

WSS_HEADERS = {
    "Host": "athirdparty.tele68.com",
    "Content-Type": "application/json",
    "User-Agent": "Brothers/0 CFNetwork/3896.100.1.2.1 Darwin/27.0.0",
    "Connection": "keep-alive",
    "Accept": "*/*",
    "Accept-Language": "vi-VN,vi;q=0.9",
    "Cache-Control": "no-cache",
}


def md5_hex(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def decode_session_key(session_key: str) -> dict:
    if not session_key or not isinstance(session_key, str):
        return {}
    try:
        padded = session_key + "=" * ((4 - len(session_key) % 4) % 4)
        raw = base64.b64decode(padded).decode("utf-8", errors="replace")
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def format_number(value) -> str:
    try:
        num = float(value)
        if num.is_integer():
            return f"{int(num):,}".replace(",", ".")
        return f"{num:,.2f}".replace(",", ".")
    except Exception:
        return str(value) if value is not None else "0"


class Lc79App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Tool Lc79 Bet — System Control")
        self.root.geometry("920x660")
        self.root.minsize(780, 560)
        self.root.configure(bg="#ffffff")

        # Chặn thao tác phóng to cửa sổ / tổ hợp phím zoom
        self.root.resizable(False, False)
        self.root.bind("<Control-plus>", lambda e: "break")
        self.root.bind("<Control-minus>", lambda e: "break")
        self.root.bind("<Control-0>", lambda e: "break")
        self.root.bind("<Control-KP_Add>", lambda e: "break")
        self.root.bind("<Control-KP_Subtract>", lambda e: "break")
        self.root.bind("<Control-MouseWheel>", lambda e: "break")

        # Trạng thái tài khoản & cấu hình
        self.account_data = {
            "username": "",
            "nickname": "",
            "balance": 0,
            "vip_point": 0,
            "vip_point_save": 0,
            "cur_level": 0,
            "level_ratio": [0, 10, 50, 100, 500, 1000, 5000, 15000, 50000],
            "access_token": "",
            "session_key": "",
            "ip_address": "",
            "create_time": "",
            "wss_bearer": "",
        }

        self.auto_running = False
        self._auto_thread = None
        self.history_items = []
        self.stats = {
            "total_runs": 0,
            "wins": 0,
            "losses": 0,
            "net_profit": 0.0,
        }

        self._setup_styles()
        self._build_layout()
        self._show_login_modal()

    def _setup_styles(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("White.TFrame", background="#ffffff")
        style.configure("Card.TFrame", background="#ffffff", relief="solid", borderwidth=1)
        style.configure("Header.TFrame", background="#ffffff")

        style.configure("Title.TLabel", background="#ffffff", foreground="#0f172a", font=("Segoe UI", 15, "bold"))
        style.configure("SubTitle.TLabel", background="#ffffff", foreground="#64748b", font=("Segoe UI", 9))
        style.configure("CardTitle.TLabel", background="#ffffff", foreground="#0f172a", font=("Segoe UI", 10, "bold"))
        style.configure("MetricLabel.TLabel", background="#ffffff", foreground="#64748b", font=("Segoe UI", 9))
        style.configure("MetricValue.TLabel", background="#ffffff", foreground="#0f172a", font=("Segoe UI", 13, "bold"))
        style.configure("Emerald.TLabel", background="#ffffff", foreground="#059669", font=("Segoe UI", 13, "bold"))
        style.configure("Amber.TLabel", background="#ffffff", foreground="#d97706", font=("Segoe UI", 13, "bold"))
        style.configure("Indigo.TLabel", background="#ffffff", foreground="#4f46e5", font=("Segoe UI", 10, "bold"))

        style.configure(
            "Primary.TButton",
            background="#4f46e5",
            foreground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            padding=(12, 7),
            borderwidth=0,
        )
        style.map("Primary.TButton", background=[("active", "#4338ca")])

        style.configure(
            "Soft.TButton",
            background="#f8fafc",
            foreground="#0f172a",
            font=("Segoe UI", 9, "bold"),
            padding=(10, 6),
            borderwidth=1,
        )
        style.map("Soft.TButton", background=[("active", "#eef2ff")])

        style.configure(
            "NavActive.TButton",
            background="#eef2ff",
            foreground="#4f46e5",
            font=("Segoe UI", 10, "bold"),
            padding=(10, 10),
            borderwidth=1,
        )
        style.configure(
            "NavIdle.TButton",
            background="#ffffff",
            foreground="#475569",
            font=("Segoe UI", 10),
            padding=(10, 10),
            borderwidth=1,
        )
        style.map("NavIdle.TButton", background=[("active", "#f8fafc")])

        style.configure(
            "Vip.Horizontal.TProgressbar",
            troughcolor="#f1f5f9",
            background="#f59e0b",
            bordercolor="#e2e8f0",
            lightcolor="#fbbf24",
            darkcolor="#d97706",
            thickness=10,
        )

    def _build_layout(self):
        # Header cố định trên cùng
        header = tk.Frame(self.root, bg="#ffffff", highlightbackground="#e2e8f0", highlightthickness=1, padx=18, pady=10)
        header.pack(side=tk.TOP, fill=tk.X)

        left_hdr = tk.Frame(header, bg="#ffffff")
        left_hdr.pack(side=tk.LEFT)
        ttk.Label(left_hdr, text="Tool Lc79 Bet", style="Title.TLabel").pack(anchor="w")
        ttk.Label(left_hdr, text="Hệ thống quản lý tài khoản, WSS Bearer & tự động hóa", style="SubTitle.TLabel").pack(anchor="w")

        right_hdr = tk.Frame(header, bg="#ffffff")
        right_hdr.pack(side=tk.RIGHT)
        self.lbl_header_user = tk.Label(
            right_hdr,
            text="Chưa đăng nhập",
            bg="#f8fafc",
            fg="#475569",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            highlightbackground="#e2e8f0",
            highlightthickness=1,
        )
        self.lbl_header_user.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_relogin = ttk.Button(right_hdr, text="Đổi tài khoản", style="Soft.TButton", command=self._show_login_modal)
        self.btn_relogin.pack(side=tk.LEFT)

        # Bottom Navigation cố định dưới cùng (3 nút: Account Game, Setup Auto, Lịch Sử Thống Kê)
        nav_bar = tk.Frame(self.root, bg="#ffffff", highlightbackground="#e2e8f0", highlightthickness=1, padx=14, pady=8)
        nav_bar.pack(side=tk.BOTTOM, fill=tk.X)
        nav_bar.columnconfigure(0, weight=1)
        nav_bar.columnconfigure(1, weight=1)
        nav_bar.columnconfigure(2, weight=1)

        self.btn_nav_account = ttk.Button(
            nav_bar, text="Account Game", style="NavActive.TButton", command=lambda: self.switch_tab("account")
        )
        self.btn_nav_account.grid(row=0, column=0, sticky="ew", padx=(0, 6))

        self.btn_nav_setup = ttk.Button(
            nav_bar, text="Setup Auto", style="NavIdle.TButton", command=lambda: self.switch_tab("setup")
        )
        self.btn_nav_setup.grid(row=0, column=1, sticky="ew", padx=6)

        self.btn_nav_history = ttk.Button(
            nav_bar, text="Lịch Sử Thống Kê", style="NavIdle.TButton", command=lambda: self.switch_tab("history")
        )
        self.btn_nav_history.grid(row=0, column=2, sticky="ew", padx=(6, 0))

        # Khu vực nội dung chính ở giữa
        self.content_container = tk.Frame(self.root, bg="#ffffff", padx=18, pady=14)
        self.content_container.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self.tabs = {}
        self.tabs["account"] = self._build_account_tab(self.content_container)
        self.tabs["setup"] = self._build_setup_tab(self.content_container)
        self.tabs["history"] = self._build_history_tab(self.content_container)

        self.switch_tab("account")

    def _create_card(self, parent, title: str, padx=14, pady=12):
        card = tk.Frame(parent, bg="#ffffff", highlightbackground="#e2e8f0", highlightthickness=1, padx=padx, pady=pady)
        ttk.Label(card, text=title, style="CardTitle.TLabel").pack(anchor="w", pady=(0, 8))
        return card

    # ==================== TAB 1: ACCOUNT GAME ====================
    def _build_account_tab(self, parent):
        frame = tk.Frame(parent, bg="#ffffff")

        # Hàng 1: 3 chỉ số quan trọng (Số dư, VIP Point, Cấp độ VIP)
        metrics_row = tk.Frame(frame, bg="#ffffff")
        metrics_row.pack(fill=tk.X, pady=(0, 12))
        metrics_row.columnconfigure(0, weight=1)
        metrics_row.columnconfigure(1, weight=1)
        metrics_row.columnconfigure(2, weight=1)

        c_bal = self._create_card(metrics_row, "SỐ DƯ TÀI KHOẢN")
        c_bal.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.lbl_balance = ttk.Label(c_bal, text="0", style="Emerald.TLabel")
        self.lbl_balance.pack(anchor="w")
        self.lbl_nick_sub = ttk.Label(c_bal, text="Nickname: -", style="SubTitle.TLabel")
        self.lbl_nick_sub.pack(anchor="w", pady=(2, 0))

        c_vip = self._create_card(metrics_row, "ĐIỂM VIP POINT")
        c_vip.grid(row=0, column=1, sticky="nsew", padx=6)
        self.lbl_vip_point = ttk.Label(c_vip, text="0", style="Amber.TLabel")
        self.lbl_vip_point.pack(anchor="w")
        self.lbl_vip_save = ttk.Label(c_vip, text="VIP Point Save: 0", style="SubTitle.TLabel")
        self.lbl_vip_save.pack(anchor="w", pady=(2, 0))

        c_lvl = self._create_card(metrics_row, "CẤP ĐỘ VIP & TIẾN TRÌNH")
        c_lvl.grid(row=0, column=2, sticky="nsew", padx=(6, 0))
        self.lbl_vip_level = ttk.Label(c_lvl, text="VIP Level 0", style="MetricValue.TLabel")
        self.lbl_vip_level.pack(anchor="w")
        self.vip_progress = ttk.Progressbar(c_lvl, style="Vip.Horizontal.TProgressbar", maximum=100, value=0)
        self.vip_progress.pack(fill=tk.X, pady=(6, 4))
        self.lbl_vip_range = ttk.Label(c_lvl, text="0 / 10 (0%)", style="SubTitle.TLabel")
        self.lbl_vip_range.pack(anchor="w")

        # Hàng 2: Thông tin cốt lõi tài khoản
        info_card = self._create_card(frame, "THÔNG TIN CỐT LÕI TÀI KHOẢN")
        info_card.pack(fill=tk.X, pady=(0, 12))

        grid_info = tk.Frame(info_card, bg="#ffffff")
        grid_info.pack(fill=tk.X)
        grid_info.columnconfigure(1, weight=1)
        grid_info.columnconfigure(3, weight=1)

        self.info_fields = {}
        pairs = [
            ("Username:", "username", 0, 0),
            ("Nickname:", "nickname", 0, 2),
            ("IP Address:", "ip_address", 1, 0),
            ("Ngày tạo:", "create_time", 1, 2),
        ]
        for label_txt, key, r, c in pairs:
            ttk.Label(grid_info, text=label_txt, style="MetricLabel.TLabel").grid(row=r, column=c, sticky="w", padx=(0, 6), pady=3)
            val_lbl = tk.Label(grid_info, text="-", bg="#ffffff", fg="#0f172a", font=("Segoe UI", 9, "bold"))
            val_lbl.grid(row=r, column=c + 1, sticky="w", padx=(0, 16), pady=3)
            self.info_fields[key] = val_lbl

        token_row = tk.Frame(info_card, bg="#ffffff")
        token_row.pack(fill=tk.X, pady=(6, 0))
        ttk.Label(token_row, text="Access Token:", style="MetricLabel.TLabel").pack(side=tk.LEFT, padx=(0, 6))
        self.lbl_access_token = tk.Label(
            token_row,
            text="-",
            bg="#f8fafc",
            fg="#334155",
            font=("Consolas", 9),
            anchor="w",
            padx=8,
            pady=4,
            highlightbackground="#e2e8f0",
            highlightthickness=1,
        )
        self.lbl_access_token.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        ttk.Button(token_row, text="Copy AT", style="Soft.TButton", command=self.copy_access_token).pack(side=tk.LEFT)

        # Hàng 3: Lấy Authorization Bearer cho WSS
        wss_card = self._create_card(frame, "WSS AUTHENTICATION BEARER (SABA GAME-CONFIG)")
        wss_card.pack(fill=tk.X)

        wss_top = tk.Frame(wss_card, bg="#ffffff")
        wss_top.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(
            wss_top,
            text="Endpoint: https://athirdparty.tele68.com/v1/saba/game-config?cp=R&cl=R&pf=ios&at={accessToken}",
            style="SubTitle.TLabel",
        ).pack(side=tk.LEFT)

        wss_action_row = tk.Frame(wss_card, bg="#ffffff")
        wss_action_row.pack(fill=tk.X)

        self.entry_wss_bearer = tk.Entry(
            wss_action_row,
            font=("Consolas", 9),
            bg="#f8fafc",
            fg="#0f172a",
            relief="solid",
            bd=1,
        )
        self.entry_wss_bearer.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5, padx=(0, 8))

        self.btn_get_wss = ttk.Button(wss_action_row, text="Lấy Bearer WSS", style="Primary.TButton", command=self.fetch_wss_bearer_async)
        self.btn_get_wss.pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(wss_action_row, text="Copy Bearer", style="Soft.TButton", command=self.copy_wss_bearer).pack(side=tk.LEFT)

        self.lbl_wss_status = ttk.Label(wss_card, text="Sẵn sàng trích xuất header Authorization: Bearer ...", style="SubTitle.TLabel")
        self.lbl_wss_status.pack(anchor="w", pady=(6, 0))

        return frame

    # ==================== TAB 2: SETUP AUTO ====================
    def _build_setup_tab(self, parent):
        frame = tk.Frame(parent, bg="#ffffff")

        cfg_card = self._create_card(frame, "CẤU HÌNH TỰ ĐỘNG HÓA (AUTO ENGINE)")
        cfg_card.pack(fill=tk.X, pady=(0, 12))

        form = tk.Frame(cfg_card, bg="#ffffff")
        form.pack(fill=tk.X)
        form.columnconfigure(1, weight=1)
        form.columnconfigure(3, weight=1)

        ttk.Label(form, text="Chế độ chạy:", style="MetricLabel.TLabel").grid(row=0, column=0, sticky="w", pady=5)
        self.combo_mode = ttk.Combobox(
            form,
            values=["WSS Token Keepalive", "Balance & VIP Monitor", "Simulated Bet Cycle"],
            state="readonly",
        )
        self.combo_mode.current(0)
        self.combo_mode.grid(row=0, column=1, sticky="ew", padx=(0, 14), pady=5)

        ttk.Label(form, text="Chu kỳ (giây):", style="MetricLabel.TLabel").grid(row=0, column=2, sticky="w", pady=5)
        self.spin_interval = tk.Spinbox(form, from_=2, to=3600, width=10, font=("Segoe UI", 9))
        self.spin_interval.delete(0, tk.END)
        self.spin_interval.insert(0, "10")
        self.spin_interval.grid(row=0, column=3, sticky="w", pady=5)

        ttk.Label(form, text="Mức cược / đơn vị:", style="MetricLabel.TLabel").grid(row=1, column=0, sticky="w", pady=5)
        self.entry_bet_amount = tk.Entry(form, font=("Segoe UI", 9), bg="#ffffff", fg="#0f172a", relief="solid", bd=1)
        self.entry_bet_amount.insert(0, "10")
        self.entry_bet_amount.grid(row=1, column=1, sticky="ew", padx=(0, 14), pady=5, ipady=3)

        ttk.Label(form, text="Mục tiêu lãi / dừng:", style="MetricLabel.TLabel").grid(row=1, column=2, sticky="w", pady=5)
        self.entry_target_profit = tk.Entry(form, font=("Segoe UI", 9), bg="#ffffff", fg="#0f172a", relief="solid", bd=1)
        self.entry_target_profit.insert(0, "200")
        self.entry_target_profit.grid(row=1, column=3, sticky="ew", pady=5, ipady=3)

        btn_row = tk.Frame(cfg_card, bg="#ffffff")
        btn_row.pack(fill=tk.X, pady=(10, 0))

        self.btn_start_auto = ttk.Button(btn_row, text="Bắt đầu Auto", style="Primary.TButton", command=self.start_auto)
        self.btn_start_auto.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_stop_auto = ttk.Button(btn_row, text="Dừng Auto", style="Soft.TButton", command=self.stop_auto)
        self.btn_stop_auto.pack(side=tk.LEFT, padx=(0, 8))

        self.lbl_auto_state = tk.Label(
            btn_row,
            text="Trạng thái: Đang dừng",
            bg="#f8fafc",
            fg="#475569",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            highlightbackground="#e2e8f0",
            highlightthickness=1,
        )
        self.lbl_auto_state.pack(side=tk.LEFT)

        log_card = self._create_card(frame, "NHẬT KÝ HOẠT ĐỘNG TRỰC TIẾP")
        log_card.pack(fill=tk.BOTH, expand=True)

        self.txt_auto_log = scrolledtext.ScrolledText(
            log_card,
            height=10,
            font=("Consolas", 9),
            bg="#f8fafc",
            fg="#0f172a",
            relief="solid",
            bd=1,
            state=tk.DISABLED,
        )
        self.txt_auto_log.pack(fill=tk.BOTH, expand=True)

        return frame

    # ==================== TAB 3: LỊCH SỬ THỐNG KÊ ====================
    def _build_history_tab(self, parent):
        frame = tk.Frame(parent, bg="#ffffff")

        stat_row = tk.Frame(frame, bg="#ffffff")
        stat_row.pack(fill=tk.X, pady=(0, 12))
        for i in range(4):
            stat_row.columnconfigure(i, weight=1)

        self.stat_labels = {}
        stat_defs = [
            ("TỔNG LƯỢT CHẠY", "total_runs", "MetricValue.TLabel", 0),
            ("THẮNG / THÀNH CÔNG", "wins", "Emerald.TLabel", 1),
            ("THUA / LỖI", "losses", "Amber.TLabel", 2),
            ("LỢI NHUẬN RÒNG", "net_profit", "Indigo.TLabel", 3),
        ]
        for title, key, style_name, col in stat_defs:
            c = self._create_card(stat_row, title, padx=10, pady=10)
            c.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 6, 0 if col == 3 else 6))
            lbl = ttk.Label(c, text="0", style=style_name)
            lbl.pack(anchor="w")
            self.stat_labels[key] = lbl

        hist_card = self._create_card(frame, "LỊCH SỬ GIAO DỊCH & SỰ KIỆN")
        hist_card.pack(fill=tk.BOTH, expand=True)

        top_bar = tk.Frame(hist_card, bg="#ffffff")
        top_bar.pack(fill=tk.X, pady=(0, 8))
        ttk.Button(top_bar, text="Xóa lịch sử", style="Soft.TButton", command=self.clear_history).pack(side=tk.RIGHT)

        columns = ("time", "type", "detail", "delta")
        self.tree_history = ttk.Treeview(hist_card, columns=columns, show="headings", height=11)
        self.tree_history.heading("time", text="Thời gian")
        self.tree_history.heading("type", text="Loại sự kiện")
        self.tree_history.heading("detail", text="Chi tiết")
        self.tree_history.heading("delta", text="Biến động")

        self.tree_history.column("time", width=140, anchor="w")
        self.tree_history.column("type", width=150, anchor="w")
        self.tree_history.column("detail", width=390, anchor="w")
        self.tree_history.column("delta", width=120, anchor="e")

        self.tree_history.pack(fill=tk.BOTH, expand=True)

        return frame

    # ==================== TAB SWITCHING ====================
    def switch_tab(self, tab_name: str):
        for name, frame in self.tabs.items():
            frame.pack_forget()
        if tab_name in self.tabs:
            self.tabs[tab_name].pack(fill=tk.BOTH, expand=True)

        self.btn_nav_account.configure(style="NavActive.TButton" if tab_name == "account" else "NavIdle.TButton")
        self.btn_nav_setup.configure(style="NavActive.TButton" if tab_name == "setup" else "NavIdle.TButton")
        self.btn_nav_history.configure(style="NavActive.TButton" if tab_name == "history" else "NavIdle.TButton")

    # ==================== SWEETALERT2-STYLE LOGIN MODAL (NO CLOSE/HIDE BUTTON) ====================
    def _show_login_modal(self):
        if hasattr(self, "login_modal") and self.login_modal.winfo_exists():
            self.login_modal.lift()
            return

        modal = tk.Toplevel(self.root)
        self.login_modal = modal
        modal.title("Đăng nhập hệ thống Tool Lc79 Bet")
        modal.geometry("420x350")
        modal.resizable(False, False)
        modal.configure(bg="#ffffff")
        modal.transient(self.root)
        modal.grab_set()

        # Không có nút ẩn/tắt modal (chặn nút X của cửa sổ)
        modal.protocol("WM_DELETE_WINDOW", lambda: None)
        modal.bind("<Control-plus>", lambda e: "break")
        modal.bind("<Control-minus>", lambda e: "break")
        modal.bind("<Control-0>", lambda e: "break")

        # Căn giữa modal theo cửa sổ chính
        self.root.update_idletasks()
        rx = self.root.winfo_x() + (self.root.winfo_width() - 420) // 2
        ry = self.root.winfo_y() + (self.root.winfo_height() - 350) // 2
        modal.geometry(f"420x350+{max(0, rx)}+{max(0, ry)}")

        wrapper = tk.Frame(modal, bg="#ffffff", padx=24, pady=20)
        wrapper.pack(fill=tk.BOTH, expand=True)

        # Icon cảnh báo/khóa kiểu SweetAlert2
        icon_badge = tk.Label(
            wrapper,
            text="!",
            bg="#eef2ff",
            fg="#4f46e5",
            font=("Segoe UI", 18, "bold"),
            width=3,
            height=1,
            highlightbackground="#c7d2fe",
            highlightthickness=1,
        )
        icon_badge.pack(pady=(0, 8))

        tk.Label(
            wrapper,
            text="Xác thực tài khoản Lc79",
            bg="#ffffff",
            fg="#0f172a",
            font=("Segoe UI", 13, "bold"),
        ).pack()

        tk.Label(
            wrapper,
            text="Vui lòng nhập tài khoản và mật khẩu để truy cập hệ thống",
            bg="#ffffff",
            fg="#64748b",
            font=("Segoe UI", 9),
        ).pack(pady=(2, 14))

        # Không điền sẵn tài khoản hay mật khẩu
        tk.Label(wrapper, text="Tên đăng nhập (Username)", bg="#ffffff", fg="#334155", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        entry_user = tk.Entry(wrapper, font=("Segoe UI", 10), bg="#f8fafc", fg="#0f172a", relief="solid", bd=1)
        entry_user.pack(fill=tk.X, ipady=5, pady=(3, 10))
        entry_user.focus_set()

        tk.Label(wrapper, text="Mật khẩu (tự động mã hóa MD5)", bg="#ffffff", fg="#334155", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        entry_pass = tk.Entry(wrapper, show="*", font=("Segoe UI", 10), bg="#f8fafc", fg="#0f172a", relief="solid", bd=1)
        entry_pass.pack(fill=tk.X, ipady=5, pady=(3, 6))

        lbl_error = tk.Label(wrapper, text="", bg="#ffffff", fg="#dc2626", font=("Segoe UI", 8, "bold"))
        lbl_error.pack(anchor="w", pady=(0, 8))

        btn_login = ttk.Button(wrapper, text="Đăng nhập ngay", style="Primary.TButton")
        btn_login.pack(fill=tk.X)

        def submit_login(event=None):
            un = entry_user.get().strip()
            pw_raw = entry_pass.get()
            if not un:
                lbl_error.config(text="Vui lòng nhập tên đăng nhập!")
                return
            if not pw_raw:
                lbl_error.config(text="Vui lòng nhập mật khẩu!")
                return

            # Nếu người dùng đã nhập sẵn mã MD5 32 ký tự hex thì giữ nguyên, ngược lại mã hóa MD5
            pw_md5 = pw_raw.strip().lower() if (len(pw_raw.strip()) == 32 and all(c in "0123456789abcdef" for c in pw_raw.strip().lower())) else md5_hex(pw_raw)
            btn_login.configure(state="disabled", text="Đang xác thực...")
            lbl_error.config(text="", fg="#4f46e5")
            modal.update_idletasks()

            def worker():
                result = self._request_login_api(un, pw_md5)
                self.root.after(0, lambda: on_login_done(result, un))

            def on_login_done(res, username_input):
                if not modal.winfo_exists():
                    return
                btn_login.configure(state="normal", text="Đăng nhập ngay")
                if res.get("ok"):
                    self._apply_login_payload(res["data"], username_input)
                    modal.grab_release()
                    modal.destroy()
                else:
                    lbl_error.config(text=res.get("message", "Đăng nhập thất bại!"), fg="#dc2626")

            threading.Thread(target=worker, daemon=True).start()

        btn_login.configure(command=submit_login)
        entry_pass.bind("<Return>", submit_login)

    def _request_login_api(self, username: str, pw_md5: str) -> dict:
        query = urlencode({
            "c": "3",
            "un": username,
            "pw": pw_md5,
            "cp": "R",
            "cl": "R",
            "pf": "ios",
            "at": "",
        })
        url = f"{API_LOGIN_BASE}?{query}"
        req = Request(url, headers={"User-Agent": "Brothers/0 CFNetwork/3896.100.1.2.1 Darwin/27.0.0"})
        try:
            with urlopen(req, timeout=12) as resp:
                raw_text = resp.read().decode("utf-8", errors="replace")
                payload = json.loads(raw_text)
                if payload.get("success") is True:
                    return {"ok": True, "data": payload}
                return {"ok": False, "message": f"API từ chối (errorCode={payload.get('errorCode', 'unknown')})"}
        except HTTPError as e:
            return {"ok": False, "message": f"Lỗi HTTP {e.code} khi gọi API đăng nhập"}
        except URLError as e:
            return {"ok": False, "message": f"Lỗi kết nối mạng: {e.reason}"}
        except Exception as e:
            return {"ok": False, "message": f"Lỗi xử lý phản hồi: {e}"}

    def _apply_login_payload(self, payload: dict, username_input: str):
        session_key = payload.get("sessionKey", "")
        decoded = decode_session_key(session_key)
        access_token = payload.get("accessToken", "")
        cur_level = int(payload.get("curLevel", 0) or 0)
        level_ratio = payload.get("levelRatio")
        if not isinstance(level_ratio, list) or len(level_ratio) < 2:
            level_ratio = [0, 10, 50, 100, 500, 1000, 5000, 15000, 50000]

        vip_point = decoded.get("vippoint", 0)
        vip_point_save = decoded.get("vippointSave", 0)
        balance = decoded.get("xuTotal", decoded.get("money", 0))
        nickname = decoded.get("nickname", username_input)
        ip_addr = decoded.get("ipAddress", "-")
        create_time = decoded.get("createTime", "-")

        self.account_data.update({
            "username": username_input,
            "nickname": nickname,
            "balance": balance,
            "vip_point": vip_point,
            "vip_point_save": vip_point_save,
            "cur_level": cur_level,
            "level_ratio": level_ratio,
            "access_token": access_token,
            "session_key": session_key,
            "ip_address": ip_addr,
            "create_time": create_time,
            "wss_bearer": "",
        })

        self._refresh_account_ui()
        self._append_log(f"Đăng nhập thành công tài khoản '{nickname}' ({username_input}), VIP Level {cur_level}.")
        self._record_history("Đăng nhập", f"Tài khoản {nickname} (VIP {cur_level})", f"+{format_number(balance)}", win=True)

    def _refresh_account_ui(self):
        d = self.account_data
        nick_display = d["nickname"] or "Chưa đăng nhập"
        self.lbl_header_user.config(text=f"{nick_display}  •  VIP {d['cur_level']}")

        self.lbl_balance.config(text=format_number(d["balance"]))
        self.lbl_nick_sub.config(text=f"Nickname: {nick_display}")

        self.lbl_vip_point.config(text=format_number(d["vip_point"]))
        self.lbl_vip_save.config(text=f"VIP Point Save: {format_number(d['vip_point_save'])}")

        lvl = int(d["cur_level"])
        ratios = d["level_ratio"]
        min_pt = float(ratios[lvl]) if lvl < len(ratios) else float(ratios[-1])
        max_pt = float(ratios[lvl + 1]) if (lvl + 1) < len(ratios) else max(min_pt + 1000.0, float(d["vip_point"]) + 100.0)
        cur_pt = float(d["vip_point"] or 0)

        span = max(max_pt - min_pt, 1.0)
        pct = max(0.0, min(100.0, ((cur_pt - min_pt) / span) * 100.0))

        self.lbl_vip_level.config(text=f"VIP Level {lvl}")
        self.vip_progress["value"] = pct
        self.lbl_vip_range.config(text=f"{format_number(cur_pt)} / {format_number(max_pt)} ({pct:.1f}%)")

        self.info_fields["username"].config(text=d["username"] or "-")
        self.info_fields["nickname"].config(text=d["nickname"] or "-")
        self.info_fields["ip_address"].config(text=d["ip_address"] or "-")
        self.info_fields["create_time"].config(text=d["create_time"] or "-")
        self.lbl_access_token.config(text=d["access_token"] or "-")

        self.entry_wss_bearer.delete(0, tk.END)
        if d["wss_bearer"]:
            self.entry_wss_bearer.insert(0, d["wss_bearer"])

    # ==================== WSS BEARER EXTRACTION ====================
    def fetch_wss_bearer_async(self):
        at = self.account_data.get("access_token", "").strip()
        if not at:
            messagebox.showwarning("Thiếu Access Token", "Vui lòng đăng nhập tài khoản để có accessToken trước.")
            return

        self.btn_get_wss.configure(state="disabled", text="Đang lấy...")
        self.lbl_wss_status.config(text="Đang gửi request tới athirdparty.tele68.com...")

        def worker():
            bearer = self._request_wss_bearer(at)
            self.root.after(0, lambda: done(bearer))

        def done(bearer_val):
            self.btn_get_wss.configure(state="normal", text="Lấy Bearer WSS")
            if bearer_val:
                self.account_data["wss_bearer"] = bearer_val
                self.entry_wss_bearer.delete(0, tk.END)
                self.entry_wss_bearer.insert(0, bearer_val)
                self.lbl_wss_status.config(text="Đã trích xuất thành công header Authorization: Bearer ...")
                self._append_log("Đã lấy Authorization Bearer cho WSS Saba game-config.")
                self._record_history("WSS Bearer", "Trích xuất Authorization Bearer thành công", "OK", win=True)
            else:
                self.lbl_wss_status.config(text="Không nhận được Bearer token từ phản hồi API.")
                self._append_log("Lấy WSS Bearer không thành công.")
                self._record_history("WSS Bearer", "Không lấy được token", "FAIL", win=False)

        threading.Thread(target=worker, daemon=True).start()

    def _request_wss_bearer(self, access_token: str) -> str:
        url = f"{API_WSS_CONFIG_BASE}?cp=R&cl=R&pf=ios&at={access_token}"
        req = Request(url, headers=WSS_HEADERS)
        try:
            with urlopen(req, timeout=12) as resp:
                # Kiểm tra header phản hồi nếu có Authorization
                for k, v in resp.headers.items():
                    if k.lower() == "authorization" and v.strip():
                        val = v.strip()
                        return val if val.lower().startswith("bearer ") else f"Bearer {val}"

                raw = resp.read().decode("utf-8", errors="replace")
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError:
                    data = {}

                import re

                def normalize_bearer(val: str) -> str:
                    s = val.strip().strip('"').strip("'")
                    if not s:
                        return ""
                    if s.lower().startswith("bearer "):
                        return f"Bearer {s[7:].strip()}"
                    # Khớp chuỗi JWT 3 phần (eyJ...) nếu nằm trong chuỗi hoặc giá trị
                    jwt_match = re.search(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", s)
                    if jwt_match:
                        return f"Bearer {jwt_match.group(0)}"
                    return f"Bearer {s}"

                def find_token(obj):
                    if isinstance(obj, dict):
                        for key in ("authorization", "Authorization", "bearer", "token", "accessToken", "wssToken", "jwt"):
                            val = obj.get(key)
                            if isinstance(val, str) and val.strip():
                                norm = normalize_bearer(val)
                                if norm:
                                    return norm
                        for v in obj.values():
                            found = find_token(v)
                            if found:
                                return found
                    elif isinstance(obj, list):
                        for item in obj:
                            found = find_token(item)
                            if found:
                                return found
                    elif isinstance(obj, str):
                        if "bearer " in obj.lower() or "eyj" in obj.lower():
                            return normalize_bearer(obj)
                    return ""

                found = find_token(data)
                if found:
                    return found
                if "bearer " in raw.lower() or "eyj" in raw.lower():
                    return normalize_bearer(raw)
                return ""
        except Exception:
            return ""

    def copy_access_token(self):
        at = self.account_data.get("access_token", "").strip()
        if at:
            self.root.clipboard_clear()
            self.root.clipboard_append(at)
            self.lbl_wss_status.config(text="Đã sao chép Access Token vào clipboard.")

    def copy_wss_bearer(self):
        bearer = self.entry_wss_bearer.get().strip()
        if bearer:
            self.root.clipboard_clear()
            self.root.clipboard_append(bearer)
            self.lbl_wss_status.config(text="Đã sao chép Authorization Bearer vào clipboard.")

    # ==================== AUTO ENGINE & HISTORY ====================
    def _append_log(self, text: str):
        ts = time.strftime("%H:%M:%S")
        self.txt_auto_log.configure(state=tk.NORMAL)
        self.txt_auto_log.insert(tk.END, f"[{ts}] {text}\n")
        self.txt_auto_log.see(tk.END)
        self.txt_auto_log.configure(state=tk.DISABLED)

    def start_auto(self):
        if self.auto_running:
            return
        try:
            interval = max(2, int(self.spin_interval.get()))
        except ValueError:
            interval = 10
        mode = self.combo_mode.get()

        self.auto_running = True
        self.lbl_auto_state.config(text=f"Trạng thái: Đang chạy ({mode})", fg="#059669")
        self._append_log(f"Khởi chạy chế độ '{mode}' mỗi {interval} giây.")

        def loop():
            while self.auto_running:
                if mode == "WSS Token Keepalive" and self.account_data.get("access_token"):
                    b = self._request_wss_bearer(self.account_data["access_token"])
                    if b:
                        self.account_data["wss_bearer"] = b
                        self.root.after(0, lambda val=b: (
                            self.entry_wss_bearer.delete(0, tk.END),
                            self.entry_wss_bearer.insert(0, val),
                            self._append_log("Cập nhật WSS Bearer tự động thành công."),
                            self._record_history("Auto WSS", "Làm mới Bearer token", "+0", win=True),
                        ))
                    else:
                        self.root.after(0, lambda: (
                            self._append_log("Chu kỳ Auto WSS: chưa nhận được token mới."),
                            self._record_history("Auto WSS", "Không có token mới", "0", win=False),
                        ))
                else:
                    self.root.after(0, lambda m=mode: (
                        self._append_log(f"Chu kỳ [{m}] hoàn tất."),
                        self._record_history("Auto Cycle", f"Hoàn tất chu kỳ {m}", "+0", win=True),
                    ))

                for _ in range(interval * 10):
                    if not self.auto_running:
                        break
                    time.sleep(0.1)

        self._auto_thread = threading.Thread(target=loop, daemon=True)
        self._auto_thread.start()

    def stop_auto(self):
        if not self.auto_running:
            return
        self.auto_running = False
        self.lbl_auto_state.config(text="Trạng thái: Đang dừng", fg="#475569")
        self._append_log("Đã dừng hệ thống Auto.")

    def _record_history(self, event_type: str, detail: str, delta: str, win: bool = True):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        self.history_items.append((ts, event_type, detail, delta))
        self.tree_history.insert("", 0, values=(ts, event_type, detail, delta))

        self.stats["total_runs"] += 1
        if win:
            self.stats["wins"] += 1
        else:
            self.stats["losses"] += 1

        try:
            cleaned = delta.replace(".", "").replace(",", "").replace("+", "").strip()
            self.stats["net_profit"] += float(cleaned)
        except Exception:
            pass

        self.stat_labels["total_runs"].config(text=str(self.stats["total_runs"]))
        self.stat_labels["wins"].config(text=str(self.stats["wins"]))
        self.stat_labels["losses"].config(text=str(self.stats["losses"]))
        self.stat_labels["net_profit"].config(text=format_number(self.stats["net_profit"]))

    def clear_history(self):
        for row in self.tree_history.get_children():
            self.tree_history.delete(row)
        self.history_items.clear()
        self.stats = {"total_runs": 0, "wins": 0, "losses": 0, "net_profit": 0.0}
        self.stat_labels["total_runs"].config(text="0")
        self.stat_labels["wins"].config(text="0")
        self.stat_labels["losses"].config(text="0")
        self.stat_labels["net_profit"].config(text="0")


def main():
    root = tk.Tk()
    app = Lc79App(root)
    root.mainloop()


if __name__ == "__main__":
    main()

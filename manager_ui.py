#!/usr/bin/env python3
"""Local Windows project-worker monitor. No listening web port or model call."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
import urllib.error
import uuid

from manage_workers import (DEFAULT_CONFIG, SOURCE, WorkerManager, directory_lock,
                            private_directory, running, safe_json)
from worker import WorkerLock, atomic_json


def privilege_label(row: dict) -> str:
    if not row.get("running"):
        transition = row.get("mode_transition") or {}
        needs_approval = isinstance(transition, dict) and transition.get("phase") == "approval_required"
        return "Cần cấp lại Admin" if row.get("run_mode") == "admin" and needs_approval else "Đã dừng"
    privilege = row.get("privilege") or {}
    if not privilege.get("verified"):
        return "Chưa xác minh"
    return {"normal": "Thường", "admin": "Administrator"}.get(privilege.get("mode"), "Chưa xác minh")


def problem(error: Exception) -> str:
    if isinstance(error, ValueError) and str(error).startswith("Project name must"):
        return "Tên worker cần từ 1 đến 80 ký tự, không để trống hoặc chứa ký tự điều khiển."
    permission_errors = {
        "MANAGER_AUTHORITY_UNVERIFIED": "Chưa xác minh được phiên Manager đang quản lý. Mở lại Manager rồi kiểm tra quyền thực tế.",
        "EXPLORER_DESKTOP_UNAVAILABLE": "Chưa tìm thấy phiên Windows Explorer thường để mở worker thường. Giữ worker hiện tại và thử lại trong desktop đang đăng nhập.",
        "MANAGER_STANDBY_NOT_READY": "Phiên Manager mới chưa sẵn sàng; Manager hiện tại vẫn chạy. Thử lại khi Windows đã hoàn tất hộp thoại cấp quyền.",
        "DIFFERENT_WINDOWS_ACCOUNT": "Windows đã chọn tài khoản Admin khác. Worker cũ được giữ; dùng tài khoản Windows hiện tại để cấp quyền.",
        "DIFFERENT_WINDOWS_SESSION": "Phiên Windows đã thay đổi. Mở lại Manager trong phiên đang dùng.",
        "MODE_CHANGE_PENDING": "Worker đang chờ đổi quyền. Hoàn tất hoặc hủy hộp thoại UAC hiện có.",
        "MODE_CHANGE_PENDING_OR_REQUIRES_LOCAL_RETRY": "Worker cần bạn chọn lại chế độ trong Manager trước khi chạy tiếp.",
        "ACTUAL_PRIVILEGE_MISMATCH": "Quyền của tiến trình mới không khớp yêu cầu; chưa chuyển giao worker.",
        "UAC_LAUNCH_FAILED": "Windows chưa mở được phiên cấp quyền. Worker cũ được giữ nguyên.",
        "CURRENT_JOB_STILL_DRAINING": "Job hiện tại chưa hoàn tất. Kiểm tra tiến độ rồi chọn lại chế độ khi worker đã dừng.",
        "NORMAL_WORKER_PRIVILEGE_NOT_VERIFIED": "Chưa xác minh được quyền thường của worker mới; kiểm tra tiến trình trước khi chạy tiếp.",
        "STANDBY_NOT_AUTHORIZED": "Chưa xác minh được phiên nhận quyền mới. Worker trước đó được giữ nguyên.",
        "NEW_WORKER_NOT_READY": "Worker mới chưa sẵn sàng. Xem trạng thái và chọn lại chế độ; nhật ký công việc vẫn được giữ.",
        "WORKER_IS_DRAINING": "Worker đang hoàn tất job trước khi dừng. Chờ trạng thái Đã dừng rồi chạy lại.",
    }
    if getattr(error, "code", None) in permission_errors:
        return permission_errors[error.code]
    if isinstance(error, urllib.error.HTTPError) and error.code in (400, 401, 403, 404):
        return "NUC chưa bật quản lý worker. Chạy lệnh cập nhật NUC đã cung cấp."
    if isinstance(error, (urllib.error.URLError, TimeoutError, ConnectionError)):
        return "Chưa kết nối được relay; worker giữ trạng thái và chờ mạng."
    return "Thao tác chưa hoàn tất (" + type(error).__name__ + "). Xem hướng dẫn Manager."


def row_values(row: dict) -> tuple:
    progress = row.get("progress") or {}
    status = progress.get("status", "")
    stale = progress and time.time() - progress.get("updated_at", 0) > 45
    active = bool(row.get("running"))
    names = {"running": "Đang làm", "waiting": "Chờ việc", "idle": "Chờ việc",
             "succeeded": "Xong", "failed": "Có lỗi", "timed_out": "Hết thời gian",
             "rejected": "Bị từ chối", "unknown": "Cần kiểm tra", "offline": "Mất kết nối",
             "delivery_pending": "Đang gửi kết quả", "delivered": "Đã gửi kết quả",
             "connecting": "Đang kết nối", "recovering": "Phục hồi kết quả"}
    if not active:
        if row.get("pending_delivery") or row.get("unresolved_claim"):
            label = "Dừng · cần đối chiếu"
        else:
            label = "Đã dừng" if row.get("desired_state") == "paused" else "Chưa chạy"
    elif row.get("desired_state") == "paused":
        label = "Đang dừng sau job"
    elif stale:
        label = "Tiến độ đã cũ"
    elif progress:
        label = names.get(status, status or "Chờ việc")
    else:
        label = "Đang chạy / bản cũ" if row.get("parent") else "Đang khởi động"
    operation = progress.get("operation") or progress.get("kind", "")
    operation = {"commands": "Chạy công cụ", "context": "Đọc 3 bộ hướng dẫn", "read": "Đọc file",
                 "write": "Ghi file", "edit": "Sửa file", "list": "Liệt kê thư mục"}.get(operation, operation)
    program = progress.get("program", "")
    if program:
        operation += " · " + program
    total = progress.get("total_steps", 0)
    done = progress.get("completed_steps", 0)
    step = progress.get("step", 0)
    counts = f"{done}/{total} xong" if total else "—"
    if total and status == "running":
        counts = f"Bước {step}/{total} · {done} xong"
    elapsed = progress.get("elapsed_seconds", 0)
    transition = row.get("mode_transition")
    if transition:
        phase = transition.get("phase", "") if isinstance(transition, dict) else transition
        label = {"requesting": "Chờ UAC", "authorized": "Đã cấp quyền", "draining": "Đợi job hoàn tất",
                 "starting": "Đang đổi chế độ", "approval_required": "Cần cấp lại Admin"}.get(phase, label)
        if isinstance(transition, dict) and transition.get("mode") == "normal":
            if phase == "requesting":
                label = "Chuẩn bị quyền thường"
            elif phase == "approval_required":
                label = "Chọn lại chế độ"
    return (row.get("display_name") or ("PC quản lý" if row.get("parent") else row["worker_id"]), row.get("workspace", ""), label, operation or "Chờ công việc mới",
            counts, f"{float(elapsed):.0f} s" if elapsed else "—", privilege_label(row))


class Dashboard:
    def __init__(self, root, manager: WorkerManager, *, supervise=True):
        import tkinter as tk
        from tkinter import ttk
        self.root, self.manager, self.supervise_enabled = root, manager, supervise
        self.messages = queue.Queue()
        self.stop_event = threading.Event()
        self.rows = {}
        self.remote_state = None
        self.last_focus = None
        self.selected_worker = None
        self.desktop_panel = None
        self.mode_pending = set()
        self.permission_buttons = {}
        self.permission_menu = None
        self.manager_handoff_pending = False
        self.action_count = 0
        self.supervisor_gate = threading.Lock()
        self.supervisor_paused = threading.Event()
        self.supervisor_idle = threading.Event()
        self.supervisor_idle.set()
        try:
            from manager_privileges import inspect_process
            self.manager_mode = inspect_process().get("mode", "unknown")
        except (ImportError, OSError, ValueError, RuntimeError):
            self.manager_mode = "unknown"
        self.ui_dir = private_directory(manager.directory / "ui")
        root.title("Techbox Manager")
        root.geometry("1340x790")
        root.minsize(1080, 690)
        root.configure(bg="#edf2f7")
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("Treeview", font=("Segoe UI", 10), rowheight=38, background="#ffffff",
                        fieldbackground="#ffffff", foreground="#172336", borderwidth=0)
        style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"), background="#e3eaf2", padding=9)
        style.map("Treeview", background=[("selected", "#d5e8ff")], foreground=[("selected", "#14233d")])
        style.configure("TButton", font=("Segoe UI", 10), padding=(12, 8))
        style.configure("Permission.TButton", font=("Segoe UI", 10, "bold"), padding=0)
        header = tk.Frame(root, bg="#13243b", padx=24, pady=22)
        header.pack(fill="x")
        tk.Label(header, text="TECHBOX  /  PERSONAL SUPER ADMIN", font=("Segoe UI", 11, "bold"),
                 fg="#7fbbff", bg="#13243b").pack(anchor="w")
        tk.Label(header, text="Một nơi theo dõi mọi dự án", font=("Segoe UI", 23, "bold"),
                 fg="white", bg="#13243b").pack(anchor="w", pady=(7, 4))
        tk.Label(header, text="Chat giao việc · Tự tạo worker theo thư mục · Theo dõi từng bước",
                 font=("Segoe UI", 11), fg="#bdcce0", bg="#13243b").pack(anchor="w")
        body = tk.Frame(root, bg="#edf2f7", padx=22, pady=16)
        body.pack(fill="both", expand=True)
        self.summary = tk.StringVar(value="Đang đọc trạng thái worker…")
        tk.Label(body, textvariable=self.summary, font=("Segoe UI", 13, "bold"),
                 bg="#edf2f7", fg="#13243b").pack(anchor="w")
        self.notice = tk.StringVar(value="Manager đang mở. Bạn có thể thu nhỏ cửa sổ này.")
        tk.Label(body, textvariable=self.notice, font=("Segoe UI", 10), bg="#edf2f7",
                 fg="#725120", wraplength=1100, justify="left").pack(anchor="w", pady=(7, 15))
        manager_bar = tk.Frame(body, bg="#edf2f7")
        manager_bar.pack(fill="x", pady=(0, 12))
        mode_name = {"normal": "Thường", "admin": "Administrator"}.get(self.manager_mode, "chưa xác minh")
        tk.Label(manager_bar, text="Quyền Manager: " + mode_name, font=("Segoe UI", 11, "bold"),
                 bg="#edf2f7", fg="#13243b").pack(side="left")
        self.manager_mode_button = ttk.Button(manager_bar,
            text="Chuyển Manager về thường" if self.manager_mode == "admin" else "Cấp Admin cho Manager",
            command=self.request_manager_mode)
        self.manager_mode_button.pack(side="left", padx=12)
        if self.manager_mode == "unknown":
            self.manager_mode_button.state(["disabled"])
        self.link_button = ttk.Button(manager_bar, text="Liên kết tài khoản", command=self.link_account_dialog)
        self.link_button.pack(side="left", padx=(0, 12))
        tk.Label(manager_bar, text="Worker mới theo quyền Manager; có thể chọn quyền riêng ở từng dòng.",
                 font=("Segoe UI", 9), bg="#edf2f7", fg="#425670").pack(side="left")
        table = tk.Frame(body, bg="white")
        table.pack(fill="both", expand=True)
        columns = ("worker", "workspace", "state", "operation", "steps", "elapsed", "privilege")
        self.tree = ttk.Treeview(table, columns=columns, show="headings", selectmode="browse")
        for col, title, width in zip(columns, ("Tên worker", "Thư mục dự án", "Trạng thái", "Đang làm / gần nhất", "Tiến độ", "Thời gian", "Quyền thực tế"),
                                     (165, 230, 140, 185, 130, 75, 190)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, minwidth=70, stretch=col in ("workspace", "operation"))
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        horizontal = ttk.Scrollbar(table, orient="horizontal", command=self.tree.xview)
        def scrolled(bar, first, last):
            bar.set(first, last)
            root.after_idle(self.update_permission_buttons)
        self.tree.configure(yscrollcommand=lambda first, last: scrolled(scroll, first, last),
                            xscrollcommand=lambda first, last: scrolled(horizontal, first, last))
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        table.rowconfigure(0, weight=1)
        table.columnconfigure(0, weight=1)
        self.tree.bind("<Configure>", lambda event: root.after_idle(self.update_permission_buttons))
        self.tree.bind("<<TreeviewSelect>>", lambda event: self.selection())
        self.details = tk.StringVar(value="Chọn một worker để xem thư mục và kết quả gần nhất.")
        tk.Label(body, textvariable=self.details, font=("Segoe UI", 10), wraplength=1090, justify="left",
                 bg="#edf2f7", fg="#425670").pack(anchor="w", pady=(12, 12))
        modes = tk.Frame(body, bg="#edf2f7")
        modes.pack(fill="x", pady=(0, 10))
        tk.Label(modes, text="Chế độ worker dự án:", font=("Segoe UI", 10), bg="#edf2f7", fg="#13243b").pack(side="left")
        self.run_mode = tk.StringVar(value="Thường")
        self.mode_choice = ttk.Combobox(modes, textvariable=self.run_mode, values=("Theo Manager", "Thường", "Administrator"),
                                       state="readonly", width=17)
        self.mode_choice.pack(side="left", padx=8)
        self.mode_button = ttk.Button(modes, text="Chạy thường", command=self.request_mode)
        self.mode_button.pack(side="left")
        self.run_mode.trace_add("write", lambda *args: self.mode_button.configure(text=self.mode_button_text()))
        tk.Label(modes, text="Admin: các lệnh của worker được chạy với quyền Administrator trên PC.",
                 font=("Segoe UI", 9), bg="#edf2f7", fg="#725120", wraplength=550, justify="left").pack(side="left", padx=12)
        buttons = tk.Frame(body, bg="#edf2f7")
        buttons.pack(fill="x")
        for text, callback in (("Thêm dự án…", self.choose_project), ("Đổi tên…", self.rename_project), ("Chạy lại", lambda: self.selected_action("start")),
                               ("Dừng sau job", lambda: self.selected_action("stop")), ("Mở thư mục", self.open_folder),
                               ("Ứng dụng trên PC…", self.open_desktop)):
            ttk.Button(buttons, text=text, command=callback).pack(side="left", padx=(0, 8))
        ttk.Button(buttons, text="Exit Manager", command=self.close).pack(side="right")
        ttk.Button(buttons, text="Thu nhỏ", command=root.iconify).pack(side="right", padx=(0, 8))
        tk.Label(body, text="Worker quản lý là pc-local. Worker dự án có định danh riêng; build/test có thể chạy song song.\n"
                 + "Một dự án dùng chung worker qua nhiều đoạn chat. Đổi tên giữ nguyên ID và nhật ký. Nút X ẩn Manager xuống khay hệ thống; chỉ Exit Manager mới thoát. Worker vẫn chạy.",
                 font=("Segoe UI", 9), fg="#60748c", bg="#edf2f7", justify="left").pack(anchor="w", pady=(14, 0))
        from manager_tray import JobTracker, Toasts, TrayIcon, TrayMenu
        self.jobs = JobTracker()
        self.tray_menu = TrayMenu(root, [("Mở Manager", self.show_window), ("Exit Manager", self.close)])
        self.toasts = Toasts(root, on_click=self.show_window)
        self.tray = TrayIcon(lambda action: self.messages.put(("tray", action)))
        self.tray.start()
        root.protocol("WM_DELETE_WINDOW", self.hide_to_tray)
        threading.Thread(target=self.monitor, daemon=True).start()
        threading.Thread(target=self.relay_monitor, daemon=True).start()
        root.after(150, self.tick)

    def relay_monitor(self):
        next_remote = next_supervise = 0.0
        while not self.stop_event.is_set():
            now = time.monotonic()
            do_supervise = False
            with self.supervisor_gate:
                if self.supervise_enabled and now >= next_supervise and not self.supervisor_paused.is_set():
                    self.supervisor_idle.clear()
                    do_supervise = True
            if do_supervise:
                next_supervise = now + 20
                try:
                    self.manager.supervise()
                except (OSError, ValueError, RuntimeError) as error:
                    self.messages.put(("notice", problem(error)))
                finally:
                    self.supervisor_idle.set()
            if now >= next_remote:
                next_remote = now + 7
                try:
                    self.remote_state = self.manager.status()
                    self.messages.put(("notice", "Relay đã kết nối. Chat có thể tạo và chọn worker theo dự án."))
                except (OSError, ValueError, RuntimeError) as error:
                    self.remote_state = None
                    self.messages.put(("notice", problem(error)))
            self.stop_event.wait(1)

    def monitor(self):
        # Local progress stays live even when HTTPS or startup checks are slow.
        while not self.stop_event.is_set():
            try:
                children = self.manager.list_local()
                parent = {"worker_id": self.manager.parent_id, "parent": True,
                          "workspace": "; ".join(self.manager.config["allowed_roots"]),
                          "running": running(self.manager.parent_state),
                          "progress": safe_json(self.manager.parent_directory / "progress.json", {})}
                if hasattr(self.manager, "parent_status"):
                    parent = self.manager.parent_status()
                remote = self.remote_state
                if remote:
                    by_id = {row["worker_id"]: row for row in remote["workers"]}
                    children = [{**by_id.get(row["worker_id"], {}), **row} for row in children]
                    parent = {**remote["manager"], **parent}
                self.messages.put(("rows", [parent, *children]))
                if parent["running"] and (not parent["progress"] or time.time() - parent["progress"].get("updated_at", 0) > 45):
                    self.messages.put(("legacy", "Worker cũ đang chạy trong PowerShell. Khi hết việc, nhấn Ctrl+C ở cửa sổ cũ một lần; Manager sẽ tự tiếp quản."))
            except (OSError, ValueError, RuntimeError) as error:
                self.messages.put(("notice", problem(error)))
            self.stop_event.wait(1)

    def tick(self):
        try:
            while True:
                kind, value = self.messages.get_nowait()
                if kind == "rows":
                    self.rows = {row["worker_id"]: row for row in value}
                    for item in self.tree.get_children():
                        if item not in self.rows:
                            self.tree.delete(item)
                    for row in value:
                        if self.tree.exists(row["worker_id"]):
                            self.tree.item(row["worker_id"], values=row_values(row))
                        else:
                            self.tree.insert("", "end", iid=row["worker_id"], values=row_values(row))
                    active = sum(bool(row.get("running")) for row in value)
                    busy = sum(row.get("progress", {}).get("status") == "running" for row in value)
                    self.notify_jobs(value)
                    self.summary.set(f"{active} worker đang chạy    ·    {max(0, len(value)-1)} dự án    ·    {busy} đang làm việc")
                    self.selection()
                elif kind == "tray":
                    if value == "exit":
                        self.close()
                        return
                    if value == "menu":
                        self.tray_menu.show(*self.root.winfo_pointerxy())
                    else:
                        self.show_window()
                elif kind == "mode_done":
                    self.mode_pending.discard(value)
                    self.selection()
                elif kind == "action_done":
                    self.action_count = max(0, self.action_count - 1)
                elif kind == "manager_handoff":
                    if value.get("ok") and value.get("handoff_id"):
                        self.close()
                        return
                    self.manager_handoff_pending = False
                    self.supervisor_paused.clear()
                    self.manager_mode_button.state(["!disabled"])
                    self.notice.set("Đã hủy đổi quyền Manager; phiên hiện tại tiếp tục chạy." if value.get("cancelled")
                                    else value.get("message", "Chưa chuyển quyền Manager. Phiên hiện tại được giữ nguyên."))
                else:
                    self.notice.set(value)
        except queue.Empty:
            pass
        self.update_permission_buttons()
        focus = safe_json(self.ui_dir / "focus.json", {})
        if focus.get("id") and focus["id"] != self.last_focus:
            self.last_focus = focus["id"]
            self.root.deiconify()
            self.root.lift()
            self.root.focus_force()
        if not self.stop_event.is_set():
            self.root.after(500, self.tick)

    def selection(self):
        selected = self.tree.selection()
        if selected and selected[0] in self.rows:
            row = self.rows[selected[0]]
            progress = row.get("progress", {})
            last = progress.get("job_status") or progress.get("status", "chưa có")
            source = "theo Manager" if row.get("mode_source", "manager") == "manager" else "chọn riêng"
            self.details.set(f"{row.get('workspace', '')}\nID: {row['worker_id']}  ·  Quyền: {privilege_label(row)} ({source})  ·  Kết quả gần nhất: {last}")
            if self.selected_worker != selected[0]:
                self.selected_worker = selected[0]
                self.run_mode.set("Theo Manager" if row.get("mode_source", "manager") == "manager" else
                                  "Administrator" if row.get("run_mode") == "admin" else "Thường")
            disabled = row.get("parent") or selected[0] in self.mode_pending or self.manager_handoff_pending
            self.mode_button.state(["disabled"] if disabled else ["!disabled"])
            self.mode_choice.configure(state="disabled" if disabled else "readonly")

    def action(self, function, *, mode_worker=None):
        self.action_count = getattr(self, "action_count", 0) + 1
        self.notice.set("Đang xử lý…")
        def execute():
            try:
                result = function()
                if isinstance(result, dict) and result.get("cancelled"):
                    message = "Bạn đã hủy cấp quyền. Worker trước đó được giữ nguyên."
                elif isinstance(result, dict) and result.get("needs_approval"):
                    message = "Worker đang chờ cấp quyền. Chọn dự án, chọn chế độ rồi bấm Xin quyền Admin hoặc Chạy thường."
                elif isinstance(result, dict) and result.get("ok") is False:
                    message = "Yêu cầu chưa hoàn tất. Xem trạng thái worker trước khi giao việc tiếp."
                else:
                    message = "Đã nhận yêu cầu. Bảng trạng thái hiển thị tiến độ và quyền thực tế của worker."
                self.messages.put(("notice", message))
            except (OSError, ValueError, RuntimeError) as error:
                self.messages.put(("notice", problem(error)))
            finally:
                if mode_worker:
                    self.messages.put(("mode_done", mode_worker))
                self.messages.put(("action_done", None))
        threading.Thread(target=execute, daemon=True).start()

    def choose_project(self):
        if self.manager_handoff_pending:
            self.notice.set("Manager đang đổi quyền. Chờ phiên mới mở rồi tạo dự án.")
            return
        from tkinter import filedialog, simpledialog
        folder = filedialog.askdirectory(title="Chọn hoặc tạo thư mục dự án", initialdir=self.manager.config["allowed_roots"][0])
        if not folder:
            return
        name = simpledialog.askstring("Tên worker", "Tên dễ nhớ cho worker của dự án này:",
                                      initialvalue=Path(folder).name, parent=self.root)
        if name is not None:
            self.action(lambda: self.manager.create(Path(folder), authorize=True, display_name=name))

    def rename_project(self):
        from tkinter import simpledialog
        selected = self.tree.selection()
        if not selected or selected[0] == self.manager.parent_id or self.manager_handoff_pending:
            self.notice.set("Chọn worker dự án để đổi tên.")
            return
        worker_id = selected[0]
        row = self.rows[worker_id]
        name = simpledialog.askstring("Đổi tên worker", "Tên mới (giữ nguyên ID, thư mục và nhật ký):",
                                      initialvalue=row.get("display_name") or Path(row["workspace"]).name,
                                      parent=self.root)
        if name is not None:
            self.action(lambda: self.manager.rename(worker_id, name))

    def link_account_dialog(self):
        if self.manager_handoff_pending:
            self.notice.set("Manager đang đổi quyền. Chờ phiên mới mở rồi liên kết tài khoản.")
            return
        import socket
        from tkinter import simpledialog
        code = simpledialog.askstring(
            "Liên kết tài khoản",
            "Dán mã liên kết 1 lần tạo trên trang Web (Bảng điều khiển):",
            parent=self.root,
        )
        if not code or not code.strip():
            return
        default_name = socket.gethostname() or "My PC"
        name = simpledialog.askstring(
            "Tên PC", "Tên hiển thị của PC này trên Web:",
            initialvalue=default_name, parent=self.root,
        )
        if name is None:
            return
        default_url = self.manager.config.get("relay_url") or "https://mcp.techboxcorp.id.vn"
        relay_url = simpledialog.askstring(
            "Địa chỉ Relay", "Relay URL (mặc định giữ nguyên):",
            initialvalue=default_url, parent=self.root,
        )
        if not relay_url or not relay_url.strip():
            return
        self.action(lambda: self.manager.relink(relay_url.strip(), code.strip(), name.strip()))

    def selected_action(self, name):
        if self.manager_handoff_pending:
            self.notice.set("Manager đang đổi quyền; chờ phiên mới mở.")
            return
        selected = self.tree.selection()
        if not selected:
            return
        worker_id = selected[0]
        if worker_id == self.manager.parent_id:
            self.notice.set("pc-local là worker quản lý. Dùng các nút này cho worker dự án.")
            return
        self.action(lambda: getattr(self.manager, name)(worker_id))

    def open_folder(self):
        selected = self.tree.selection()
        if not selected:
            return
        row = self.rows[selected[0]]
        path = self.manager.config["allowed_roots"][0] if row.get("parent") else row["workspace"]
        if os.name == "nt":
            os.startfile(path)

    def mode_button_text(self):
        if self.run_mode.get() == "Theo Manager":
            return "Theo quyền Manager"
        if self.run_mode.get() == "Administrator":
            return "Chạy Admin" if self.manager_mode == "admin" else "Xin quyền Admin"
        return "Chạy thường"

    def request_mode(self, worker_id=None, mode=None):
        selected = (worker_id,) if worker_id else self.tree.selection()
        if not selected or selected[0] == self.manager.parent_id:
            self.notice.set("Chọn một worker dự án để đổi chế độ chạy.")
            return
        worker_id = selected[0]
        if getattr(self, "manager_handoff_pending", False):
            self.notice.set("Manager đang đổi quyền; chờ phiên mới mở.")
            return
        if worker_id in self.mode_pending:
            self.notice.set("Yêu cầu đổi quyền của worker này đang được xử lý.")
            return
        mode = mode or {"Administrator": "admin", "Theo Manager": "inherit"}.get(self.run_mode.get(), "normal")
        self.mode_pending.add(worker_id)
        self.selection()
        if mode == "inherit":
            self.action(lambda: self.manager.inherit_mode(worker_id), mode_worker=worker_id)
        else:
            self.action(lambda: self.manager.change_mode(worker_id, mode), mode_worker=worker_id)

    def update_permission_buttons(self):
        if self.stop_event.is_set():
            return
        from tkinter import ttk
        visible = set()
        for worker_id, row in self.rows.items():
            if row.get("parent"):
                continue
            box = self.tree.bbox(worker_id, "privilege")
            if not box:
                continue
            x, y, width, height = box
            right = min(x + width, self.tree.winfo_width() - 2)
            if right - max(x, 0) < 38:
                continue
            visible.add(worker_id)
            if worker_id not in self.permission_buttons:
                self.permission_buttons[worker_id] = ttk.Button(self.tree, text="↕", style="Permission.TButton",
                    command=lambda wid=worker_id: self.open_permission_menu(wid))
            button = self.permission_buttons[worker_id]
            button.place(x=right-36, y=y+5, width=30, height=max(20, height-10))
            pending = worker_id in self.mode_pending or self.manager_handoff_pending
            button.state(["disabled"] if pending else ["!disabled"])
        for worker_id, button in list(self.permission_buttons.items()):
            if worker_id not in self.rows:
                button.destroy()
                del self.permission_buttons[worker_id]
            elif worker_id not in visible:
                button.place_forget()

    def open_permission_menu(self, worker_id):
        if worker_id not in self.rows or worker_id in self.mode_pending or self.manager_handoff_pending:
            return
        import tkinter as tk
        if self.permission_menu:
            self.permission_menu.destroy()
        self.tree.selection_set(worker_id)
        self.selection()
        menu = self.permission_menu = tk.Menu(self.root, tearoff=False)
        for label, mode in (("Theo quyền Manager", "inherit"), ("Chạy thường", "normal"), ("Chạy Administrator", "admin")):
            menu.add_command(label=label, command=lambda value=mode: self.request_mode(worker_id, value))
        button = self.permission_buttons[worker_id]
        try:
            menu.tk_popup(button.winfo_rootx(), button.winfo_rooty()+button.winfo_height())
        finally:
            menu.grab_release()

    def request_manager_mode(self):
        if self.manager_handoff_pending:
            return
        if self.action_count or self.mode_pending or (self.desktop_panel and self.desktop_panel.busy):
            self.notice.set("Chờ thao tác quản lý đang xử lý hoàn tất rồi đổi quyền Manager. Các job của worker vẫn tiếp tục.")
            return
        if self.manager_mode not in ("normal", "admin"):
            self.notice.set("Chưa xác minh được quyền Manager; chưa yêu cầu chuyển chế độ.")
            return
        target = "normal" if self.manager_mode == "admin" else "admin"
        self.manager_handoff_pending = True
        self.manager_mode_button.state(["disabled"])
        with self.supervisor_gate:
            self.supervisor_paused.set()
        self.notice.set("Đang chuẩn bị đổi quyền Manager. Xác nhận hộp thoại Windows nếu được yêu cầu.")
        def prepare():
            try:
                if not self.supervisor_idle.wait(20):
                    raise RuntimeError("Manager supervision is still busy")
                from manager_privileges import prepare_manager_mode
                result = prepare_manager_mode(self.manager.config_path, self.manager.directory, target)
            except (OSError, ValueError, RuntimeError) as error:
                result = {"ok": False, "message": problem(error)}
            self.messages.put(("manager_handoff", result))
        threading.Thread(target=prepare, daemon=True).start()

    def open_desktop(self):
        if getattr(self, "manager_handoff_pending", False):
            self.notice.set("Manager đang đổi quyền; chờ phiên mới mở.")
            return
        from manager_desktop import DesktopPanel
        selected = self.tree.selection()
        row = self.rows.get(selected[0], {}) if selected else {}
        workspace = Path(row.get("workspace") if row and not row.get("parent")
                         else self.manager.config["allowed_roots"][0]).resolve(strict=True)
        if self.desktop_panel and not self.desktop_panel.closed:
            if self.desktop_panel.workspace == workspace:
                self.desktop_panel.window.deiconify()
                self.desktop_panel.window.lift()
                return
            if self.desktop_panel.busy:
                self.notice.set("Cửa sổ ứng dụng đang xử lý cho " + str(self.desktop_panel.workspace) + ". Chờ hoàn tất rồi đổi dự án.")
                return
            self.desktop_panel.close()
        self.desktop_panel = DesktopPanel(self.root, workspace, manager_mode=self.manager_mode)

    def notify_jobs(self, rows):
        from manager_tray import RUNNING
        for event in self.jobs.update(rows):
            if event["state"] == RUNNING:
                detail = "Đang chạy · job " + event["job_id"][:8]
            else:
                detail = {"succeeded": "Hoàn tất", "failed": "Có lỗi", "timed_out": "Hết thời gian",
                          "rejected": "Bị từ chối"}.get(event["outcome"], "Chưa rõ kết quả")
                detail += " · job " + event["job_id"][:8]
                if event.get("elapsed"):
                    detail += f" · {float(event['elapsed']):.0f} s"
            self.toasts.show((event["worker_id"], event["job_id"]), event["state"], event["name"], detail)

    def show_window(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def hide_to_tray(self):
        # Only the window hides; workers and jobs keep running.
        if self.tray.active:
            self.root.withdraw()
        else:
            self.root.iconify()

    def close(self):
        self.stop_event.set()
        tray, toasts = getattr(self, "tray", None), getattr(self, "toasts", None)
        if tray:
            tray.stop()
        if toasts:
            toasts.close()
        if self.desktop_panel and not self.desktop_panel.closed:
            self.desktop_panel.close()
        self.root.destroy()


def install_launcher(desktop: Path, parent_config: Path = DEFAULT_CONFIG) -> Path:
    if os.name != "nt" or not desktop.is_dir():
        raise ValueError("Use the existing Windows Desktop directory")
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    if not pythonw.is_file():
        raise ValueError("pythonw.exe is unavailable")
    # Fixed executable/file arguments only. No credentials or task commands.
    quote = lambda path: '"' + str(path).replace('%', '%%') + '"'
    content = ("@echo off\r\nsetlocal\r\nchcp 65001 >nul\r\ntitle Techbox Manager\r\n"
               + "if not exist " + quote(pythonw) + " (echo Python 3.12 is unavailable. & pause & exit /b 1)\r\n"
               + "start \"\" " + quote(pythonw) + " -X utf8 " + quote(SOURCE / "manager_ui.py")
               + " --parent-config " + quote(parent_config) + "\r\nexit /b\r\n")
    target = desktop / "Techbox Manager.bat"
    payload = content.encode("utf-8")
    if target.exists():
        if target.read_bytes() != payload:
            raise ValueError("Desktop launcher already has different contents; it was preserved")
    else:
        with target.open("xb") as stream:
            stream.write(payload)
    return target


def run_manager(parent_config: Path, data_dir: Path | None = None, *, ui_lock=None):
    """Run the GUI; a handoff helper retains ownership of its passed UI lock."""
    import tkinter as tk
    manager = WorkerManager(parent_config, data_dir)
    ui_dir = private_directory(manager.directory / "ui")
    owned_lock = None
    if ui_lock is None:
        owned_lock = WorkerLock(ui_dir)
        try:
            owned_lock.__enter__()
        except RuntimeError:
            atomic_json(ui_dir / "focus.json", {"id": uuid.uuid4().hex})
            return
    try:
        manager.register_manager()
        root = tk.Tk()
        from manager_tray import ICON
        try:
            root.iconbitmap(default=str(ICON))  # title bar, taskbar and child windows
        except tk.TclError:
            pass  # keep Tk's default icon rather than failing to open the Manager
        Dashboard(root, manager)
        root.after_idle(root.deiconify)
        root.mainloop()
    finally:
        if owned_lock is not None:
            owned_lock.__exit__(None, None, None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent-config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--install-launcher", type=Path, metavar="DESKTOP")
    args = parser.parse_args()
    if args.install_launcher:
        print(json.dumps({"launcher": str(install_launcher(args.install_launcher, args.parent_config))}))
        return
    import tkinter as tk
    from tkinter import messagebox
    try:
        run_manager(args.parent_config, args.data_dir)
    except (OSError, ValueError, RuntimeError) as error:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Techbox Manager", problem(error))
        root.destroy()
        raise SystemExit(1)


if __name__ == "__main__":
    main()

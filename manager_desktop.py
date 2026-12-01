"""Local application controls using the same verified desktop adapter as chat."""
from __future__ import annotations

import json
from pathlib import Path
import queue
import threading
import time

from pc_control import ControlError, execute


def desktop_problem(error: Exception) -> str:
    code = str(error)
    messages = {
        "DESKTOP_BUSY": "Một worker khác đang dùng màn hình. Thử lại khi thao tác đó hoàn tất.",
        "TARGET_CHANGED_INSPECT_AGAIN": "Cửa sổ đã thay đổi. Bấm Làm mới rồi chọn lại.",
        "TARGET_EXPIRED": "Thông tin cửa sổ đã cũ. Bấm Làm mới rồi chọn lại.",
        "FOREGROUND_CHANGED": "Cửa sổ chưa ở phía trước. Chọn Đưa lên trước rồi thử lại.",
        "PASSWORD_CONTROL_REFUSED": "Ô mật khẩu được bảo vệ; hãy nhập trực tiếp trên máy.",
        "NATIVE_OPERATION_FAILED": "Windows chưa thực hiện được thao tác. Kiểm tra quyền và cửa sổ đích.",
    }
    if "expired" in code.lower():
        return "Thông tin cửa sổ đã cũ. Bấm Làm mới rồi chọn lại."
    return messages.get(code, "Chưa hoàn tất: " + (code[:160] if isinstance(error, ControlError)
                                                  else type(error).__name__))


class DesktopPanel:
    def __init__(self, parent, workspace: Path, *, executor=execute, manager_mode="unknown"):
        import tkinter as tk
        from tkinter import ttk
        self.workspace = Path(workspace).resolve(strict=True)
        self.executor = executor
        self.results = queue.Queue()
        self.busy = False
        self.closed = False
        self.windows = {}
        self.apps = {}
        self.controls = []
        self.window = tk.Toplevel(parent)
        self.window.title("Techbox · Ứng dụng trên PC")
        self.window.geometry("1000x650")
        self.window.minsize(780, 500)
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        outer = ttk.Frame(self.window, padding=16)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="Ứng dụng và cửa sổ", font=("Segoe UI", 17, "bold")).pack(anchor="w")
        mode_name = {"normal": "Thường", "admin": "Administrator"}.get(manager_mode, "chưa xác minh")
        ttk.Label(outer, text="Quyền phiên Manager: " + mode_name + ". Chat có thể dùng worker Admin đã được bạn cấp quyền.",
                  wraplength=950).pack(anchor="w", pady=(4, 10))
        ttk.Label(outer, text="Thư mục lưu ảnh: " + str(self.workspace), wraplength=950).pack(anchor="w", pady=(0, 10))
        search = ttk.Frame(outer)
        search.pack(fill="x")
        ttk.Label(search, text="Tìm tên ứng dụng / cửa sổ").pack(side="left")
        self.match = tk.StringVar()
        self.search_entry = ttk.Entry(search, textvariable=self.match)
        self.search_entry.pack(side="left", fill="x", expand=True, padx=10)
        self.search_entry.bind("<Return>", lambda event: self.refresh())
        self.button(search, "Làm mới", self.refresh).pack(side="left")
        notebook = ttk.Notebook(outer)
        notebook.pack(fill="both", expand=True, pady=12)
        windows = ttk.Frame(notebook, padding=8)
        apps = ttk.Frame(notebook, padding=8)
        detail = ttk.Frame(notebook, padding=8)
        notebook.add(windows, text="Cửa sổ đang mở")
        notebook.add(apps, text="Ứng dụng đã cài")
        notebook.add(detail, text="Kết quả tại máy")
        self.window_tree = self.table(windows, ("title", "process", "pid"),
                                      ("Tiêu đề", "Tiến trình", "PID"), (520, 180, 80))
        buttons = ttk.Frame(windows)
        buttons.pack(fill="x", pady=(10, 0))
        for label, action in (("Đưa lên trước", "focus"), ("Đọc cấu trúc", "inspect"),
                              ("Lưu ảnh local", "screenshot"), ("Yêu cầu đóng", "close")):
            self.button(buttons, label, lambda op=action: self.window_action(op)).pack(side="left", padx=(0, 6))
        self.app_tree = self.table(apps, ("name", "app_id"), ("Ứng dụng", "App ID"), (280, 500))
        app_buttons = ttk.Frame(apps)
        app_buttons.pack(fill="x", pady=(10, 0))
        self.button(app_buttons, "Mở ứng dụng", self.launch_app).pack(side="left")
        self.button(app_buttons, "Chọn file .exe…", self.choose_executable).pack(side="left", padx=8)
        self.output = tk.Text(detail, wrap="word", font=("Consolas", 10), state="disabled")
        scrollbar = ttk.Scrollbar(detail, orient="vertical", command=self.output.yview)
        self.output.configure(yscrollcommand=scrollbar.set)
        self.output.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.status = tk.StringVar(value="Bấm Làm mới để đọc danh sách từ PC.")
        ttk.Label(outer, textvariable=self.status, wraplength=950).pack(anchor="w")
        ttk.Label(outer, text="Ảnh và kết quả ở cửa sổ này được giữ tại PC. Đóng ứng dụng vẫn tuân theo hộp thoại lưu của ứng dụng.",
                  wraplength=950).pack(anchor="w", pady=(8, 0))
        self.window.after(100, self.tick)
        self.refresh()

    def button(self, parent, text, callback):
        from tkinter import ttk
        button = ttk.Button(parent, text=text, command=callback)
        self.controls.append(button)
        return button

    @staticmethod
    def table(parent, columns, titles, widths):
        from tkinter import ttk
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse")
        for column, title, width in zip(columns, titles, widths):
            tree.heading(column, text=title)
            tree.column(column, width=width, minwidth=60)
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        return tree

    def submit(self, request, *, executor=None):
        if self.busy or self.closed:
            return
        self.busy = True
        execute_request = executor or self.executor
        self.status.set("Đang thực hiện trên PC…")
        for button in self.controls:
            button.state(["disabled"])
        def run():
            try:
                self.results.put((request["operation"], execute_request(request, self.workspace), None))
            except (ControlError, OSError, ValueError, RuntimeError) as error:
                self.results.put((request["operation"], None, error))
        threading.Thread(target=run, daemon=True).start()

    def refresh(self):
        self.submit({"operation": "inventory", "match": self.match.get().strip(), "limit": 80})

    def launch_app(self):
        selected = self.app_tree.selection()
        if selected and selected[0] in self.apps:
            self.submit({"operation": "launch", "app_id": self.apps[selected[0]]["AppID"]})
        else:
            self.status.set("Chọn một ứng dụng trong danh sách.")

    def choose_executable(self):
        from tkinter import filedialog
        path = filedialog.askopenfilename(parent=self.window, title="Chọn ứng dụng", filetypes=[("Ứng dụng Windows", "*.exe")])
        if path:
            self.submit({"operation": "launch", "executable": path})

    def window_action(self, operation):
        selected = self.window_tree.selection()
        if not selected or selected[0] not in self.windows:
            self.status.set("Chọn một cửa sổ trong danh sách.")
            return
        target = dict(self.windows[selected[0]])
        if operation == "inspect":
            self.submit({"operation": operation, "hwnd": target["hwnd"], "pid": target["pid"],
                         "max_nodes": 60, "max_depth": 6})
        else:
            request = {"operation": operation, "target": target}
            if operation == "screenshot":
                # Focus returns a fresh identity; the second operation rechecks it.
                request["path"] = str(self.workspace / ("window-" + time.strftime("%Y%m%d-%H%M%S")
                                                       + "-" + str(time.time_ns())[-6:] + ".png"))
                self.submit_capture(request)
            else:
                self.submit(request)

    def submit_capture(self, request):
        # Keep the two desktop calls serialized through the same submit queue.
        original = self.executor
        def capture(data, workspace):
            focused = original({"operation": "focus", "target": data["target"]}, workspace)
            if self.closed:
                raise ControlError("Panel was closed; screenshot was not started")
            return original(dict(data, target=focused["result"]["target"]), workspace)
        self.submit(request, executor=capture)

    def tick(self):
        if self.closed:
            return
        try:
            while True:
                operation, report, error = self.results.get_nowait()
                self.busy = False
                for button in self.controls:
                    button.state(["!disabled"])
                if error:
                    self.status.set(desktop_problem(error))
                    continue
                result = report["result"]
                if isinstance(result.get("target"), dict):
                    target = result["target"]
                    key = str(target["hwnd"])
                    if key in self.windows:
                        self.windows[key] = {**self.windows[key], **target}
                if operation == "inventory":
                    self.windows = {str(row["hwnd"]): row for row in result["windows"]}
                    self.apps = {str(index): row for index, row in enumerate(result["apps"])}
                    for tree in (self.window_tree, self.app_tree):
                        for item in tree.get_children():
                            tree.delete(item)
                    for item, row in self.windows.items():
                        self.window_tree.insert("", "end", iid=item, values=(row["title"], row["process"], row["pid"]))
                    for item, row in self.apps.items():
                        self.app_tree.insert("", "end", iid=item, values=(row["Name"], row["AppID"]))
                    self.status.set(f"{len(self.windows)} cửa sổ · {len(self.apps)} ứng dụng. Dùng ô tìm khi danh sách chưa đủ.")
                elif operation == "focus":
                    self.status.set("Đã đưa cửa sổ lên trước.")
                elif operation == "screenshot":
                    self.status.set("Đã lưu tại PC: " + result["path"])
                elif operation == "close":
                    self.status.set("Đã gửi yêu cầu đóng. Kiểm tra hộp thoại lưu nếu có; bấm Làm mới để xem trạng thái.")
                elif operation == "launch":
                    self.status.set("Đã gửi yêu cầu mở ứng dụng. Bấm Làm mới để tìm cửa sổ thực tế.")
                else:
                    self.status.set("Đã đọc cấu trúc. Xem tab Kết quả tại máy.")
                self.output.configure(state="normal")
                self.output.delete("1.0", "end")
                self.output.insert("end", json.dumps(report, ensure_ascii=False, indent=2))
                self.output.configure(state="disabled")
        except queue.Empty:
            pass
        self.window.after(150, self.tick)

    def close(self):
        self.closed = True
        self.window.destroy()

"""System-tray icon and bottom-right job notices for the Manager window.

Only observes worker progress snapshots; it never starts, stops or changes a
worker or job. Notices show the real state (RUNNING / DONE / FAILED), with no
percentage or estimated progress.
"""
from __future__ import annotations

from pathlib import Path

RUNNING, DONE, FAILED = "RUNNING", "DONE", "FAILED"
ICON = Path(__file__).resolve().with_name("techbox_manager.ico")


class JobTracker:
    """Turns successive worker rows into job start/finish events.

    The first update is a silent baseline so reopening the Manager does not
    replay old results; a job already running then still reports its finish.
    """

    def __init__(self):
        self.seen: dict | None = None

    def update(self, rows) -> list[dict]:
        baseline = self.seen is None
        previous = self.seen or {}
        current = dict(previous)
        events = []
        for row in rows:
            worker_id = row.get("worker_id")
            progress = row.get("progress") or {}
            job_id = progress.get("job_id")
            if not worker_id or not job_id:
                continue
            outcome = progress.get("job_status")
            state = None if not outcome else DONE if outcome == "succeeded" else FAILED
            current[worker_id] = (job_id, state)
            if baseline or previous.get(worker_id) == (job_id, state):
                continue
            events.append({"worker_id": worker_id, "job_id": job_id, "state": state or RUNNING,
                           "outcome": outcome or "running",
                           "name": row.get("display_name") or ("PC quản lý" if row.get("parent") else worker_id),
                           "elapsed": progress.get("elapsed_seconds") if state else None})
        self.seen = current
        return events


def work_area(root):
    """(left, top, right, bottom) of the desktop excluding the taskbar."""
    try:
        import ctypes
        from ctypes import wintypes
        rect = wintypes.RECT()
        if ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rect), 0):  # SPI_GETWORKAREA
            return rect.left, rect.top, rect.right, rect.bottom
    except (OSError, AttributeError):
        pass
    return 0, 0, root.winfo_screenwidth(), root.winfo_screenheight() - 48


class Toasts:
    """Always-on-top notices stacked in the bottom-right corner; each hides itself."""
    WIDTH, HEIGHT, GAP, MARGIN, LIMIT = 320, 78, 8, 14, 5
    COLORS = {RUNNING: "#1f6feb", DONE: "#1a7f37", FAILED: "#cf222e"}

    def __init__(self, root, on_click=None):
        self.root, self.on_click = root, on_click
        self.items: dict = {}

    def show(self, key, state: str, title: str, detail: str, seconds: float = 5):
        import tkinter as tk
        color = self.COLORS.get(state, "#425670")
        item = self.items.pop(key, None)
        if item is None:
            while len(self.items) >= self.LIMIT:
                self.hide(next(iter(self.items)))
            window = tk.Toplevel(self.root)
            window.overrideredirect(True)
            window.attributes("-topmost", True)
            bar = tk.Frame(window, width=6)
            bar.pack(side="left", fill="y")
            body = tk.Frame(window, bg="#13243b", padx=12, pady=8)
            body.pack(side="left", fill="both", expand=True)
            labels = (tk.Label(body, font=("Segoe UI", 12, "bold"), bg="#13243b", anchor="w"),
                      tk.Label(body, font=("Segoe UI", 10, "bold"), fg="white", bg="#13243b", anchor="w"),
                      tk.Label(body, font=("Segoe UI", 9), fg="#bdcce0", bg="#13243b", anchor="w"))
            for widget in (window, bar, body, *labels):
                widget.bind("<Button-1>", lambda event, k=key: self.clicked(k))
            for label in labels:
                label.pack(fill="x")
            item = {"window": window, "bar": bar, "labels": labels, "timer": None}
        elif item["timer"]:
            self.root.after_cancel(item["timer"])
        self.items[key] = item  # newest notice sits lowest
        item["bar"].configure(bg=color)
        for label, text in zip(item["labels"], (state, title[:60], detail[:80])):
            label.configure(text=text)
        item["labels"][0].configure(fg=color)
        item["timer"] = self.root.after(int(seconds * 1000), lambda k=key: self.hide(k))
        self.layout()

    def layout(self):
        left, top, right, bottom = work_area(self.root)
        y = bottom - self.MARGIN
        for item in reversed(list(self.items.values())):
            y -= self.HEIGHT
            item["window"].geometry(f"{self.WIDTH}x{self.HEIGHT}+{right - self.WIDTH - self.MARGIN}+{max(top, y)}")
            y -= self.GAP

    def clicked(self, key):
        self.hide(key)
        if self.on_click:
            self.on_click()

    def hide(self, key):
        item = self.items.pop(key, None)
        if item is None:
            return
        if item["timer"]:
            self.root.after_cancel(item["timer"])
        item["window"].destroy()
        self.layout()

    def close(self):
        for key in list(self.items):
            self.hide(key)


class TrayMenu:
    """Rounded, light tray menu drawn with Tk (native Windows 10 menus cannot be styled)."""
    WIDTH, ROW, PAD, RADIUS = 230, 46, 10, 14
    KEY = "#ff00fe"  # transparent outside the rounded corners

    def __init__(self, root, entries):
        self.root, self.entries = root, entries
        self.window = None
        self.items = []
        self.had_focus = False

    @property
    def visible(self):
        return self.window is not None

    def show(self, x, y):
        import tkinter as tk
        self.hide()
        width, height = self.WIDTH, self.PAD * 2 + self.ROW * len(self.entries)
        window = self.window = tk.Toplevel(self.root)
        window.overrideredirect(True)
        window.attributes("-topmost", True)
        window.configure(bg=self.KEY)
        try:
            window.attributes("-transparentcolor", self.KEY)
        except tk.TclError:
            pass
        canvas = tk.Canvas(window, width=width, height=height, bg=self.KEY, highlightthickness=0)
        canvas.pack()
        r, w, h = self.RADIUS, width - 1, height - 1
        corners = (r, 0, w - r, 0, w, 0, w, r, w, h - r, w, h, w - r, h, r, h, 0, h, 0, h - r, 0, r, 0, 0)
        canvas.create_polygon(corners, smooth=True, fill="white", outline="#d5dbe3")
        self.items = []
        for index, (text, action) in enumerate(self.entries):
            item = tk.Label(canvas, text=text, anchor="w", padx=26, bg="white", fg="#1b2430",
                            font=("Segoe UI", 12), cursor="hand2")
            canvas.create_window(6, self.PAD + index * self.ROW, anchor="nw", window=item,
                                 width=width - 12, height=self.ROW)
            item.bind("<Enter>", lambda event, label=item: label.configure(bg="#eef2f8"))
            item.bind("<Leave>", lambda event, label=item: label.configure(bg="white"))
            item.bind("<ButtonRelease-1>", lambda event, run=action: self.choose(run))
            self.items.append(item)
        left, top, right, bottom = work_area(self.root)
        px = max(left, min(x, right - width - 4))
        py = y - height if y - height >= top else y
        py = max(top, min(py, bottom - height))
        window.geometry(f"{width}x{height}+{px}+{py}")
        self.had_focus = False
        window.bind("<Escape>", lambda event: self.hide())
        window.bind("<FocusIn>", lambda event: setattr(self, "had_focus", True))
        window.bind("<FocusOut>", lambda event: self.hide() if self.had_focus else None)
        window.focus_force()

    def choose(self, action):
        self.hide()
        action()

    def hide(self):
        if self.window is not None:
            window, self.window, self.items = self.window, None, []
            window.destroy()


class TrayIcon:
    """Win32 notification-area icon on its own thread.

    ``callback`` receives "show" (left click) or "menu" (right click) on the tray
    thread; the Manager only queues it, so Tk is touched from the Tk thread alone.
    """
    WM_TRAY = 0x0400 + 20

    def __init__(self, callback, tooltip="Techbox Manager"):
        import threading
        self.callback, self.tooltip = callback, tooltip
        self.hwnd = None
        self.active = False
        self.custom_icon = False
        self.messages_allowed = False
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, name="manager-tray", daemon=True)

    def start(self, timeout=5.0) -> bool:
        import os
        if os.name != "nt":
            return False
        self.thread.start()
        self.ready.wait(timeout)
        return self.active

    def stop(self):
        if self.hwnd and self.thread.is_alive():
            self.user32.PostMessageW(self.hwnd, 0x0010, 0, 0)  # WM_CLOSE
            self.thread.join(3)
        self.active = False

    def _run(self):
        try:
            self._loop()
        except Exception:
            self.active = False
        finally:
            self.ready.set()

    def _loop(self):
        import ctypes
        import os
        import sys
        from ctypes import wintypes
        lresult = ctypes.c_ssize_t
        wndproc = ctypes.WINFUNCTYPE(lresult, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", wndproc), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                        ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                        ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]

        class NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
                        ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HICON),
                        ("szTip", wintypes.WCHAR * 128), ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD),
                        ("szInfo", wintypes.WCHAR * 256), ("uVersion", wintypes.UINT),
                        ("szInfoTitle", wintypes.WCHAR * 64), ("dwInfoFlags", wintypes.DWORD),
                        ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", wintypes.HICON)]

        user32 = self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        signatures = {
            (user32, "DefWindowProcW"): ((wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM), lresult),
            (user32, "CreateWindowExW"): ((wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                           ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                           wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID), wintypes.HWND),
            (user32, "RegisterClassW"): ((ctypes.POINTER(WNDCLASSW),), wintypes.ATOM),
            (user32, "UnregisterClassW"): ((wintypes.LPCWSTR, wintypes.HINSTANCE), wintypes.BOOL),
            (user32, "PostMessageW"): ((wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM), wintypes.BOOL),
            (user32, "DestroyWindow"): ((wintypes.HWND,), wintypes.BOOL),
            (user32, "LoadIconW"): ((wintypes.HINSTANCE, ctypes.c_void_p), wintypes.HICON),
            (user32, "LoadImageW"): ((wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int,
                                      ctypes.c_int, wintypes.UINT), wintypes.HANDLE),
            (user32, "GetSystemMetrics"): ((ctypes.c_int,), ctypes.c_int),
            (user32, "ChangeWindowMessageFilterEx"): ((wintypes.HWND, wintypes.UINT, wintypes.DWORD, ctypes.c_void_p),
                                                       wintypes.BOOL),
            (user32, "SetForegroundWindow"): ((wintypes.HWND,), wintypes.BOOL),
            (user32, "RegisterWindowMessageW"): ((wintypes.LPCWSTR,), wintypes.UINT),
            (user32, "GetMessageW"): ((ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT),
                                      ctypes.c_int),
            (user32, "TranslateMessage"): ((ctypes.POINTER(wintypes.MSG),), wintypes.BOOL),
            (user32, "DispatchMessageW"): ((ctypes.POINTER(wintypes.MSG),), lresult),
            (user32, "PostQuitMessage"): ((ctypes.c_int,), None),
            (shell32, "Shell_NotifyIconW"): ((wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)), wintypes.BOOL),
            (shell32, "ExtractIconW"): ((wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT), wintypes.HICON),
            (kernel32, "GetModuleHandleW"): ((wintypes.LPCWSTR,), wintypes.HMODULE),
        }
        for (library, name), (arguments, result) in signatures.items():
            function = getattr(library, name)
            function.argtypes, function.restype = arguments, result

        hinstance = kernel32.GetModuleHandleW(None)
        taskbar_created = user32.RegisterWindowMessageW("TaskbarCreated")
        # Small-icon size follows the display scale (16 px at 100 %, 20/24 px when scaled).
        icon = user32.LoadImageW(None, str(ICON), 1, user32.GetSystemMetrics(49),  # IMAGE_ICON, SM_CXSMICON
                                 user32.GetSystemMetrics(50), 0x0010) if ICON.is_file() else None  # LR_LOADFROMFILE
        self.custom_icon = bool(icon)
        if not icon:
            icon = shell32.ExtractIconW(hinstance, sys.executable, 0)
        if not icon or icon == 1:
            icon = user32.LoadIconW(None, ctypes.c_void_p(32512))  # IDI_APPLICATION
        data = NOTIFYICONDATAW(cbSize=ctypes.sizeof(NOTIFYICONDATAW), uID=1,
                               uFlags=0x1 | 0x2 | 0x4,  # NIF_MESSAGE | NIF_ICON | NIF_TIP
                               uCallbackMessage=self.WM_TRAY, hIcon=icon, szTip=self.tooltip[:127])

        def procedure(hwnd, message, wparam, lparam):
            try:
                if message == self.WM_TRAY:
                    event = lparam & 0xFFFF
                    if event in (0x0202, 0x0203):  # left click / double click
                        self.callback("show")
                    elif event == 0x0205:  # right click
                        # Foreground rights let the Tk menu take focus and close on outside clicks.
                        user32.SetForegroundWindow(hwnd)
                        self.callback("menu")
                    return 0
                if taskbar_created and message == taskbar_created:
                    shell32.Shell_NotifyIconW(0, ctypes.byref(data))  # re-add after Explorer restarts
                    return 0
                if message == 0x0010:  # WM_CLOSE
                    user32.DestroyWindow(hwnd)
                    return 0
                if message == 0x0002:  # WM_DESTROY
                    shell32.Shell_NotifyIconW(2, ctypes.byref(data))  # NIM_DELETE
                    user32.PostQuitMessage(0)
                    return 0
            except Exception:
                pass
            return user32.DefWindowProcW(hwnd, message, wparam, lparam)

        self._procedure = wndproc(procedure)  # keep the callback alive
        class_name = "TechboxManagerTray" + str(os.getpid())
        window_class = WNDCLASSW(lpfnWndProc=self._procedure, hInstance=hinstance, lpszClassName=class_name)
        if not user32.RegisterClassW(ctypes.byref(window_class)):
            return
        try:
            self.hwnd = user32.CreateWindowExW(0, class_name, class_name, 0, 0, 0, 0, 0,
                                               None, None, hinstance, None)
            if not self.hwnd:
                return
            # An Administrator Manager runs above Explorer's integrity level; without this,
            # UIPI drops tray clicks and the TaskbarCreated broadcast (MSGFLT_ALLOW = 1).
            self.messages_allowed = all(user32.ChangeWindowMessageFilterEx(self.hwnd, message, 1, None)
                                        for message in (self.WM_TRAY, taskbar_created) if message)
            data.hWnd = self.hwnd
            if not shell32.Shell_NotifyIconW(0, ctypes.byref(data)):  # NIM_ADD
                user32.DestroyWindow(self.hwnd)
                return
            self.active = True
            self.ready.set()
            message = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(message))
                user32.DispatchMessageW(ctypes.byref(message))
        finally:
            self.active = False
            user32.UnregisterClassW(class_name, hinstance)

#!/usr/bin/env python3
"""Windows privilege inspection and an explicit, fixed UAC worker launch.

Manager and project workers may run normally or with a user-approved elevated
token. This module never schedules elevation or treats a requested mode as a token.
Its standby entry point reads no worker credential until its SID/session/token
match the requesting Manager and waits for a private handoff before running.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid


SOURCE = Path(__file__).resolve().parent
WINDOWS = os.name == "nt"
ERROR_CANCELLED = 1223
IDENTITY_KEYS = ("pid", "created_100ns", "user_sid", "session_id", "image", "mode")


class PrivilegeError(RuntimeError):
    """A credential-free, stable failure code suitable for the local UI."""
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


DWORD = ctypes.c_uint32
HANDLE = ctypes.c_void_p


class FILETIME(ctypes.Structure):
    _fields_ = [("low", DWORD), ("high", DWORD)]


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [("cbSize", DWORD), ("fMask", DWORD), ("hwnd", HANDLE),
                ("lpVerb", ctypes.c_wchar_p), ("lpFile", ctypes.c_wchar_p),
                ("lpParameters", ctypes.c_wchar_p), ("lpDirectory", ctypes.c_wchar_p),
                ("nShow", ctypes.c_int32), ("hInstApp", HANDLE), ("lpIDList", HANDLE),
                ("lpClass", ctypes.c_wchar_p), ("hkeyClass", HANDLE), ("dwHotKey", DWORD),
                ("hIcon", HANDLE), ("hProcess", HANDLE)]


def _libraries():
    if not WINDOWS:
        raise PrivilegeError("WINDOWS_PRIVILEGES_UNAVAILABLE")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.OpenProcess.argtypes = [DWORD, ctypes.c_int32, DWORD]
    kernel.OpenProcess.restype = HANDLE
    kernel.CloseHandle.argtypes = [HANDLE]
    kernel.CloseHandle.restype = ctypes.c_int32
    kernel.GetProcessId.argtypes = [HANDLE]
    kernel.GetProcessId.restype = DWORD
    kernel.GetProcessTimes.argtypes = [HANDLE, *([ctypes.POINTER(FILETIME)] * 4)]
    kernel.GetProcessTimes.restype = ctypes.c_int32
    kernel.QueryFullProcessImageNameW.argtypes = [HANDLE, DWORD, ctypes.c_wchar_p, ctypes.POINTER(DWORD)]
    kernel.QueryFullProcessImageNameW.restype = ctypes.c_int32
    kernel.ProcessIdToSessionId.argtypes = [DWORD, ctypes.POINTER(DWORD)]
    kernel.ProcessIdToSessionId.restype = ctypes.c_int32
    kernel.WaitForSingleObject.argtypes = [HANDLE, DWORD]
    kernel.WaitForSingleObject.restype = DWORD
    kernel.LocalFree.argtypes = [HANDLE]
    kernel.LocalFree.restype = HANDLE
    advapi.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
    advapi.OpenProcessToken.restype = ctypes.c_int32
    advapi.GetTokenInformation.argtypes = [HANDLE, DWORD, HANDLE, DWORD, ctypes.POINTER(DWORD)]
    advapi.GetTokenInformation.restype = ctypes.c_int32
    advapi.ConvertSidToStringSidW.argtypes = [HANDLE, ctypes.POINTER(ctypes.c_wchar_p)]
    advapi.ConvertSidToStringSidW.restype = ctypes.c_int32
    return kernel, advapi


def _require(success, code: str) -> None:
    if not success:
        raise PrivilegeError(code)


def _inspect_handle(handle) -> dict:
    kernel, advapi = _libraries()
    # A PID can be reused after exit; an owned process handle cannot refer to a
    # replacement. WAIT_TIMEOUT is the only accepted live-process result.
    _require(kernel.WaitForSingleObject(handle, 0) == 0x102, "PROCESS_NOT_RUNNING")
    pid = kernel.GetProcessId(handle)
    _require(pid, "PROCESS_ID_UNAVAILABLE")
    birth, end, kernel_time, user_time = (FILETIME() for _ in range(4))
    _require(kernel.GetProcessTimes(handle, ctypes.byref(birth), ctypes.byref(end),
                                    ctypes.byref(kernel_time), ctypes.byref(user_time)), "PROCESS_TIME_UNAVAILABLE")
    image = ctypes.create_unicode_buffer(32768)
    size = DWORD(len(image))
    _require(kernel.QueryFullProcessImageNameW(handle, 0, image, ctypes.byref(size)), "PROCESS_IMAGE_UNAVAILABLE")
    session = DWORD()
    _require(kernel.ProcessIdToSessionId(pid, ctypes.byref(session)), "PROCESS_SESSION_UNAVAILABLE")
    token = HANDLE()
    _require(advapi.OpenProcessToken(handle, 0x0008, ctypes.byref(token)), "PROCESS_TOKEN_UNAVAILABLE")
    try:
        elevation, length = DWORD(), DWORD()
        _require(advapi.GetTokenInformation(token, 20, ctypes.byref(elevation),
                                            ctypes.sizeof(elevation), ctypes.byref(length)), "TOKEN_ELEVATION_UNAVAILABLE")
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(length))
        _require(0 < length.value <= 65536, "TOKEN_USER_UNAVAILABLE")
        buffer = ctypes.create_string_buffer(length.value)
        _require(advapi.GetTokenInformation(token, 1, buffer, len(buffer), ctypes.byref(length)), "TOKEN_USER_UNAVAILABLE")
        # TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first member is PSID.
        sid_pointer = ctypes.cast(buffer, ctypes.POINTER(HANDLE))[0]
        sid = ctypes.c_wchar_p()
        _require(advapi.ConvertSidToStringSidW(sid_pointer, ctypes.byref(sid)), "TOKEN_SID_UNAVAILABLE")
        try:
            user_sid = sid.value
        finally:
            kernel.LocalFree(ctypes.cast(sid, HANDLE))
    finally:
        kernel.CloseHandle(token)
    return {"pid": int(pid), "created_100ns": (int(birth.high) << 32) | int(birth.low),
            "user_sid": user_sid, "session_id": int(session.value), "image": image.value,
            "elevated": bool(elevation.value), "mode": "admin" if elevation.value else "normal"}


def inspect_process(pid: int | None = None) -> dict:
    """Read the actual Windows process token, image, SID/session and birth time."""
    pid = os.getpid() if pid is None else pid
    if type(pid) is not int or not 1 <= pid <= 0xFFFFFFFF:
        raise PrivilegeError("INVALID_PROCESS_ID")
    kernel, _ = _libraries()
    handle = kernel.OpenProcess(0x1000 | 0x100000, False, pid)  # QUERY_LIMITED_INFORMATION | SYNCHRONIZE
    _require(handle, "PROCESS_QUERY_DENIED")
    try:
        return _inspect_handle(handle)
    finally:
        kernel.CloseHandle(handle)


def same_process(actual: dict, recorded: dict) -> bool:
    return (isinstance(actual, dict) and isinstance(recorded, dict)
            and all(actual.get(key) == recorded.get(key) for key in IDENTITY_KEYS)
            and type(actual.get("pid")) is int and type(actual.get("created_100ns")) is int)


def verify_peer(actual: dict, owner: dict, mode: str) -> None:
    if not isinstance(actual, dict) or not isinstance(owner, dict) or mode not in ("normal", "admin"):
        raise PrivilegeError("INVALID_PROCESS_IDENTITY")
    if actual.get("user_sid") != owner.get("user_sid"):
        raise PrivilegeError("DIFFERENT_WINDOWS_ACCOUNT")
    if actual.get("session_id") != owner.get("session_id"):
        raise PrivilegeError("DIFFERENT_WINDOWS_SESSION")
    if actual.get("mode") != mode or actual.get("elevated") is not (mode == "admin"):
        raise PrivilegeError("ACTUAL_PRIVILEGE_MISMATCH")


def require_normal_manager() -> dict | None:
    if not WINDOWS:
        return None  # Existing non-Windows worker tests do not emulate Windows tokens.
    identity = inspect_process()
    if identity["mode"] != "normal":
        raise PrivilegeError("OPEN_MANAGER_IN_NORMAL_MODE")
    return identity


def require_manager_identity() -> dict | None:
    """Current real authority; normal and elevated Managers are both supported."""
    return inspect_process() if WINDOWS else None


current_manager_identity = require_manager_identity


def _fixed_paths(parent_config: Path, data_dir: Path) -> tuple[Path, Path, Path, Path]:
    # This function accepts only owned configuration coordinates. There is no
    # executable, script, shell command or arbitrary argument parameter.
    interpreter = Path(sys.executable)
    script = Path(__file__)
    for path in (interpreter, script, Path(parent_config), Path(data_dir)):
        if not path.is_absolute() or not path.exists():
            raise PrivilegeError("INVALID_LAUNCH_PATH")
        for part in (path, *path.parents):
            if part.exists() and (part.is_symlink() or getattr(part.lstat(), "st_file_attributes", 0) & 0x400):
                raise PrivilegeError("LINKED_LAUNCH_PATH")
    interpreter, script = interpreter.resolve(strict=True), script.resolve(strict=True)
    if script.parent != SOURCE or interpreter.name.lower() not in ("python.exe", "pythonw.exe"):
        raise PrivilegeError("UNSUPPORTED_MANAGER_INTERPRETER")
    return interpreter, script, Path(parent_config).resolve(strict=True), Path(data_dir).resolve(strict=True)


def standby_argv(parent_config: Path, data_dir: Path, worker_id: str, launch_id: str,
                 owner: dict, mode: str) -> list[str]:
    if mode not in ("normal", "admin"):
        raise PrivilegeError("INVALID_RUN_MODE")
    if (not isinstance(worker_id, str) or not isinstance(launch_id, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", worker_id)
            or not re.fullmatch(r"[a-f0-9]{32}", launch_id)):
        raise PrivilegeError("INVALID_LAUNCH_IDENTITY")
    if (not isinstance(owner, dict) or not re.fullmatch(r"S-1-[0-9-]+", str(owner.get("user_sid", "")))
            or any(type(owner.get(key)) is not int or owner[key] < 0 for key in ("pid", "created_100ns", "session_id"))):
        raise PrivilegeError("INVALID_MANAGER_IDENTITY")
    interpreter, script, config, data = _fixed_paths(parent_config, data_dir)
    return [str(interpreter), "-I", "-X", "utf8", str(script), "standby",
            "--parent-config", str(config), "--data-dir", str(data), "--worker", worker_id,
            "--launch-id", launch_id, "--owner-sid", owner["user_sid"],
            "--owner-session", str(owner["session_id"]), "--owner-pid", str(owner["pid"]),
            "--owner-birth", str(owner["created_100ns"]), "--mode", mode]


def manager_argv(parent_config: Path, data_dir: Path, launch_id: str,
                 owner: dict, mode: str) -> list[str]:
    argv = standby_argv(parent_config, data_dir, "manager", launch_id, owner, mode)
    argv[5] = "manager-standby"
    del argv[10:12]  # The Manager has fixed configuration coordinates, no worker selector.
    return argv


def current_process_argv() -> list[str]:
    """Native command-line readback; callers never promote stored JSON to authority."""
    if WINDOWS:
        return _process_argv(os.getpid())
    return list(getattr(sys, "orig_argv", [sys.executable, *sys.argv]))


def validate_manager_argv(argv, parent_config: Path, data_dir: Path) -> bool:
    """Only this runtime's fixed GUI and verified handoff entry points are eligible."""
    try:
        if (not isinstance(argv, list) or len(argv) < 4
                or any(not isinstance(value, str) for value in argv)):
            return False
        interpreter, script, config, data = _fixed_paths(parent_config, data_dir)
        launched = Path(argv[0])
        if (not launched.is_absolute() or launched.name.lower() not in ("python.exe", "pythonw.exe")
                or launched.parent.resolve(strict=True) != interpreter.parent
                or not launched.is_file()):
            return False
        for part in (launched, *launched.parents):
            if part.is_symlink() or getattr(part.lstat(), "st_file_attributes", 0) & 0x400:
                return False
        if argv[1:4] == ["-X", "utf8", str(SOURCE / "manager_ui.py")]:
            tail = argv[4:]
            if len(tail) % 2:
                return False
            options = {}
            for key, value in zip(tail[::2], tail[1::2]):
                if key not in ("--parent-config", "--data-dir") or key in options:
                    return False
                options[key] = value
            from manage_workers import DEFAULT_CONFIG
            supplied_config = Path(options.get("--parent-config", DEFAULT_CONFIG))
            supplied_data = Path(options.get("--data-dir", config.parent.parent / "manager-private"))
            return supplied_config.resolve(strict=True) == config and supplied_data.resolve(strict=True) == data
        if argv[1:6] != ["-I", "-X", "utf8", str(script), "manager-standby"]:
            return False
        tail = argv[6:]
        keys = ("--parent-config", "--data-dir", "--launch-id", "--owner-sid", "--owner-session",
                "--owner-pid", "--owner-birth", "--mode")
        if len(tail) != len(keys) * 2 or tuple(tail[::2]) != keys:
            return False
        options = dict(zip(tail[::2], tail[1::2]))
        owner = {"user_sid": options["--owner-sid"], "session_id": int(options["--owner-session"]),
                 "pid": int(options["--owner-pid"]), "created_100ns": int(options["--owner-birth"])}
        expected = manager_argv(config, data, options["--launch-id"], owner, options["--mode"])
        expected[0] = argv[0]  # python.exe/pythonw.exe siblings have the same fixed script authority.
        return argv == expected
    except (OSError, ValueError, RuntimeError, KeyError, TypeError):
        return False


class LaunchHandle:
    """Hold the exact UAC process handle until the caller commits its handoff."""
    def __init__(self, handle=None, process=None):
        self.handle, self.process = handle, process
        self.closed = False
        self._launched_argv = None  # Set only by this module's fixed native launch route.

    def identity(self) -> dict:
        if self.closed:
            raise PrivilegeError("LAUNCH_HANDLE_CLOSED")
        if self.process is not None and self.process.poll() is not None:
            raise PrivilegeError("PROCESS_NOT_RUNNING")
        return _inspect_handle(self.handle) if self.handle else inspect_process(self.process.pid)

    def close(self) -> None:
        if not self.closed:
            if self.handle:
                kernel, _ = _libraries()
                kernel.CloseHandle(self.handle)
            self.closed = True


def _shell_execute(argv: list[str]) -> LaunchHandle | None:
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell.ShellExecuteExW.restype = ctypes.c_int32
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x40 | 0x100  # NOCLOSEPROCESS | NOASYNC; no UAC or zone bypass flags.
    info.lpVerb, info.lpFile = "runas", argv[0]
    info.lpParameters = subprocess.list2cmdline(argv[1:])
    info.lpDirectory, info.nShow = str(SOURCE), 0
    # Shell handlers may use COM. The UI calls from a background thread; do not
    # change an already initialized thread's apartment or uninitialize it.
    ole = ctypes.WinDLL("ole32")
    ole.CoInitializeEx.argtypes = [HANDLE, DWORD]
    ole.CoInitializeEx.restype = ctypes.c_int32
    ole.CoUninitialize.argtypes = []
    result = ole.CoInitializeEx(None, 2)
    initialized = result in (0, 1)
    if result < 0 and result != -2147417850:  # RPC_E_CHANGED_MODE: already initialized by this thread's owner.
        raise PrivilegeError("SHELL_COM_INITIALIZATION_FAILED")
    try:
        if not shell.ShellExecuteExW(ctypes.byref(info)):
            error = ctypes.get_last_error()
            if error == ERROR_CANCELLED:
                return None
            raise PrivilegeError("UAC_LAUNCH_FAILED")
        if not info.hProcess:
            raise PrivilegeError("UAC_PROCESS_HANDLE_UNAVAILABLE")
        return LaunchHandle(handle=info.hProcess)
    finally:
        if initialized:
            ole.CoUninitialize()


def launch_standby(parent_config: Path, data_dir: Path, worker_id: str, launch_id: str,
                   owner: dict, mode: str, *, allow_prompt: bool = True) -> LaunchHandle | None:
    if not WINDOWS:
        raise PrivilegeError("WINDOWS_PRIVILEGES_UNAVAILABLE")
    current = require_manager_identity()
    if not same_process(current, owner):
        raise PrivilegeError("MANAGER_IDENTITY_CHANGED")
    argv = standby_argv(parent_config, data_dir, worker_id, launch_id, owner, mode)
    receipt = Path(data_dir) / worker_id / ("standby-" + launch_id + ".json")
    return _launch_fixed(argv, owner, mode, receipt, launch_id, allow_prompt=allow_prompt)


EXPLORER_BRIDGE = r'''
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

// Win32 COM ABI used by Microsoft's Execute In Explorer sample. The desktop
// FolderView's Application is the broker; a newly created Shell.Application
// object by itself is never assumed to carry an unelevated token.
public static class TechboxExplorerLaunch {
    [ComImport, Guid("9BA05972-F6A8-11CF-A442-00A0C90A8F39"), ClassInterface(ClassInterfaceType.None)]
    class WindowsCollection { }
    [ComImport, Guid("85CB6900-4D95-11CF-960C-0080C7F4EE85"), InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
    interface WindowsDispatch {
        [return: MarshalAs(UnmanagedType.IDispatch)]
        object FindWindowSW([MarshalAs(UnmanagedType.Struct)] ref object location,
            [MarshalAs(UnmanagedType.Struct)] ref object root, int windowClass, out int hwnd, int options);
    }
    [ComImport, Guid("6D5140C1-7436-11CE-8034-00AA006009FA"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface Services {
        [return: MarshalAs(UnmanagedType.Interface)] object QueryService(ref Guid service, ref Guid iid);
    }
    [ComImport, Guid("000214E2-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface Browser {
        void GetWindow(out IntPtr hwnd); void Reserved02(); void Reserved03(); void Reserved04();
        void Reserved05(); void Reserved06(); void Reserved07(); void Reserved08();
        void Reserved09(); void Reserved10(); void Reserved11(); void Reserved12();
        View QueryActiveShellView();
    }
    [ComImport, Guid("000214E3-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface View {
        void Reserved01(); void Reserved02(); void Reserved03(); void Reserved04();
        void Reserved05(); void Reserved06(); void Reserved07(); void Reserved08();
        void Reserved09(); void Reserved10(); void Reserved11(); void Reserved12();
        [return: MarshalAs(UnmanagedType.Interface)] object GetItemObject(uint aspect, ref Guid iid);
    }
    [ComImport, Guid("E7A1AF80-4D96-11CF-960C-0080C7F4EE85"), InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
    interface FolderView {
        object Application { [return: MarshalAs(UnmanagedType.IDispatch)] get; }
    }
    [ComImport, Guid("A4C6892C-3BA9-11D2-9DEA-00C04FB16162"), InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
    interface ShellDispatch {
        void ShellExecute([MarshalAs(UnmanagedType.BStr)] string file,
            [MarshalAs(UnmanagedType.Struct)] object arguments, [MarshalAs(UnmanagedType.Struct)] object directory,
            [MarshalAs(UnmanagedType.Struct)] object operation, [MarshalAs(UnmanagedType.Struct)] object show);
    }
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    public class Result { public int Pid; public long Birth; public bool Dispatched; }
    public static Result Operate(string file, string arguments, string directory,
                                 int expectedPid, long expectedBirth, bool launch) {
        object windows = null, desktop = null, browserObject = null, viewObject = null, folderObject = null, application = null;
        try {
            windows = new WindowsCollection();
            object location = 0, root = null;
            int ignoredHwnd;
            desktop = ((WindowsDispatch)windows).FindWindowSW(ref location, ref root, 8, out ignoredHwnd, 1);
            if (desktop == null) throw new InvalidOperationException("Desktop unavailable");
            Guid service = new Guid("4C96BE40-915C-11CF-99D3-00AA004AE837"), browserId = typeof(Browser).GUID;
            browserObject = ((Services)desktop).QueryService(ref service, ref browserId);
            Browser browser = (Browser)browserObject;
            IntPtr hwnd;
            browser.GetWindow(out hwnd);
            uint pid;
            if (GetWindowThreadProcessId(hwnd, out pid) == 0 || pid == 0) throw new InvalidOperationException("Desktop process unavailable");
            long birth;
            using (Process process = Process.GetProcessById((int)pid)) { birth = process.StartTime.ToUniversalTime().ToFileTimeUtc(); }
            viewObject = browser.QueryActiveShellView();
            Guid dispatchId = new Guid("00020400-0000-0000-C000-000000000046");
            folderObject = ((View)viewObject).GetItemObject(0, ref dispatchId);
            application = ((FolderView)folderObject).Application;
            if (application == null) throw new InvalidOperationException("Desktop application unavailable");
            if (launch) {
                if ((int)pid != expectedPid || birth != expectedBirth) throw new InvalidOperationException("Desktop changed");
                ((ShellDispatch)application).ShellExecute(file, arguments, directory, "open", 0);
            }
            return new Result { Pid = (int)pid, Birth = birth, Dispatched = launch };
        } finally {
            List<object> released = new List<object>();
            foreach (object item in new object[] { application, folderObject, viewObject, browserObject, desktop, windows }) {
                if (item == null || !Marshal.IsComObject(item) || released.Exists(other => Object.ReferenceEquals(item, other))) continue;
                released.Add(item);
                try { Marshal.FinalReleaseComObject(item); } catch (InvalidComObjectException) { }
            }
        }
    }
}
'''


def _system_powershell() -> Path:
    kernel, _ = _libraries()
    kernel.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, DWORD]
    kernel.GetSystemDirectoryW.restype = DWORD
    system = ctypes.create_unicode_buffer(32768)
    count = kernel.GetSystemDirectoryW(system, len(system))
    _require(0 < count < len(system), "SYSTEM_DIRECTORY_UNAVAILABLE")
    return Path(system.value) / "WindowsPowerShell" / "v1.0" / "powershell.exe"


def _explorer_bridge(argv: list[str] | None = None, explorer: dict | None = None) -> dict:
    """Fixed program, separately encoded data; no shell interpolation or token editing."""
    program = ("$ErrorActionPreference='Stop'; [Console]::InputEncoding=[Text.UTF8Encoding]::new($false); "
               "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
               "$r=[Console]::In.ReadToEnd()|ConvertFrom-Json; "
               "try { Add-Type -TypeDefinition ([string]$r.source); "
               "$v=[TechboxExplorerLaunch]::Operate([string]$r.file,[string]$r.arguments,[string]$r.directory,"
               "[int]$r.pid,[long]$r.birth,[bool]$r.launch); "
               "@{ok=$true;pid=$v.Pid;created_100ns=$v.Birth;dispatched=$v.Dispatched}|ConvertTo-Json -Compress "
               "} catch { @{ok=$false;error='EXPLORER_DESKTOP_UNAVAILABLE'}|ConvertTo-Json -Compress; exit 1 }")
    data = {"source": EXPLORER_BRIDGE, "launch": argv is not None,
            "file": argv[0] if argv else "", "arguments": subprocess.list2cmdline(argv[1:]) if argv else "",
            "directory": str(SOURCE), "pid": (explorer or {}).get("pid", 0),
            "birth": (explorer or {}).get("created_100ns", 0)}
    try:
        result = subprocess.run([str(_system_powershell()), "-NoLogo", "-NoProfile", "-NonInteractive", "-STA", "-Command", program],
                                input=json.dumps(data, ensure_ascii=True).encode(), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=20, check=False,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        if len(result.stdout) > 4096:
            raise ValueError("Oversized Explorer result")
        report = json.loads(result.stdout.decode("utf-8-sig"))
        if result.returncode or not isinstance(report, dict) or report.get("ok") is not True:
            raise ValueError("Explorer did not acknowledge dispatch")
        if type(report.get("pid")) is not int or type(report.get("created_100ns")) is not int:
            raise ValueError("Missing Explorer identity")
        return report
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise PrivilegeError("EXPLORER_DESKTOP_UNAVAILABLE") from None


def explorer_identity(owner: dict | None = None) -> dict:
    """Read-only native readiness probe; does not launch anything from Explorer."""
    owner = inspect_process() if owner is None else owner
    reported = _explorer_bridge()
    actual = inspect_process(reported["pid"])
    verify_peer(actual, owner, "normal")
    if actual["created_100ns"] != reported["created_100ns"]:
        raise PrivilegeError("EXPLORER_IDENTITY_CHANGED")
    return actual


def _capture_process(pid: int) -> LaunchHandle:
    kernel, _ = _libraries()
    handle = kernel.OpenProcess(0x1000 | 0x100000, False, pid)
    _require(handle, "PROCESS_QUERY_DENIED")
    return LaunchHandle(handle=handle)


def _launch_from_explorer(argv: list[str], owner: dict, receipt: Path, launch_id: str) -> LaunchHandle:
    explorer = explorer_identity(owner)
    report = _explorer_bridge(argv, explorer)
    if (report.get("dispatched") is not True or report["pid"] != explorer["pid"]
            or report["created_100ns"] != explorer["created_100ns"]):
        raise PrivilegeError("EXPLORER_IDENTITY_CHANGED")
    # Shell automation returns no child process handle. Bind only a fresh,
    # private nonce receipt, verify its actual command/token, then retain a
    # kernel process handle before callers are allowed to drain the old worker.
    from worker import read_json
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            record = read_json(receipt)
        except FileNotFoundError:
            time.sleep(0.1)
            continue
        if not isinstance(record, dict) or record.get("launch_id") != launch_id:
            raise PrivilegeError("INVALID_STANDBY_RECEIPT")
        recorded = record.get("identity")
        actual = verify_running(recorded, owner, argv)
        verify_peer(actual, owner, "normal")
        candidate = _capture_process(actual["pid"])
        try:
            if not same_process(candidate.identity(), actual):
                raise PrivilegeError("PROCESS_IDENTITY_CHANGED")
            return candidate
        except BaseException:
            candidate.close()
            raise
    raise PrivilegeError("UNELEVATED_STANDBY_NOT_READY")


def _launch_fixed(argv: list[str], owner: dict, mode: str, receipt: Path,
                  launch_id: str, *, allow_prompt: bool = True) -> LaunchHandle | None:
    if mode not in ("normal", "admin") or owner.get("mode") not in ("normal", "admin"):
        raise PrivilegeError("INVALID_RUN_MODE")
    if mode == owner["mode"]:
        process = subprocess.Popen(argv, cwd=SOURCE, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, close_fds=True,
                                   creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP)
        candidate = _capture_process(process.pid)
        candidate.process = process
        try:
            if process.poll() is not None:
                raise PrivilegeError("PROCESS_NOT_RUNNING")
        except BaseException:
            candidate.close()
            raise
    elif mode == "admin":
        if not allow_prompt:
            raise PrivilegeError("ADMIN_APPROVAL_REQUIRED")
        candidate = _shell_execute(argv)
    else:
        candidate = _launch_from_explorer(argv, owner, receipt, launch_id)
    if candidate is not None:
        candidate._launched_argv = tuple(argv)
    return candidate


def _process_argv(pid: int) -> list[str]:
    """Documented CIM readback; exact owned launch only, never execute its text."""
    kernel, _ = _libraries()
    powershell = _system_powershell()
    # PID is already a validated integer from the OS, not an interpolated path.
    command = ("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new(); "
               f"$p=Get-CimInstance -ClassName Win32_Process -Filter 'ProcessId = {pid}'; "
               "if(!$p -or !$p.CommandLine){exit 3}; "
               "ConvertTo-Json -Compress -InputObject ([string]$p.CommandLine)")
    try:
        result = subprocess.run([str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=8, check=False, creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode or len(result.stdout) > 65536:
            raise PrivilegeError("PROCESS_COMMAND_UNAVAILABLE")
        line = json.loads(result.stdout.decode("utf-8-sig"))
        if not isinstance(line, str) or not line:
            raise ValueError("Missing process command line")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise PrivilegeError("PROCESS_COMMAND_UNAVAILABLE") from None
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.CommandLineToArgvW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int32)]
    shell.CommandLineToArgvW.restype = ctypes.POINTER(ctypes.c_wchar_p)
    argc = ctypes.c_int32()
    argv = shell.CommandLineToArgvW(line, ctypes.byref(argc))
    _require(argv, "PROCESS_COMMAND_UNAVAILABLE")
    try:
        return [argv[i] for i in range(argc.value)]
    finally:
        kernel.LocalFree(ctypes.cast(argv, HANDLE))


_command_cache: dict[tuple, tuple] = {}


def remember_verified_launch(candidate: LaunchHandle, identity: dict, expected_argv: list[str]) -> None:
    """Keep launch-time proof after the caller verifies its private nonce receipt.

    A Normal GUI may not be allowed to query its Admin child's command line.
    Only our still-owned native launch handle and its in-memory argv can supply
    that proof; persisted ready records and fresh callers continue to need CIM.
    """
    if (type(candidate) is not LaunchHandle or candidate.closed or not candidate.handle
            or not isinstance(expected_argv, list) or not expected_argv
            or any(not isinstance(arg, str) for arg in expected_argv)
            or candidate._launched_argv != tuple(expected_argv)):
        raise PrivilegeError("UNTRUSTED_LAUNCH_HANDLE")
    actual = candidate.identity()
    if not same_process(actual, identity):
        raise PrivilegeError("PROCESS_IDENTITY_CHANGED")
    verify_peer(actual, identity, identity.get("mode"))
    if os.path.normcase(actual["image"]) != os.path.normcase(str(Path(expected_argv[0]).resolve())):
        raise PrivilegeError("PROCESS_IMAGE_MISMATCH")
    if len(_command_cache) >= 256:
        _command_cache.clear()
    _command_cache[(actual["pid"], actual["created_100ns"], tuple(expected_argv))] = tuple(expected_argv)


def verify_running(recorded: dict, owner: dict, expected_argv: list[str]) -> dict:
    """Reject stale/forged ready records, including another Python process."""
    if (not isinstance(recorded, dict) or type(recorded.get("pid")) is not int
            or not isinstance(owner, dict) or not isinstance(expected_argv, list) or not expected_argv
            or any(not isinstance(arg, str) for arg in expected_argv)):
        raise PrivilegeError("INVALID_READY_IDENTITY")
    actual = inspect_process(recorded.get("pid"))
    if not same_process(actual, recorded):
        raise PrivilegeError("PROCESS_IDENTITY_CHANGED")
    verify_peer(actual, owner, actual["mode"])
    if os.path.normcase(actual["image"]) != os.path.normcase(str(Path(expected_argv[0]).resolve())):
        raise PrivilegeError("PROCESS_IMAGE_MISMATCH")
    key = (actual["pid"], actual["created_100ns"], tuple(expected_argv))
    if key not in _command_cache:
        command = _process_argv(actual["pid"])
        if command != expected_argv:
            raise PrivilegeError("PROCESS_COMMAND_MISMATCH")
        # Re-check birth after the slower CIM request, not just before it.
        if not same_process(inspect_process(actual["pid"]), actual):
            raise PrivilegeError("PROCESS_IDENTITY_CHANGED")
        if len(_command_cache) >= 256:
            _command_cache.clear()
        _command_cache[key] = tuple(command)
    return actual


MANAGER_HANDOFF_SECONDS = 120


def _manager_request(path: Path, launch_id: str, *, phases: tuple[str, ...]) -> dict:
    from manage_workers import safe_json
    request = safe_json(path, {})
    if request.get("launch_id") != launch_id or request.get("phase") not in phases:
        raise PrivilegeError("OBSOLETE_MANAGER_REQUEST")
    expires = request.get("expires_at")
    if type(expires) not in (int, float) or not time.time() < expires <= time.time() + MANAGER_HANDOFF_SECONDS + 5:
        raise PrivilegeError("MANAGER_REQUEST_EXPIRED")
    return request


def prepare_manager_mode(parent_config: Path, data_dir: Path, mode: str) -> dict:
    """Prepare and commit a verified replacement; only the Tk owner closes its GUI.

    No worker or existing UI is stopped here. The candidate cannot acquire the
    GUI lock until the caller receives success and lets its current UI release it.
    """
    if not WINDOWS:
        raise PrivilegeError("WINDOWS_PRIVILEGES_UNAVAILABLE")
    if mode not in ("normal", "admin"):
        raise PrivilegeError("INVALID_RUN_MODE")
    owner = require_manager_identity()
    if owner["mode"] == mode:
        return {"ok": True, "already_running": True, "mode": mode}
    if not validate_manager_argv(current_process_argv(), parent_config, data_dir):
        raise PrivilegeError("INVALID_MANAGER_LAUNCH")
    from manage_workers import WorkerManager, directory_lock, private_directory, running, safe_json
    from worker import atomic_json
    manager = WorkerManager(parent_config, data_dir, initialize=False)
    ui = private_directory(manager.directory / "ui")
    if not running(ui):
        raise PrivilegeError("MANAGER_UI_LOCK_REQUIRED")
    launch_id = uuid.uuid4().hex
    argv = manager_argv(manager.config_path, manager.directory, launch_id, owner, mode)
    request_path = ui / "manager-mode.json"
    receipt = ui / ("manager-standby-" + launch_id + ".json")
    request = {"launch_id": launch_id, "phase": "requesting", "mode": mode, "requestor": owner,
               "started_at": time.time(), "expires_at": time.time() + MANAGER_HANDOFF_SECONDS}
    with directory_lock(manager.directory):
        previous = safe_json(request_path, {})
        if (previous.get("phase") in ("requesting", "committed")
                and type(previous.get("expires_at")) in (int, float) and previous["expires_at"] > time.time()):
            raise PrivilegeError("MANAGER_MODE_CHANGE_PENDING")
        atomic_json(request_path, request)
    candidate, committed = None, False
    try:
        candidate = _launch_fixed(argv, owner, mode, receipt, launch_id)
        if candidate is None:
            return {"ok": False, "cancelled": True, "mode": owner["mode"]}
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            actual = candidate.identity()
            verify_peer(actual, owner, mode)
            if os.path.normcase(actual["image"]) != os.path.normcase(argv[0]):
                raise PrivilegeError("PROCESS_IMAGE_MISMATCH")
            record = safe_json(receipt, {})
            if record:
                if record.get("launch_id") != launch_id or not same_process(record.get("identity"), actual):
                    raise PrivilegeError("INVALID_STANDBY_RECEIPT")
                # _launch_fixed retains the exact ShellExecute/Popen handle.
                # Explorer's handle-less dispatch verifies native argv before
                # returning its captured handle. Do not require an additional
                # cross-integrity CIM read here: Windows may hide an Admin
                # process's CommandLine from the current Normal Manager.
                with directory_lock(manager.directory):
                    current = _manager_request(request_path, launch_id, phases=("requesting",))
                    if not running(ui):
                        raise PrivilegeError("MANAGER_UI_LOCK_REQUIRED")
                    if not same_process(inspect_process(), owner):
                        raise PrivilegeError("MANAGER_IDENTITY_CHANGED")
                    if not same_process(candidate.identity(), actual):
                        raise PrivilegeError("PROCESS_IDENTITY_CHANGED")
                    atomic_json(request_path, {**current, "phase": "committed", "candidate": actual})
                committed = True
                return {"ok": True, "handoff_id": launch_id, "mode": mode}
            time.sleep(0.1)
        raise PrivilegeError("MANAGER_STANDBY_NOT_READY")
    finally:
        if candidate is not None:
            candidate.close()
        if not committed:
            with directory_lock(manager.directory):
                current = safe_json(request_path, {})
                if current.get("launch_id") == launch_id:
                    request_path.unlink(missing_ok=True)
            receipt.unlink(missing_ok=True)


def _verified_standby_owner(args) -> tuple[dict, dict]:
    # Inspect tokens before importing modules which may open credentials.
    identity = inspect_process()
    owner = {"pid": args.owner_pid, "created_100ns": args.owner_birth,
             "user_sid": args.owner_sid, "session_id": args.owner_session}
    verify_peer(identity, owner, args.mode)
    requestor = inspect_process(owner["pid"])
    if (any(requestor.get(key) != value for key, value in owner.items())
            or requestor.get("mode") not in ("normal", "admin")):
        raise PrivilegeError("MANAGER_IDENTITY_CHANGED")
    verify_peer(requestor, owner, requestor["mode"])
    if str(SOURCE) not in sys.path:
        sys.path.insert(0, str(SOURCE))
    return identity, requestor


def manager_standby(args) -> None:
    identity, requestor = _verified_standby_owner(args)
    from manage_workers import WorkerManager, directory_lock, safe_json
    from worker import WorkerLock, atomic_json
    manager = WorkerManager(args.parent_config, args.data_dir, initialize=False)
    ui = manager.directory / "ui"
    request_path = ui / "manager-mode.json"
    request = _manager_request(request_path, args.launch_id, phases=("requesting",))
    if request.get("mode") != args.mode or not same_process(request.get("requestor"), requestor):
        raise PrivilegeError("OBSOLETE_MANAGER_REQUEST")
    receipt = ui / ("manager-standby-" + args.launch_id + ".json")
    atomic_json(receipt, {"launch_id": args.launch_id, "identity": identity, "authorized_at": time.time()})
    lock = None
    try:
        deadline = time.monotonic() + MANAGER_HANDOFF_SECONDS
        while time.monotonic() < deadline:
            request = _manager_request(request_path, args.launch_id, phases=("requesting", "committed"))
            if request.get("phase") == "committed":
                if not same_process(request.get("candidate"), identity):
                    raise PrivilegeError("MANAGER_CANDIDATE_CHANGED")
                break
            if not same_process(inspect_process(requestor["pid"]), requestor):
                raise PrivilegeError("MANAGER_IDENTITY_CHANGED")
            time.sleep(0.1)
        else:
            raise PrivilegeError("MANAGER_REQUEST_EXPIRED")
        while time.monotonic() < deadline:
            _manager_request(request_path, args.launch_id, phases=("committed",))
            attempt = WorkerLock(ui)
            try:
                attempt.__enter__()
            except RuntimeError:
                time.sleep(0.1)
                continue
            lock = attempt
            break
        if lock is None:
            raise PrivilegeError("MANAGER_UI_LOCK_TIMEOUT")
        with directory_lock(manager.directory):
            request = _manager_request(request_path, args.launch_id, phases=("committed",))
            if not same_process(request.get("candidate"), identity):
                raise PrivilegeError("MANAGER_CANDIDATE_CHANGED")
            atomic_json(request_path, {**request, "phase": "active", "activated_at": time.time()})
        # Stay in this verified process. A second subprocess would lose the
        # handoff's exact identity and could race to acquire another GUI lock.
        from manager_ui import run_manager
        run_manager(args.parent_config, args.data_dir, ui_lock=lock)
    finally:
        if lock is not None:
            lock.__exit__(None, None, None)
        receipt.unlink(missing_ok=True)


def standby(args) -> None:
    identity, requestor = _verified_standby_owner(args)
    from manage_workers import WorkerManager, safe_json, serve
    from worker import atomic_json
    manager = WorkerManager(args.parent_config, args.data_dir, initialize=False)
    directory, _, _ = manager.local_child(args.worker)
    transition_path = directory / "mode-transition.json"
    transition = safe_json(transition_path, {})
    if (transition.get("launch_id") != args.launch_id or transition.get("mode") != args.mode
            or transition.get("phase") != "requesting"
            or not same_process(requestor, transition.get("requestor"))):
        raise PrivilegeError("OBSOLETE_MODE_REQUEST")
    receipt = directory / ("standby-" + args.launch_id + ".json")
    atomic_json(receipt, {"launch_id": args.launch_id, "identity": identity, "authorized_at": time.time()})
    deadline = time.monotonic() + 86400
    while time.monotonic() < deadline:
        transition = safe_json(transition_path, {})
        if transition.get("launch_id") != args.launch_id or transition.get("phase") not in (
                "requesting", "authorized", "draining", "starting"):
            return
        if transition.get("phase") == "starting":
            if safe_json(directory / "lifecycle.json", {}).get("launch_id") != args.launch_id:
                raise PrivilegeError("OBSOLETE_MODE_REQUEST")
            # Same process, same state lock/journal. No queued work is taken
            # until the Manager has validated this token and committed handoff.
            serve(manager, args.launch_id, args.worker)
            return
        current_requestor = inspect_process(requestor["pid"])
        if not same_process(current_requestor, requestor):
            return
        time.sleep(0.1)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("standby", "manager-standby"))
    parser.add_argument("--parent-config", type=Path, required=True)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--worker")
    parser.add_argument("--launch-id", required=True)
    parser.add_argument("--owner-sid", required=True)
    parser.add_argument("--owner-session", type=int, required=True)
    parser.add_argument("--owner-pid", type=int, required=True)
    parser.add_argument("--owner-birth", type=int, required=True)
    parser.add_argument("--mode", choices=("normal", "admin"), required=True)
    args = parser.parse_args(argv)
    # Parse/validate all fixed coordinates, but do not open worker credentials.
    owner = {"pid": args.owner_pid, "created_100ns": args.owner_birth,
             "user_sid": args.owner_sid, "session_id": args.owner_session}
    if args.command == "standby":
        standby_argv(args.parent_config, args.data_dir, args.worker, args.launch_id, owner, args.mode)
        standby(args)
    else:
        if args.worker is not None:
            raise PrivilegeError("INVALID_MANAGER_LAUNCH")
        manager_argv(args.parent_config, args.data_dir, args.launch_id, owner, args.mode)
        manager_standby(args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError):
        # pythonw may have no console. Never expose config or exception bodies.
        raise SystemExit(1)

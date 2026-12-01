#!/usr/bin/env python3
"""Deterministic outbound command worker. Python 3.11+, standard library only.

Commands run with this account's OS permissions. allowed_roots constrains cwd;
it is NOT a filesystem or command sandbox. Each step starts a separate process.
The worker never plans, changes, repairs, or automatically repeats commands.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


USER_AGENT = "TechboxHybridRelay/0.2.0"
PROGRESS_INTERVAL_SECONDS = 5


def validate_config(raw: dict) -> dict:
    cfg = dict(raw)
    url = urllib.parse.urlsplit(cfg["relay_url"])
    loopback = url.hostname == "localhost"
    try:
        loopback = loopback or ipaddress.ip_address(url.hostname or "").is_loopback
    except ValueError:
        pass
    if (url.scheme != "https" and not (url.scheme == "http" and loopback)) or not url.hostname:
        raise ValueError("relay_url requires HTTPS (HTTP is allowed only on loopback)")
    if url.username or url.password or url.query or url.fragment:
        raise ValueError("relay_url must not contain credentials, query, or fragment")
    cfg["relay_url"] = cfg["relay_url"].rstrip("/")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", cfg["worker_id"]):
        raise ValueError("Invalid worker_id")
    if not isinstance(cfg.get("worker_token"), str) or len(cfg["worker_token"]) < 32:
        raise ValueError("worker_token must contain at least 32 characters")
    if not isinstance(cfg.get("allowed_roots"), list) or not cfg["allowed_roots"]:
        raise ValueError("allowed_roots must contain at least one directory")
    roots = []
    for raw_root in cfg["allowed_roots"]:
        root = Path(raw_root).expanduser()
        if not root.is_absolute() or not root.is_dir():
            raise ValueError("Every allowed_root must be an existing absolute directory")
        roots.append(str(root.resolve(strict=True)))
    cfg["allowed_roots"] = roots
    state = Path(cfg["state_dir"]).expanduser()
    if not state.is_absolute():
        raise ValueError("state_dir must be absolute")
    cfg["state_dir"] = str(state.resolve())
    for key, default, lo, hi in (("poll_seconds", 2, 1, 60),
                                 ("claim_wait_seconds", 10, 0, 20),
                                 ("max_step_timeout", 1800, 1, 86400),
                                 ("max_output_bytes", 65536, 1024, 65536),
                                 ("result_retention_seconds", 900, 1, 86400)):
        cfg.setdefault(key, default)
        if type(cfg[key]) is not int or not lo <= cfg[key] <= hi:
            raise ValueError(f"Invalid {key}")
    if cfg.get("progress_path") is not None:
        path = Path(cfg["progress_path"])
        if (not path.is_absolute() or not path.parent.is_dir()
                or (path.exists() and not path.is_file())):
            raise ValueError("progress_path requires a file in an existing private directory")
        for part in (path, *path.parents):
            if part.exists() and (part.is_symlink()
                                 or getattr(part.lstat(), "st_file_attributes", 0) & 0x400):
                raise ValueError("progress_path must not traverse links or reparse points")
        path = path.resolve()
        if any(path == root or root in path.parents
               for root in [Path(cfg["state_dir"]), *map(Path, roots), Path(__file__).resolve().parent]):
            raise ValueError("progress_path must be outside source, workspace and worker state")
        cfg["progress_path"] = str(path)
    return cfg


def _sync_directory(path: Path) -> None:
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _replace_json_snapshot(source: str, destination: Path) -> None:
    """Atomically publish the flushed snapshot while old readers remain valid."""
    if os.name != "nt":
        os.replace(source, destination)
        return
    import ctypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                                   ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.SetFileInformationByHandle.argtypes = [ctypes.c_void_p, ctypes.c_int32,
                                                ctypes.c_void_p, ctypes.c_uint32]
    kernel.SetFileInformationByHandle.restype = ctypes.c_int32
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel.CloseHandle.restype = ctypes.c_int32

    class RenameInfo(ctypes.Structure):
        _fields_ = [("Flags", ctypes.c_uint32), ("RootDirectory", ctypes.c_void_p),
                    ("FileNameLength", ctypes.c_uint32), ("FileName", ctypes.c_uint16 * 1)]

    name = str(destination.absolute())
    if "\0" in name:
        raise ValueError("A JSON path must not contain NUL")
    encoded = name.encode("utf-16-le", errors="surrogatepass")
    offset = RenameInfo.FileName.offset
    size = max(ctypes.sizeof(RenameInfo), offset + len(encoded) + 2)
    buffer = ctypes.create_string_buffer(size)
    info = RenameInfo.from_buffer(buffer)
    # FileRenameInfoEx=22; REPLACE_IF_EXISTS|POSIX_SEMANTICS=3. The latter
    # preserves old open handles while new opens resolve the replacement.
    # No IGNORE_READONLY/ACL flags or permission-changing fallback is used.
    info.Flags, info.RootDirectory, info.FileNameLength = 3, None, len(encoded)
    ctypes.memmove(ctypes.addressof(buffer) + offset, encoded, len(encoded))
    handle = kernel.CreateFileW(source, 0x10000, 7, None, 3, 0x80, None)  # DELETE, share all, OPEN_EXISTING.
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not kernel.SetFileInformationByHandle(handle, 22, buffer, size):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel.CloseHandle(handle)


def atomic_json(path: Path, value: dict) -> None:
    """Persist before executing or acknowledging; never expose a partial JSON file."""
    fd, temporary = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        _replace_json_snapshot(temporary, path)
        _sync_directory(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


@contextmanager
def _json_reader(path: Path):
    """Hold one JSON snapshot without preventing its next atomic replacement.

    Windows CRT/Python opens do not share delete access. Manager/worker readers
    must allow rename while their existing handle continues to read the old
    file, matching the snapshot semantics of the POSIX reader.
    """
    if os.name != "nt":
        with path.open(encoding="utf-8-sig") as stream:
            yield stream
        return
    import ctypes
    import msvcrt
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                                   ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel.CloseHandle.restype = ctypes.c_int32
    # GENERIC_READ; SHARE_READ | SHARE_WRITE | SHARE_DELETE; OPEN_EXISTING.
    # NULL security attributes makes the handle non-inheritable and leaves the
    # existing file's DACL unchanged. No create/truncate/write access is asked.
    handle = kernel.CreateFileW(str(path), 0x80000000, 0x1 | 0x2 | 0x4, None, 3, 0x80, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle(handle)
        raise
    # open_osfhandle transferred the HANDLE to this descriptor. The stream
    # deliberately borrows it; one finally owns closure on construction, parse
    # and context-body failures alike, with no double CloseHandle/close race.
    try:
        os.set_inheritable(descriptor, False)
        with os.fdopen(descriptor, "r", encoding="utf-8-sig", closefd=False) as stream:
            yield stream
    finally:
        os.close(descriptor)


def read_json(path: Path) -> dict:
    with _json_reader(path) as stream:
        return json.load(stream)


def fingerprint(value: dict) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _display(value, limit=320) -> str:
    """Single-line display metadata, never command arguments or captured output."""
    if not isinstance(value, str):
        return ""
    return "".join(char if char.isprintable() else "?" for char in value)[:limit]


def _emit(progress, event: str, **fields) -> None:
    if progress is not None:
        try:
            progress(dict(fields, event=event, at=time.time()))
        except Exception:
            pass  # A broken display must never change execution or result delivery.


def _job_progress(job: dict) -> dict:
    kind = job.get("kind", "commands")
    arguments = job.get("arguments")
    arguments = arguments if isinstance(arguments, dict) else {}
    steps = job.get("steps")
    steps = steps if isinstance(steps, list) else []
    first = steps[0] if steps and isinstance(steps[0], dict) else {}
    workspace = job.get("expected_workspace") or arguments.get("workspace") or first.get("cwd")
    return {"job_id": _display(job.get("id"), 128),
            "kind": kind if kind in ("commands", "file", "context") else "unknown",
            "operation": job.get("operation") if job.get("operation") in ("list", "read", "write", "edit") else "",
            "workspace": _display(workspace), "path": _display(arguments.get("path")),
            "total_steps": len(steps) if kind == "commands" else 0}


class ProgressReporter:
    """Human console plus one optional private snapshot; no command/output history.

    The launcher provisions/protects the snapshot directory. Snapshot status is
    current worker activity; job_status retains the last execution outcome while
    idle or retrying delivery. Paths are visible, command arguments are not.
    """
    def __init__(self, config: dict, stream=None):
        self.worker_id = config["worker_id"]
        self.path = Path(config["progress_path"]) if config.get("progress_path") else None
        self.stream = stream if stream is not None else sys.stdout
        self.snapshot = {"worker_id": self.worker_id}
        self.last_notice = None

    def __call__(self, event: dict) -> None:
        # Keep a small allowlist even when this reporter is called independently.
        fields = {key: value for key, value in event.items() if key in {
            "event", "at", "job_id", "kind", "operation", "workspace", "path",
            "total_steps", "completed_steps", "step", "program", "status",
            "job_status", "elapsed_seconds", "exit_code", "timeout_seconds",
        }}
        fields = {key: _display(value) if isinstance(value, str) else value
                  for key, value in fields.items()}
        name = fields.get("event")
        if name == "job_started":
            self.snapshot = {"worker_id": self.worker_id}
        self.snapshot.update(fields)
        self.snapshot["updated_at"] = time.time()
        if name == "job_finished":
            self.snapshot["job_status"] = fields.get("status")
        text = self._text(fields)
        # Idle polls still refresh liveness in the snapshot, but do not spam the console.
        notice = (name, fields.get("status")) if name in ("idle", "relay_unavailable") else None
        if text and (notice is None or notice != self.last_notice):
            try:
                stamp = time.strftime("%H:%M:%S")
                print(f"[{stamp}] [{self.worker_id}] {text}", file=self.stream, flush=True)
            except Exception:
                pass
        self.last_notice = notice
        if self.path:
            try:
                atomic_json(self.path, self.snapshot)
            except Exception:
                pass

    @staticmethod
    def _text(event):
        name = event.get("event")
        status = event.get("status", "")
        outcome = {"succeeded": "XONG", "failed": "THAT BAI", "timed_out": "HET GIO",
                   "rejected": "TU CHOI - chua chay", "unknown": "CHUA RO - khong tu chay lai"}
        elapsed = float(event.get("elapsed_seconds", 0))
        step = f"Buoc {event.get('step', 0)}/{event.get('total_steps', 0)}"
        if name == "ready":
            return "San sang tren may. Dang ket noi relay; Ctrl+C de dung."
        if name == "idle":
            return "Dang cho cong viec tu chat."
        if name == "relay_unavailable":
            return "Mat ket noi relay. Dang thu lai ket noi/giao ket qua; khong chay lai lenh."
        if name == "job_started":
            action = {"context": "Nap Superpowers + Graphify + Ponytail",
                      "commands": f"Chay {event.get('total_steps', 0)} buoc",
                      "file": {"read": "Doc file", "write": "Ghi file", "edit": "Sua file",
                               "list": "Liet ke thu muc"}.get(event.get("operation"), "Thao tac file")}.get(event.get("kind"), "Kiem tra yeu cau")
            target = event.get("workspace") or event.get("path") or "(chua xac dinh)"
            return f"{action} | {target} | ma {event.get('job_id', '')[:8]}"
        if name == "step_started":
            return f"{step}: DANG CHAY {event.get('program', '')} | {event.get('workspace', '')}"
        if name == "step_running":
            return f"{step}: van dang chay ({elapsed:.0f}s / gioi han {event.get('timeout_seconds', 0)}s)"
        if name == "step_finished":
            return f"{step}: {outcome.get(status, status)} | exit={event.get('exit_code')} | {elapsed:.1f}s"
        if name == "job_finished":
            count = f" | da xu ly {event.get('completed_steps', 0)}/{event.get('total_steps', 0)} buoc" if event.get("kind") == "commands" else ""
            detail = " | xem chi tiet loi trong chat" if status != "succeeded" else ""
            return f"{outcome.get(status, status)}{count} | {elapsed:.1f}s{detail}"
        if name == "delivery_started":
            recovered = " CHUA RO ket qua thuc thi; khong tu chay lai." if event.get("job_status") == "unknown" else ""
            return "Dang gui ket qua ve relay." + recovered
        if name == "delivery_finished":
            return "Relay da nhan ket qua."
        if name == "recovery":
            return "Khoi phuc giao ket qua da luu; KHONG chay lai lenh."
        return ""


class WorkerLock:
    """An OS lock released automatically on process death; no stale PID guessing."""
    def __init__(self, directory: Path):
        self.path = directory / ".worker.lock"
        self.stream = None

    def __enter__(self):
        self.stream = self.path.open("a+b")
        try:
            # Windows byte locks also forbid reading the locked region through
            # another handle. Locking past EOF is supported, so an empty file
            # needs no content read, initialization write, or replacement.
            self.stream.seek(0)
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(self.stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self.stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise RuntimeError("Another worker already holds this state directory") from None
        except BaseException:
            try:
                self.stream.close()
            finally:
                self.stream = None
            raise
        return self

    def __exit__(self, *exc):
        if self.stream is not None:
            try:
                self.stream.close()
            finally:
                self.stream = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirect refused", headers, fp)


class RelayClient:
    def __init__(self, config: dict):
        self.config = config
        self.opener = urllib.request.build_opener(_NoRedirect())

    def post(self, path: str, payload: dict) -> dict:
        request = urllib.request.Request(
            self.config["relay_url"] + path,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Authorization": "Bearer " + self.config["worker_token"],
                     "Content-Type": "application/json", "Accept": "application/json", "User-Agent": USER_AGENT},
            method="POST",
        )
        # A long-poll claim is held by the relay; allow for that on top of the normal limit.
        wait = payload.get("wait_seconds", 0) if path == "/worker/claim" else 0
        with self.opener.open(request, timeout=15 + (wait if type(wait) is int else 0)) as response:
            data = response.read(8 * 1024 * 1024 + 1)
        if len(data) > 8 * 1024 * 1024:
            raise ValueError("Relay response is too large")
        result = json.loads(data)
        if not isinstance(result, dict):
            raise ValueError("Invalid relay response")
        return result


def _validate_job(job: dict, config: dict) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", job.get("id", "")):
        raise ValueError("Invalid job id")
    if not isinstance(job.get("claim_token"), str) or not job["claim_token"]:
        raise ValueError("Missing claim token")
    if type(job.get("stop_on_error")) is not bool:
        raise ValueError("stop_on_error must be boolean")
    expires = job.get("expires_at")
    if type(expires) not in (int, float) or not math.isfinite(expires) or expires <= time.time():
        raise ValueError("Job expired or has an invalid expiry")
    steps = job.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= 64:
        raise ValueError("A job requires 1 to 64 steps")
    roots = [Path(root) for root in config["allowed_roots"]]
    for step in steps:
        if not isinstance(step, dict):
            raise ValueError("Each step must be an object")
        argv = step.get("argv")
        if (not isinstance(argv, list) or not 1 <= len(argv) <= 256
                or any(not isinstance(arg, str) or "\0" in arg for arg in argv)
                or not argv[0] or sum(len(arg) for arg in argv) > 131072):
            raise ValueError("Invalid argv")
        raw_cwd = step.get("cwd")
        if not isinstance(raw_cwd, str) or not Path(raw_cwd).is_absolute():
            raise ValueError("cwd must be absolute")
        # Earlier steps may create this worktree/venv directory. Recheck its real
        # location immediately before execution, when it must exist.
        cwd = Path(raw_cwd).resolve(strict=False)
        if not any(cwd == root or root in cwd.parents for root in roots):
            raise ValueError("cwd is outside allowed_roots")
        timeout = step.get("timeout_seconds")
        if type(timeout) is not int or not 1 <= timeout <= config["max_step_timeout"]:
            raise ValueError("timeout_seconds is outside worker limits")
        if os.name == "nt" and Path(argv[0]).suffix.lower() in (".cmd", ".bat"):
            raise ValueError("Use explicit cmd.exe /d /s /c for .cmd/.bat files")


def _runtime_executable(step: dict, config: dict) -> str:
    cwd = Path(step["cwd"]).resolve(strict=True)
    roots = [Path(root) for root in config["allowed_roots"]]
    if not cwd.is_dir() or not any(cwd == root or root in cwd.parents for root in roots):
        raise ValueError("cwd does not exist or is outside allowed_roots")
    executable = step["argv"][0]
    if os.path.dirname(executable) and not os.path.isabs(executable):
        executable = str(cwd / executable)
    found = shutil.which(executable)
    if found is None:
        raise ValueError(f"Executable not found: {step['argv'][0]}")
    if os.name == "nt" and Path(found).suffix.lower() in (".cmd", ".bat"):
        raise ValueError("Use explicit cmd.exe /d /s /c for .cmd/.bat files")
    return os.path.abspath(found)


def _kill_tree(process: subprocess.Popen) -> bool:
    complete = True
    if os.name == "nt":
        try:
            terminated = subprocess.run(
                ["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=15, check=False,
            )
            complete = terminated.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            complete = False
        finally:
            if process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    complete = False
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        complete = False
    return complete


def _run_step(index: int, step: dict, config: dict, progress=None) -> dict:
    result = {"index": index, "argv": step["argv"], "cwd": step["cwd"],
              "exit_code": None, "stdout": "", "stderr": "", "timed_out": False,
              "truncated": False, "started_at": time.time()}
    lock = threading.Lock()
    output = {"stdout": bytearray(), "stderr": bytearray()}
    captured = 0

    def drain(stream, name):
        nonlocal captured
        try:
            while chunk := stream.read(8192):
                with lock:
                    count = min(len(chunk), config["max_output_bytes"] - captured)
                    output[name].extend(chunk[:count])
                    captured += count
                    if count < len(chunk):
                        result["truncated"] = True
        finally:
            stream.close()

    process = None
    threads = []
    try:
        executable = _runtime_executable(step, config)
        process = subprocess.Popen(
            step["argv"], executable=executable, cwd=step["cwd"], shell=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        for name in ("stdout", "stderr"):
            thread = threading.Thread(target=drain, args=(getattr(process, name), name), daemon=True)
            thread.start()
            threads.append(thread)
        started = time.monotonic()
        deadline = started + step["timeout_seconds"]
        while True:
            if process.poll() is not None:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                result["timed_out"] = True
                if not _kill_tree(process):
                    result["cleanup_incomplete"] = True
                break
            try:
                process.wait(timeout=min(PROGRESS_INTERVAL_SECONDS, remaining))
                break
            except subprocess.TimeoutExpired:
                if time.monotonic() < deadline:
                    _emit(progress, "step_running", step=index + 1,
                          workspace=_display(step["cwd"]),
                          elapsed_seconds=round(time.monotonic() - started, 1),
                          timeout_seconds=step["timeout_seconds"])
        result["exit_code"] = process.poll()
    except (OSError, ValueError) as error:
        result["error"] = str(error)
    except BaseException:
        if process is not None:
            _kill_tree(process)
        raise
    finally:
        for thread in threads:
            thread.join(timeout=2)
        with lock:
            for name in output:
                result[name] = output[name].decode("utf-8", errors="replace")
            if any(thread.is_alive() for thread in threads):
                result["output_incomplete"] = True
        result["finished_at"] = time.time()
    return result


def run_job(job: dict, config: dict, progress=None) -> dict:
    """Validate the whole plan, then run its exact argv arrays in listed order."""
    info = _job_progress(job)
    started = time.monotonic()
    _emit(progress, "job_started", **info, status="running", completed_steps=0)

    def report(event):
        if progress is not None:
            progress(dict(info, **event))

    try:
        result = _run_job(job, config, report)
    except BaseException:
        _emit(progress, "job_finished", **info, status="unknown",
              elapsed_seconds=round(time.monotonic() - started, 1))
        raise
    _emit(progress, "job_finished", **info, status=result["status"],
          completed_steps=len(result.get("steps", [])),
          elapsed_seconds=round(time.monotonic() - started, 1))
    return result


def _run_job(job: dict, config: dict, progress=None) -> dict:
    if job.get("kind") == "context":
        from task_context import run_context_job
        return run_context_job(job, config)
    if "expected_skill_hashes" in job and (
            job.get("kind", "commands") == "commands"
            or (job.get("kind") == "file" and job.get("operation") in ("write", "edit"))):
        from task_context import assert_current_policy
        started = time.time()
        try:
            assert_current_policy(job, config)
        except (OSError, ValueError, RuntimeError, TypeError) as error:
            return {"status": "rejected", "steps": [], "error": str(error),
                    "data": getattr(error, "data", {"policy_ready": False}),
                    "started_at": started, "finished_at": time.time()}
    if job.get("kind") == "file":
        from file_ops import run_file_job
        return run_file_job(job, config)
    result = {"status": "succeeded", "steps": [], "started_at": time.time()}
    try:
        if job.get("kind", "commands") != "commands":
            raise ValueError("Unknown job kind")
        _validate_job(job, config)
    except (KeyError, TypeError, ValueError, OverflowError, OSError) as error:
        result.update(status="rejected", error=str(error), finished_at=time.time())
        return result
    for index, step in enumerate(job["steps"]):
        _emit(progress, "step_started", step=index + 1, completed_steps=index,
              program=_display(re.split(r"[/\\]", step["argv"][0])[-1], 100),
              workspace=_display(step["cwd"]), status="running",
              elapsed_seconds=0, timeout_seconds=step["timeout_seconds"])
        completed = _run_step(index, step, config, progress)
        result["steps"].append(completed)
        failed = completed["exit_code"] != 0 or completed["timed_out"] or "error" in completed
        step_status = "timed_out" if completed["timed_out"] else "failed" if failed else "succeeded"
        _emit(progress, "step_finished", step=index + 1, completed_steps=index + 1,
              workspace=_display(step["cwd"]),
              status=step_status, exit_code=completed["exit_code"],
              elapsed_seconds=round(completed["finished_at"] - completed["started_at"], 1))
        if failed:
            if completed["timed_out"]:
                result["status"] = "timed_out"
            elif result["status"] != "timed_out":
                result["status"] = "failed"
            if job["stop_on_error"]:
                break
    result["finished_at"] = time.time()
    return result


class Worker:
    def __init__(self, config: dict, client=None, progress=None):
        self.config = validate_config(config)
        self.state = Path(self.config["state_dir"])
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.client = client or RelayClient(self.config)
        self.progress = progress if progress is not None else ProgressReporter(self.config)
        owner = self.state / "owner.json"
        if owner.exists():
            if read_json(owner).get("worker_id") != self.config["worker_id"]:
                raise ValueError("State directory belongs to a different worker_id")
        else:
            atomic_json(owner, {"worker_id": self.config["worker_id"]})
        self.claim_path = self.state / "current_claim.json"
        self.next_purge = 0.0
        _emit(self.progress, "ready", status="connecting")

    def purge_completed(self, now: float | None = None) -> None:
        """Drop delivered payloads after TTL, retaining only anti-replay receipts.

        Pending delivery is never purged. This is logical removal, not secure
        erasure of filesystem snapshots or storage-device remnants.
        """
        now = time.time() if now is None else now
        retention = self.config["result_retention_seconds"]
        for path in self.state.glob("*.done.json"):
            if path.stat().st_mtime > now - retention:
                continue
            record = read_json(path)
            if record.get("receipt_version") == 1:
                continue
            delivered_at = record.get("delivered_at", path.stat().st_mtime)
            if now - delivered_at < retention:
                continue
            atomic_json(path, {
                "receipt_version": 1,
                "job_id": record["job"]["id"],
                "job_fingerprint": fingerprint(record["job"]),
                "result_fingerprint": fingerprint(record["result"]),
                "status": record["result"]["status"],
                "delivered_at": delivered_at,
                "purged_at": now,
            })

    def _upload(self, path: Path, record: dict) -> None:
        job = record["job"]
        if "result" not in record:
            record["result"] = {"status": "unknown", "steps": [],
                                "error": "Worker stopped after receipt. Command completion is unknown; not rerun.",
                                "finished_at": time.time()}
            atomic_json(path, record)
        info = dict(_job_progress(job), completed_steps=len(record["result"].get("steps", [])))
        _emit(self.progress, "delivery_started", **info,
              status="delivery_pending", job_status=record["result"]["status"])
        response = self.client.post("/worker/result", {
            "worker_id": self.config["worker_id"], "job_id": job["id"],
            "claim_token": job["claim_token"], "result": record["result"],
        })
        if response.get("ok") is not True:
            raise ValueError("Relay did not acknowledge result")
        if path.name.endswith(".pending.json"):
            record.setdefault("delivered_at", time.time())
            atomic_json(path, record)
            os.replace(path, self.state / (job["id"] + ".done.json"))
            _sync_directory(self.state)
        _emit(self.progress, "delivery_finished", **info,
              status="delivered", job_status=record["result"]["status"])

    def _clear_claim(self) -> None:
        self.claim_path.unlink(missing_ok=True)
        _sync_directory(self.state)

    def run_once(self, claim_wait: int | None = None) -> bool:
        if time.monotonic() >= self.next_purge:
            self.purge_completed()
            self.next_purge = time.monotonic() + min(30, self.config["result_retention_seconds"])
        # Recover incomplete jobs conservatively. Only result delivery is retried.
        for path in sorted(self.state.glob("*.pending.json")):
            _emit(self.progress, "recovery", status="recovering")
            self._upload(path, read_json(path))
        if not self.claim_path.exists():
            atomic_json(self.claim_path, {"worker_id": self.config["worker_id"], "claim_id": uuid.uuid4().hex})
        wait = self.config["claim_wait_seconds"] if claim_wait is None else claim_wait
        response = self.client.post("/worker/claim", {**read_json(self.claim_path), "wait_seconds": wait})
        if "job" not in response:
            raise ValueError("Claim response must include job")
        job = response["job"]
        if job is None:
            self._clear_claim()
            _emit(self.progress, "idle", status="waiting")
            return False
        if not isinstance(job, dict) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", job.get("id", "")):
            raise ValueError("Invalid claimed job")
        pending = self.state / (job["id"] + ".pending.json")
        done = self.state / (job["id"] + ".done.json")
        for existing in (pending, done):
            if existing.exists():
                record = read_json(existing)
                if record.get("receipt_version") == 1:
                    if record.get("job_id") != job["id"] or record.get("job_fingerprint") != fingerprint(job):
                        raise ValueError("Duplicate job id has different contents; refusing execution")
                    # A normal relay returns null for already-terminal claims.
                    # Do not fabricate output if a restored relay reissues one.
                    self._clear_claim()
                    raise RuntimeError("Job already completed; output expired. Refusing replay; reconcile relay state.")
                if record["job"] != job:
                    raise ValueError("Duplicate job id has different contents; refusing execution")
                self._clear_claim()
                self._upload(existing, record)
                return True
        record = {"job": job, "received_at": time.time()}
        atomic_json(pending, record)
        self._clear_claim()
        stopped = threading.Event()

        def heartbeat():
            while not stopped.wait(5):
                try:
                    self.client.post("/worker/heartbeat", {
                        "worker_id": self.config["worker_id"], "job_id": job["id"],
                        "claim_token": job["claim_token"],
                    })
                except (OSError, ValueError):
                    pass  # The plan already started; a network outage does not replay it.

        thread = threading.Thread(target=heartbeat, daemon=True)
        thread.start()
        try:
            record["result"] = run_job(job, self.config, self.progress)
            atomic_json(pending, record)
        finally:
            stopped.set()
            thread.join(timeout=16)
        self._upload(pending, record)
        return True

    def run_forever(self) -> None:
        while True:
            started = time.monotonic()
            try:
                self.run_once()
            except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
                # Do not print URLs/headers or command contents into diagnostic logs.
                _emit(self.progress, "relay_unavailable", status="offline")
                time.sleep(self.config["poll_seconds"])
                continue
            self.idle_pause(started)

    def idle_pause(self, started: float) -> None:
        # A relay that long-polled (or a job that ran) already spent the interval;
        # an older relay answers at once, so keep the normal pause for it.
        remaining = self.config["poll_seconds"] - (time.monotonic() - started)
        if remaining > 0:
            time.sleep(remaining)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--once", action="store_true", help="Poll once, useful for installation checks")
    args = parser.parse_args()
    config = validate_config(read_json(args.config))
    state = Path(config["state_dir"])
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    with WorkerLock(state):
        worker = Worker(config)
        if args.once:
            worker.run_once()
        else:
            worker.run_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Worker stopped.", file=sys.stderr)

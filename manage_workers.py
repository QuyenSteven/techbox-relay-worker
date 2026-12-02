#!/usr/bin/env python3
"""One local supervisor, independent project workers, existing MCP tools.

Private credentials stay on the PC. Commands are never retried by this manager;
the existing worker journal decides delivery and interrupted-execution recovery.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import uuid

from install_pc import checked_path, check_skills, protect_path, read_config
import manager_privileges as privileges
from worker import Worker, WorkerLock, RelayClient, _emit, atomic_json, read_json, validate_config

SOURCE = Path(__file__).resolve().parent
DEFAULT_CONFIG = Path.home() / ".techbox-relay" / "private" / "pc.config.json"
DEFAULT_RELAY_URL = "https://mcp.techboxcorp.id.vn"
USER_AGENT = "TechboxHybridRelay/0.2.0"
MODE_PHASES = ("requesting", "authorized", "draining", "starting")
MODE_HANDOFF_TIMEOUT = 86400


def private_directory(path: Path) -> Path:
    path = checked_path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "nt":
        protect_path(path)
    else:
        path.chmod(0o700)
    return path.resolve(strict=True)


@contextmanager
def directory_lock(directory: Path, timeout: float = 30):
    deadline = time.monotonic() + timeout
    while True:
        lock = WorkerLock(directory)
        try:
            lock.__enter__()
            break
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise RuntimeError("Manager is busy; retry the same request") from None
            time.sleep(0.05)
    try:
        yield
    finally:
        lock.__exit__(None, None, None)


def running(state: Path) -> bool:
    if not state.is_dir():
        return False
    checked_path(state)
    try:
        with WorkerLock(state):
            return False
    except RuntimeError:
        return True


def safe_json(path: Path, default=None):
    if not path.is_file():
        return default
    checked_path(path)
    if path.stat().st_size > 65536:
        raise ValueError("Manager record exceeds its size limit")
    value = read_json(path)
    if not isinstance(value, dict):
        raise ValueError("Manager record must contain a JSON object")
    return value


def overlapping(a: Path, b: Path) -> bool:
    return a == b or a in b.parents or b in a.parents


def project_name(value: str) -> str:
    if not isinstance(value, str) or not value.isprintable():
        raise ValueError("Project name must be text")
    value = value.strip()
    if not value or len(value) > 80 or not value.isprintable():
        raise ValueError("Project name must contain 1-80 printable characters")
    return value


def link_account(relay_url: str, link_code: str, display_name: str | None, config_path: Path,
                 *, allowed_roots=None, skill_files=None, state_dir=None, opener=None) -> dict:
    """Exchange a one-time link code at relay_url/worker/link and write/update config_path atomically."""
    base = (relay_url or "").strip().rstrip("/")
    parsed = urlsplit(base)
    if (not parsed.hostname or parsed.path not in ("", "/") or parsed.query or parsed.fragment
            or parsed.username or parsed.password or parsed.scheme not in ("http", "https")
            or (parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"))):
        raise ValueError("Use a valid HTTPS relay URL (or loopback HTTP for local testing)")
    code = (link_code or "").strip()
    if not code:
        raise ValueError("Link code is required")
    name = (display_name or "").strip() or socket.gethostname() or "My PC"
    body = json.dumps({"link_code": code, "display_name": name}).encode("utf-8")
    request = urllib.request.Request(
        base + "/worker/link", data=body, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    open_fn = opener or urllib.request.urlopen
    with open_fn(request, timeout=20) as response:
        reply = json.loads(response.read().decode("utf-8"))
    if not isinstance(reply, dict) or reply.get("ok") is not True or not reply.get("worker_id") or not reply.get("worker_token"):
        raise ValueError("Relay returned an unexpected link response")
    target = checked_path(Path(config_path)).resolve()
    private_directory(target.parent)
    existing = read_config(target) if target.exists() else {}
    updated = {
        "poll_seconds": 2,
        "max_step_timeout": 1800,
        "max_output_bytes": 65536,
        "result_retention_seconds": 900,
        **existing,
        "relay_url": base,
        "worker_id": reply["worker_id"],
        "worker_token": reply["worker_token"],
    }
    if allowed_roots is not None:
        updated["allowed_roots"] = [str(Path(root)) for root in allowed_roots]
    elif "allowed_roots" not in updated:
        updated["allowed_roots"] = [r"E:\AI-Workspaces" if os.name == "nt" else str(Path.home() / "AI-Workspaces")]
    if state_dir is not None:
        updated["state_dir"] = str(state_dir)
    elif "state_dir" not in updated:
        updated["state_dir"] = str(target.parent / (reply["worker_id"] + "-worker-state"))
    if skill_files is not None:
        updated["skill_files"] = dict(skill_files)
    elif "skill_files" not in updated:
        updated["skill_files"] = {}
    atomic_json(target, updated)
    if os.name != "nt":
        target.chmod(0o600)
    return {"ok": True, "relay_url": base, "worker_id": reply["worker_id"],
            "display_name": reply.get("display_name", name), "active": bool(reply.get("active", True)),
            "config_path": str(target)}


class WorkerManager:
    def __init__(self, parent_config: Path, data_dir: Path | None = None, client=None, *, initialize=True):
        self.config_path = checked_path(parent_config).resolve(strict=True)
        self.config = validate_config(read_config(self.config_path))
        self.parent_id = self.config["worker_id"]
        self.directory = checked_path(data_dir or self.config_path.parent.parent / "manager-private").resolve()
        self.parent_state = Path(self.config["state_dir"])
        for other in (SOURCE, self.config_path.parent, self.parent_state,
                      *(Path(root) for root in self.config["allowed_roots"])):
            if overlapping(self.directory, other):
                raise ValueError("Manager storage must be separate from source, config, state and projects")
        self.client = client or RelayClient(self.config)
        owner = {"format": 1, "parent_id": self.parent_id,
                 "relay_url": self.config["relay_url"], "parent_config": str(self.config_path)}
        if not initialize:
            if safe_json(self.directory / "owner.json") != owner:
                raise ValueError("Manager storage belongs to another configuration")
            self.parent_directory = self.directory / "parent"
            return
        if self.directory.exists():
            existing_owner = safe_json(self.directory / "owner.json")
            if existing_owner is not None and existing_owner != owner:
                raise ValueError("Manager storage belongs to another configuration")
            if existing_owner is None and any(p.name != ".worker.lock" for p in self.directory.iterdir()):
                raise ValueError("Refusing to adopt unowned manager storage")
        private_directory(self.directory)
        with directory_lock(self.directory):
            path = self.directory / "owner.json"
            if path.exists():
                if safe_json(path) != owner:
                    raise ValueError("Manager storage belongs to another configuration")
            else:
                if any(p.name != ".worker.lock" for p in self.directory.iterdir()):
                    raise ValueError("Refusing to adopt unowned manager storage")
                atomic_json(path, owner)
        self.parent_directory = self.directory / "parent"
        if not self.parent_directory.exists():
            private_directory(self.parent_directory)

    def remote(self, operation: str, **payload) -> dict:
        response = self.client.post("/worker/manage/" + operation,
                                    {"worker_id": self.parent_id, **payload})
        if response.get("ok") is not True:
            raise ValueError("Relay did not acknowledge manager operation")
        return response

    def child_directory(self, worker_id: str) -> Path:
        if not isinstance(worker_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", worker_id):
            raise ValueError("Invalid child worker identifier")
        if worker_id in (self.parent_id, "parent", "ui"):
            raise ValueError("The parent is not a project worker")
        return checked_path(self.directory / worker_id)

    def local_child(self, worker_id: str) -> tuple[Path, dict, dict]:
        directory = self.child_directory(worker_id)
        metadata = safe_json(directory / "worker.json")
        if (not isinstance(metadata, dict) or metadata.get("worker_id") != worker_id
                or metadata.get("parent_id") != self.parent_id):
            raise ValueError("No owned project worker with this identifier")
        config = validate_config(read_config(directory / "worker.config.json"))
        if (config["worker_id"] != worker_id or config["relay_url"] != self.config["relay_url"]
                or config["allowed_roots"] != [metadata["workspace"]]
                or config["state_dir"] != str(directory / "state")
                or config.get("progress_path") != str(directory / "progress.json")
                or config.get("skill_files") != self.config.get("skill_files")):
            raise ValueError("Project worker configuration does not match its registration")
        return directory, metadata, config

    def registration(self, metadata: dict, config: dict) -> dict:
        name = metadata.get("display_name") or Path(metadata["workspace"]).name or metadata["worker_id"]
        extra = {"display_name": project_name(name)}
        return self.remote("register", child_worker_id=metadata["worker_id"],
                           project_key=metadata["project_key"], workspace=metadata["workspace"],
                           token_sha256=hashlib.sha256(config["worker_token"].encode()).hexdigest(), **extra)

    @staticmethod
    def _ambient_identity() -> dict | None:
        if not privileges.WINDOWS:
            return None
        identity = privileges.inspect_process()
        if identity.get("mode") not in ("normal", "admin"):
            raise privileges.PrivilegeError("MANAGER_PRIVILEGE_NOT_VERIFIED")
        return identity

    def register_manager(self) -> dict:
        """Publish the actual GUI owner, only from its fixed entry point/UI lock."""
        owner = self._ambient_identity()
        if owner is None:
            return {"mode": "normal", "verified": False}
        ui = self.directory / "ui"
        if not running(ui):
            raise privileges.PrivilegeError("MANAGER_UI_LOCK_REQUIRED")
        argv = privileges.current_process_argv()
        if not privileges.validate_manager_argv(argv, self.config_path, self.directory):
            raise privileges.PrivilegeError("INVALID_MANAGER_LAUNCH")
        atomic_json(ui / "manager.json", {"identity": owner, "argv": argv, "registered_at": time.time()})
        return {"mode": owner["mode"], "verified": True}

    def manager_mode(self) -> str:
        """Live verified GUI policy; with no GUI, inherit this caller's token."""
        caller = self._ambient_identity()
        ambient = caller["mode"] if caller else "normal"
        ui = self.directory / "ui"
        if caller is None or not running(ui):
            return ambient
        try:
            record = safe_json(ui / "manager.json", {})
            argv = record.get("argv")
            if not privileges.validate_manager_argv(argv, self.config_path, self.directory):
                raise privileges.PrivilegeError("INVALID_MANAGER_LAUNCH")
            owner = privileges.verify_running(record.get("identity"), caller, argv)
            return owner["mode"]
        except (OSError, ValueError, RuntimeError, KeyError):
            # A live UI lock with a missing/stale/forged record must not turn
            # desired JSON into an Admin grant, or silently select another mode.
            raise privileges.PrivilegeError("MANAGER_AUTHORITY_UNVERIFIED") from None

    @staticmethod
    def _mode_source(metadata: dict) -> str:
        source = metadata.get("mode_source", "manager")
        if source not in ("manager", "explicit"):
            raise ValueError("Invalid project mode source")
        return source

    def _requested_mode(self, metadata: dict, manager_mode: str | None = None) -> str:
        if self._mode_source(metadata) == "manager":
            return manager_mode or self.manager_mode()
        mode = metadata.get("run_mode")
        if mode not in ("normal", "admin"):
            raise ValueError("Invalid project run mode")
        return mode

    def create(self, workspace: Path, *, start: bool = True, authorize: bool = False,
               display_name: str | None = None, create_directory: bool = False) -> dict:
        inherited_mode = self.manager_mode()
        name = project_name(display_name) if display_name is not None else None
        workspace = checked_path(workspace).resolve()
        roots = [Path(root) for root in self.config["allowed_roots"]]
        for private in (SOURCE, self.config_path.parent, self.parent_state, self.directory):
            if overlapping(workspace, private):
                raise ValueError("A project must not contain or overlap manager source, credentials or state")
        approval_key = os.path.normcase(str(workspace))
        approved = safe_json(self.directory / "approved-workspaces.json", {})
        if (not any(workspace == root or root in workspace.parents for root in roots)
                and approval_key not in approved and not authorize):
            raise ValueError("Outside the default roots; select this folder in Manager or use --authorize-folder")
        if not workspace.exists():
            if not create_directory:
                raise ValueError("Choose an existing directory or explicitly create this project directory")
            checked_path(workspace.parent).resolve(strict=True)
            if not workspace.parent.is_dir():
                raise ValueError("Choose an existing parent directory for the new project")
            check_skills(self.config)
            # Authorization and protected-path checks above precede every
            # filesystem mutation. No implicit creation of unrelated parents.
            workspace.mkdir(exist_ok=True)
        workspace = checked_path(workspace).resolve(strict=True)
        if not workspace.is_dir():
            raise ValueError("Choose a project directory")
        project_key = hashlib.sha256((self.parent_id + "\0" + os.path.normcase(str(workspace))).encode()).hexdigest()
        slug = re.sub(r"[^A-Za-z0-9_-]+", "-", workspace.name).strip("-")[:36] or "project"
        worker_id = self.parent_id[:48] + "-" + slug + "-" + project_key[:16]
        directory = self.child_directory(worker_id)
        with directory_lock(self.directory):
            if directory.exists():
                directory, metadata, config = self.local_child(worker_id)
                if metadata["project_key"] != project_key or metadata["workspace"] != str(workspace):
                    raise ValueError("Project identity conflict; existing files were preserved")
                if name is not None:
                    metadata["display_name"] = name
                    atomic_json(directory / "worker.json", metadata)
            else:
                # Protect the parent before any credential is written. Both files
                # are durable before a registration request can leave this PC.
                config = dict(self.config, worker_id=worker_id, worker_token=secrets.token_urlsafe(48),
                              allowed_roots=[str(workspace)], state_dir=str(directory / "state"),
                              progress_path=str(directory / "progress.json"))
                check_skills(config)
                if authorize:
                    # Record only this exact project directory, never a drive-wide
                    # grant. The UI's folder choice or explicit CLI flag supplies
                    # authorization; the existing parent config remains unchanged.
                    approved = safe_json(self.directory / "approved-workspaces.json", {})
                    approved[approval_key] = {"workspace": str(workspace), "authorized_at": time.time()}
                    atomic_json(self.directory / "approved-workspaces.json", approved)
                metadata = {"worker_id": worker_id, "parent_id": self.parent_id,
                            "project_key": project_key, "workspace": str(workspace),
                            "created_at": time.time(), "desired_state": "paused",
                            "mode_source": "manager", "run_mode": inherited_mode,
                            "display_name": name or project_name(workspace.name or "project")}
                temporary = Path(tempfile.mkdtemp(prefix=".create-", dir=self.directory))
                private_directory(temporary)
                private_directory(temporary / "state")
                atomic_json(temporary / "worker.config.json", config)
                atomic_json(temporary / "worker.json", metadata)
                # A crash before this rename leaves an unregistered private
                # temporary directory, never a half-published project worker.
                os.rename(temporary, directory)
            response = self.registration(metadata, config)
        if start:
            outcome = self.start(worker_id)
            return {"worker": response["worker"], "worker_id": worker_id, **outcome}
        return {"ok": True, "worker": response["worker"], "worker_id": worker_id,
                "running": running(directory / "state")}

    def rename(self, worker_id: str, display_name: str) -> dict:
        name = project_name(display_name)
        with directory_lock(self.directory):
            directory, metadata, config = self.local_child(worker_id)
            metadata["display_name"] = name
            atomic_json(directory / "worker.json", metadata)
            response = self.registration(metadata, config)
        return {"ok": True, "worker": response["worker"], "worker_id": worker_id, "display_name": name}

    def _spawn(self, directory: Path, config_path: Path, *, parent: bool = False, mode: str | None = None) -> dict:
        state = self.parent_state if parent else directory / "state"
        if running(state):
            ready = safe_json(directory / "ready.json", {})
            return {"running": True, "already_running": True, "managed": bool(ready)}
        owner = self._ambient_identity()
        ambient = owner["mode"] if owner else "normal"
        mode = mode or ambient
        if mode != ambient:
            raise privileges.PrivilegeError("WORKER_REQUIRES_DIFFERENT_LAUNCH_TOKEN")
        launch_id = uuid.uuid4().hex
        config = self.config if parent else validate_config(read_config(config_path))
        check_skills(config)
        atomic_json(directory / "lifecycle.json", {"launch_id": launch_id, "started_at": time.time(),
                                                  "run_mode": mode, "entry": "serve",
                                                  "interpreter": sys.executable, "requestor": owner})
        args = [sys.executable, "-X", "utf8", str(SOURCE / "manage_workers.py"),
                "--parent-config", str(self.config_path), "--data-dir", str(self.directory),
                "serve-parent" if parent else "serve", "--launch-id", launch_id]
        if not parent:
            args.extend(["--worker", config["worker_id"]])
        log_path = checked_path(directory / "worker.log")
        if log_path.exists() and log_path.stat().st_size > 1024 * 1024:
            os.replace(log_path, directory / "worker.previous.log")
        with log_path.open("ab") as log:
            process = subprocess.Popen(args, cwd=SOURCE, stdin=subprocess.DEVNULL,
                                       stdout=log, stderr=log, close_fds=True,
                                       start_new_session=os.name != "nt",
                                       creationflags=(subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP)
                                       if os.name == "nt" else 0)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            ready = safe_json(directory / "ready.json", {})
            if ready.get("launch_id") == launch_id and running(state):
                if privileges.WINDOWS:
                    actual = self._privilege(directory, parent=parent)
                    if not actual["verified"] or actual["mode"] != mode:
                        atomic_json(directory / "stop.json", {"launch_id": launch_id})
                        raise privileges.PrivilegeError("WORKER_PRIVILEGE_NOT_VERIFIED")
                return {"running": True, "already_running": False, "managed": True, "pid": process.pid}
            if process.poll() is not None:
                raise RuntimeError("Worker exited during startup; inspect its private local log")
            time.sleep(0.1)
        raise RuntimeError("Worker readiness is not confirmed; do not start a second copy")

    def _expected_argv(self, directory: Path, ready: dict, lifecycle: dict, *, parent=False) -> list[str]:
        if not isinstance(ready, dict) or not isinstance(lifecycle, dict):
            raise privileges.PrivilegeError("INVALID_READY_RECORD")
        launch_id = lifecycle.get("launch_id")
        if not isinstance(launch_id, str) or not re.fullmatch(r"[0-9a-f]{32}", launch_id):
            raise privileges.PrivilegeError("INVALID_LAUNCH_IDENTITY")
        if ready.get("launch_id") != launch_id:
            raise privileges.PrivilegeError("OBSOLETE_READY_RECORD")
        interpreter = lifecycle.get("interpreter")
        if not isinstance(interpreter, str):
            raise privileges.PrivilegeError("UNKNOWN_LAUNCH_INTERPRETER")
        executable = checked_path(Path(interpreter)).resolve(strict=True)
        own_executable = Path(sys.executable).resolve(strict=True)
        allowed = (own_executable.parent / "python.exe", own_executable.parent / "pythonw.exe")
        if executable not in allowed:
            raise privileges.PrivilegeError("UNEXPECTED_LAUNCH_INTERPRETER")
        if lifecycle.get("entry", "serve") == "standby" and not parent:
            args = privileges.standby_argv(self.config_path, self.directory, directory.name,
                                           launch_id, lifecycle.get("requestor", {}), lifecycle.get("run_mode"))
            args[0] = interpreter
            return args
        if lifecycle.get("entry", "serve") != "serve":
            raise privileges.PrivilegeError("INVALID_LAUNCH_ENTRY")
        args = [interpreter, "-X", "utf8", str(SOURCE / "manage_workers.py"),
                "--parent-config", str(self.config_path), "--data-dir", str(self.directory),
                "serve-parent" if parent else "serve", "--launch-id", launch_id]
        if not parent:
            args.extend(["--worker", directory.name])
        return args

    def _privilege(self, directory: Path, *, parent=False) -> dict:
        state = self.parent_state if parent else directory / "state"
        if not running(state):
            return {"mode": "stopped", "verified": True}
        unknown = {"mode": "unknown", "verified": False}
        if not privileges.WINDOWS:
            return unknown
        try:
            ready = safe_json(directory / "ready.json", {})
            lifecycle = safe_json(directory / "lifecycle.json", {})
            if not isinstance(ready, dict) or not isinstance(lifecycle, dict):
                return unknown
            identity = ready.get("identity")
            if not isinstance(identity, dict) or ready.get("pid") != identity.get("pid"):
                return unknown
            actual = privileges.verify_running(identity, privileges.inspect_process(),
                                                self._expected_argv(directory, ready, lifecycle, parent=parent))
            return {"mode": actual["mode"], "verified": True}
        except (OSError, ValueError, RuntimeError, KeyError):
            return unknown

    def _transition(self, directory: Path) -> dict | None:
        try:
            transition = safe_json(directory / "mode-transition.json")
        except (OSError, ValueError):
            return {"phase": "approval_required"}
        if not isinstance(transition, dict):
            return {"phase": "approval_required"} if (directory / "mode-transition.json").exists() else None
        if transition.get("phase") not in (*MODE_PHASES, "approval_required", "aborted"):
            return {"phase": "approval_required"}
        if transition.get("phase") in MODE_PHASES:
            try:
                owner = transition.get("requestor", {})
                if not isinstance(owner, dict):
                    raise privileges.PrivilegeError("INVALID_MANAGER_IDENTITY")
                if not privileges.same_process(privileges.inspect_process(owner.get("pid")), owner):
                    raise privileges.PrivilegeError("MODE_REQUESTOR_EXITED")
            except (OSError, ValueError, RuntimeError, KeyError):
                return dict(transition, phase="approval_required")
        return transition

    def _require_no_transition(self, directory: Path) -> None:
        if self._transition(directory):
            raise privileges.PrivilegeError("MODE_CHANGE_PENDING_OR_REQUIRES_LOCAL_RETRY")

    @staticmethod
    def _approval_required(worker_id: str) -> dict:
        return {"ok": False, "worker_id": worker_id, "needs_approval": True,
                "mode_transition": {"phase": "approval_required"}}

    def start(self, worker_id: str) -> dict:
        handoff = None
        with directory_lock(self.directory):
            directory, metadata, config = self.local_child(worker_id)
            if self._transition(directory):
                return self._approval_required(worker_id)
            source = self._mode_source(metadata)
            mode = self._requested_mode(metadata)
            owner = self._ambient_identity()
            ambient = owner["mode"] if owner else "normal"
            active = running(directory / "state")
            actual = self._privilege(directory) if active and privileges.WINDOWS else None
            if mode == "admin" and ambient != "admin" and (not actual or not actual["verified"] or actual["mode"] != mode):
                # A normal caller cannot inherit an elevated GUI's token by
                # labelling its Popen child. Leave active intent for that GUI;
                # an explicit Admin override under a normal GUI needs a click.
                if source == "manager" and self.manager_mode() == "admin":
                    self.registration(metadata, config)
                    metadata.update(desired_state="active", run_mode=mode, mode_source=source)
                    atomic_json(directory / "worker.json", metadata)
                    return {"ok": True, "worker_id": worker_id, "running": active,
                            "pending_manager": True, "local_state": "waiting_manager", "run_mode": mode}
                return self._approval_required(worker_id)
            if active and privileges.WINDOWS:
                if not actual["verified"] or actual["mode"] != mode:
                    handoff = (mode, source)
            elif not active and ambient != mode:
                # In particular Admin -> explicit Normal must use the verified
                # unelevated launcher, never a high-token Popen labelled Normal.
                handoff = (mode, source)
            if handoff:
                pass  # Standby, token checks and drain happen outside this lock.
            else:
                self.registration(metadata, config)
                if active:
                    ready = safe_json(directory / "ready.json", {})
                    stop = safe_json(directory / "stop.json", {})
                    if ready.get("launch_id") and stop.get("launch_id") == ready["launch_id"]:
                        raise RuntimeError("Worker is stopping; wait for its current job and delivery")
                metadata.update(desired_state="active", run_mode=mode, mode_source=source)
                atomic_json(directory / "worker.json", metadata)
                outcome = self._spawn(directory, directory / "worker.config.json", mode=mode)
                response = self.remote("resume", child_worker_id=worker_id)
                return {"ok": True, "worker": response["worker"], "run_mode": mode,
                        "mode_source": source, **outcome}
        return self.change_mode(worker_id, handoff[0], mode_source=handoff[1], allow_prompt=False)

    def stop(self, worker_id: str) -> dict:
        with directory_lock(self.directory):
            directory, metadata, _ = self.local_child(worker_id)
            transition = self._transition(directory)
            if transition and transition.get("phase") in MODE_PHASES:
                raise privileges.PrivilegeError("MODE_CHANGE_PENDING")
            if transition:
                atomic_json(directory / "mode-transition.json", dict(transition, phase="aborted"))
            # Pausing shares the relay's claim transaction. A claimed job still
            # finishes and delivers its result; no PID is ever killed here.
            metadata["desired_state"] = "paused"
            atomic_json(directory / "worker.json", metadata)
            response = self.remote("pause", child_worker_id=worker_id)
            ready = safe_json(directory / "ready.json", {})
            if ready.get("launch_id"):
                atomic_json(directory / "stop.json", {"launch_id": ready["launch_id"]})
            if transition:
                (directory / "mode-transition.json").unlink(missing_ok=True)
            active = running(directory / "state")
            return {"ok": True, "worker": response["worker"], "running": active,
                    "local_state": "stopping" if active else "stopped"}

    def start_parent(self) -> dict:
        with directory_lock(self.directory):
            mode = self.manager_mode()
            owner = self._ambient_identity()
            ambient = owner["mode"] if owner else "normal"
            if running(self.parent_state):
                actual = self._privilege(self.parent_directory, parent=True)
                ready = safe_json(self.parent_directory / "ready.json", {})
                if privileges.WINDOWS and (not actual["verified"] or actual["mode"] != mode) and ready.get("launch_id"):
                    # Do not wait here: this method can be called from a job on
                    # the parent being drained. Its result must be acknowledged
                    # before the next supervisor tick starts the replacement.
                    stop = {"launch_id": ready["launch_id"]}
                    if safe_json(self.parent_directory / "stop.json", {}) != stop:
                        atomic_json(self.parent_directory / "stop.json", stop)
                    return {"running": True, "already_running": True, "managed": True,
                            "local_state": "draining", "run_mode": mode}
                return {"running": True, "already_running": True, "managed": bool(ready), "run_mode": mode}
            if ambient != mode:
                return {"running": False, "pending_manager": True,
                        "local_state": "waiting_manager", "run_mode": mode}
            return self._spawn(self.parent_directory, self.config_path, parent=True, mode=mode)

    def inherit_mode(self, worker_id: str, *, allow_prompt: bool = False) -> dict:
        return self.change_mode(worker_id, self.manager_mode(), mode_source="manager", allow_prompt=allow_prompt)

    def change_mode(self, worker_id: str, mode: str, *, mode_source: str = "explicit", allow_prompt: bool = True) -> dict:
        """Explicit local click: authorize standby, drain old job, hand over state.

        UAC is outside all manager/state locks. Until a live same-account token
        and standby receipt are verified, the current worker is untouched.
        The existing worker journal remains the only execution/retry authority.
        """
        if mode not in ("normal", "admin") or mode_source not in ("manager", "explicit"):
            raise ValueError("Choose normal or admin mode")
        owner = self._ambient_identity()
        if owner is None:
            raise privileges.PrivilegeError("WINDOWS_PRIVILEGES_UNAVAILABLE")
        if mode == "admin" and owner["mode"] != "admin" and not allow_prompt:
            return self._approval_required(worker_id)
        with directory_lock(self.directory):
            directory, metadata, config = self.local_child(worker_id)
            previous = self._transition(directory)
            if previous and previous.get("phase") in MODE_PHASES:
                raise privileges.PrivilegeError("MODE_CHANGE_PENDING")
            actual = self._privilege(directory)
            if actual["verified"] and actual["mode"] == mode and not previous:
                ready = safe_json(directory / "ready.json", {})
                if safe_json(directory / "stop.json", {}).get("launch_id") == ready.get("launch_id"):
                    raise privileges.PrivilegeError("WORKER_IS_DRAINING")
                metadata.update(run_mode=mode, mode_source=mode_source, desired_state="active")
                atomic_json(directory / "worker.json", metadata)
                self.registration(metadata, config)
                response = self.remote("resume", child_worker_id=worker_id)
                return {"ok": True, "worker": response["worker"], "running": True,
                        "already_running": True, "run_mode": mode, "mode_source": mode_source, "privilege": actual}
            launch_id = uuid.uuid4().hex
            transition = {"launch_id": launch_id, "phase": "requesting", "mode": mode,
                          "started_at": time.time(), "requestor": owner}
            atomic_json(directory / "mode-transition.json", transition)
        candidate = None
        committed = ready_verified = old_paused = pause_confirmed = False

        def matching_transition() -> dict:
            current = safe_json(directory / "mode-transition.json", {})
            if current.get("launch_id") != launch_id:
                raise privileges.PrivilegeError("OBSOLETE_MODE_REQUEST")
            return current

        def candidate_identity() -> dict:
            identity = candidate.identity()
            privileges.verify_peer(identity, owner, mode)
            if os.path.normcase(identity["image"]) != os.path.normcase(str(Path(sys.executable).resolve())):
                raise privileges.PrivilegeError("PROCESS_IMAGE_MISMATCH")
            return identity

        try:
            # ShellExecuteEx may wait indefinitely at the user's UAC prompt.
            # The manager lock is deliberately NOT held across this call.
            candidate = privileges.launch_standby(self.config_path, self.directory,
                                                 worker_id, launch_id, owner, mode, allow_prompt=allow_prompt)
            if candidate is None:
                with directory_lock(self.directory):
                    matching_transition()
                    (directory / "mode-transition.json").unlink()
                return {"ok": False, "cancelled": True, "worker_id": worker_id}
            deadline = time.monotonic() + 15
            while True:
                identity = candidate_identity()
                receipt = safe_json(directory / ("standby-" + launch_id + ".json"), {})
                if (receipt.get("launch_id") == launch_id
                        and privileges.same_process(identity, receipt.get("identity"))):
                    break
                if time.monotonic() >= deadline:
                    raise privileges.PrivilegeError("STANDBY_NOT_AUTHORIZED")
                time.sleep(0.1)
            privileges.remember_verified_launch(
                candidate, identity, privileges.standby_argv(
                    self.config_path, self.directory, worker_id, launch_id, owner, mode))
            with directory_lock(self.directory):
                matching_transition()
                candidate_identity()
                directory, metadata, config = self.local_child(worker_id)
                check_skills(config)
                self.registration(metadata, config)
                transition["phase"] = "authorized"
                atomic_json(directory / "mode-transition.json", transition)
                # Mark the possibly-applied pause before HTTP: a lost response
                # must not be mistaken for an untouched relay.
                old_paused = True
                self.remote("pause", child_worker_id=worker_id)
                pause_confirmed = True
                metadata["desired_state"] = "paused"
                atomic_json(directory / "worker.json", metadata)
                old_ready = safe_json(directory / "ready.json", {})
                if running(directory / "state"):
                    if not old_ready.get("launch_id"):
                        raise privileges.PrivilegeError("CURRENT_WORKER_HAS_NO_COOPERATIVE_STOP")
                    atomic_json(directory / "stop.json", {"launch_id": old_ready["launch_id"]})
                transition["phase"] = "draining"
                atomic_json(directory / "mode-transition.json", transition)
            deadline = time.monotonic() + MODE_HANDOFF_TIMEOUT
            while running(directory / "state"):
                candidate_identity()
                matching_transition()
                if time.monotonic() >= deadline:
                    raise privileges.PrivilegeError("CURRENT_JOB_STILL_DRAINING")
                time.sleep(0.1)
            with directory_lock(self.directory):
                matching_transition()
                candidate_identity()
                directory, metadata, config = self.local_child(worker_id)
                if running(directory / "state"):
                    raise privileges.PrivilegeError("WORKER_STATE_CHANGED_DURING_HANDOFF")
                metadata.update(run_mode=mode, mode_source=mode_source, desired_state="paused")
                atomic_json(directory / "worker.json", metadata)
                atomic_json(directory / "lifecycle.json", {"launch_id": launch_id, "started_at": time.time(),
                            "entry": "standby", "run_mode": mode, "requestor": owner,
                            "interpreter": str(Path(sys.executable).resolve())})
                transition["phase"] = "starting"
                atomic_json(directory / "mode-transition.json", transition)
                committed = True
            deadline = time.monotonic() + 15
            while True:
                identity = candidate_identity()
                ready = safe_json(directory / "ready.json", {})
                if (ready.get("launch_id") == launch_id and ready.get("pid") == identity["pid"]
                        and privileges.same_process(identity, ready.get("identity"))
                        and running(directory / "state")):
                    ready_verified = True
                    break
                if time.monotonic() >= deadline:
                    raise privileges.PrivilegeError("NEW_WORKER_NOT_READY")
                time.sleep(0.1)
            with directory_lock(self.directory):
                matching_transition()
                candidate_identity()
                directory, metadata, _ = self.local_child(worker_id)
                metadata.update(run_mode=mode, mode_source=mode_source, desired_state="active")
                atomic_json(directory / "worker.json", metadata)
                # From here a lost resume response is reconciled by supervise
                # against this verified running process, without another UAC.
                response = self.remote("resume", child_worker_id=worker_id)
                (directory / "mode-transition.json").unlink()
            return {"ok": True, "worker": response["worker"], "running": True,
                    "pid": identity["pid"], "run_mode": mode,
                    "mode_source": mode_source, "privilege": {"mode": mode, "verified": True}, "mode_transition": None}
        except (OSError, ValueError, RuntimeError, KeyError):
            with directory_lock(self.directory):
                current = safe_json(directory / "mode-transition.json", {})
                if current.get("launch_id") == launch_id:
                    if ready_verified:
                        # Token and ready already match; desired active was
                        # persisted before resume. Allow nonprompting recovery.
                        (directory / "mode-transition.json").unlink()
                    elif not old_paused:
                        # Candidate exits when the request disappears. Existing
                        # desired mode/relay/stop files were never changed.
                        (directory / "mode-transition.json").unlink()
                    else:
                        _, metadata, _ = self.local_child(worker_id)
                        if pause_confirmed:
                            metadata["desired_state"] = "paused"
                            atomic_json(directory / "worker.json", metadata)
                        if committed:
                            atomic_json(directory / "stop.json", {"launch_id": launch_id})
                        current["phase"] = "approval_required"
                        if not pause_confirmed:
                            current["error"] = "RELAY_PAUSE_UNCONFIRMED"
                        atomic_json(directory / "mode-transition.json", current)
            raise
        finally:
            if candidate is not None:
                candidate.close()
            (directory / ("standby-" + launch_id + ".json")).unlink(missing_ok=True)

    def parent_status(self) -> dict:
        active = running(self.parent_state)
        mode = self.manager_mode()
        actual = self._privilege(self.parent_directory, parent=True)
        transition = None
        if active and privileges.WINDOWS and (not actual["verified"] or actual["mode"] != mode):
            transition = {"phase": "draining", "mode": mode}
        return {"worker_id": self.parent_id, "running": active,
                "workspace": "; ".join(self.config["allowed_roots"]),
                "progress": safe_json(self.parent_directory / "progress.json", {}), "parent": True,
                "run_mode": mode, "mode_source": "manager", "privilege": actual, "mode_transition": transition}

    def list_local(self) -> list[dict]:
        rows = []
        manager_mode = self.manager_mode()
        owner = self._ambient_identity()
        ambient = owner["mode"] if owner else "normal"
        for path in sorted(self.directory.iterdir()):
            if not path.is_dir() or path.name.startswith(".") or path.name in ("parent", "ui"):
                continue
            checked_path(path)
            if not (path / "worker.json").is_file():
                continue
            directory, metadata, config = self.local_child(path.name)
            active = running(Path(config["state_dir"]))
            mode = self._requested_mode(metadata, manager_mode)
            source = self._mode_source(metadata)
            transition = self._transition(directory)
            if (not transition and mode == "admin" and ambient != "admin"
                    and metadata["desired_state"] == "active" and not active
                    and not (source == "manager" and manager_mode == "admin")):
                transition = {"phase": "approval_required"}
            # Identity coordinates stay private; UI needs only mode and phase.
            display_transition = ({key: transition[key] for key in ("phase", "mode", "started_at", "error")
                                   if key in transition} if transition else None)
            rows.append({**metadata, "running": active, "run_mode": mode, "mode_source": source,
                         "display_name": metadata.get("display_name") or Path(metadata["workspace"]).name or path.name,
                         "privilege": self._privilege(directory), "mode_transition": display_transition,
                         "pending_delivery": any((directory / "state").glob("*.pending.json")),
                         "unresolved_claim": (directory / "state" / "current_claim.json").exists(),
                         "progress": safe_json(directory / "progress.json", {})})
        return rows

    def status(self) -> dict:
        local = {row["worker_id"]: row for row in self.list_local()}
        response = self.remote("list")
        for row in response["workers"]:
            local[row["worker_id"]] = {**local.get(row["worker_id"], {}), **row}
        parent = {**response.get("manager", {}), **self.parent_status()}
        return {"ok": True, "manager": parent, "workers": list(local.values())}

    def relink(self, relay_url: str, link_code: str, display_name: str | None = None, *, opener=None) -> dict:
        """Link this PC to an account with a one-time link code and refresh parent credentials."""
        result = link_account(relay_url, link_code, display_name, self.config_path, opener=opener)
        with directory_lock(self.directory):
            self.config = validate_config(read_config(self.config_path))
            self.parent_id = self.config["worker_id"]
            self.client = RelayClient(self.config)
            owner = {"format": 1, "parent_id": self.parent_id,
                     "relay_url": self.config["relay_url"], "parent_config": str(self.config_path)}
            atomic_json(self.directory / "owner.json", owner)
            # Ask any running parent process to exit cleanly so supervise() starts it with the new credential.
            (self.parent_directory / "stop.flag").write_text("relink\n", encoding="utf-8")
        return result

    def supervise(self) -> list[str]:
        """Restart desired workers; journal recovery never repeats a command."""
        restarted = []
        parent = self.start_parent()
        if parent.get("local_state") == "draining" or parent.get("pending_manager") or parent.get("running") is False:
            # Keep the orchestrator restart independent of a project job that
            # can take hours to drain. The next tick starts the parent first.
            return restarted
        remote = {row["worker_id"]: row for row in self.remote("list")["workers"]}
        for row in self.list_local():
            registered = remote.get(row["worker_id"], {})
            if "display_name" in registered and registered["display_name"] != row["display_name"]:
                # Old relays omit this field and ignore the optional request
                # name. Once upgraded, reconcile labels without rotating any
                # worker identity, credential, state or running process.
                with directory_lock(self.directory):
                    _, metadata, config = self.local_child(row["worker_id"])
                    self.registration(metadata, config)
            if row.get("mode_transition"):
                continue  # No automatic UAC, fallback mode, or half-finished handoff.
            if registered.get("restart_requested") and row["desired_state"] == "active":
                stopped = self.stop(row["worker_id"])
                if not stopped.get("running"):
                    result = self.start(row["worker_id"])
                    if result.get("ok"):
                        self.remote("ack_restart", child_worker_id=row["worker_id"])
                        restarted.append(row["worker_id"])
                continue
            state = registered.get("state")
            mismatch = privileges.WINDOWS and (not row["privilege"]["verified"] or row["privilege"]["mode"] != row["run_mode"])
            if row["desired_state"] == "active" and (not row["running"] or state != "active" or mismatch):
                result = self.start(row["worker_id"])
                if result.get("ok"):
                    restarted.append(row["worker_id"])
            elif row["desired_state"] == "paused" and (row["running"] or state == "active"):
                self.stop(row["worker_id"])
        return restarted


def serve_claim_wait(config: dict, *, child: bool) -> int:
    """Seconds a Manager-run worker lets the relay hold its claim.

    pc-local cannot be paused on the relay, so it never holds a claim open while a
    stop or privilege handoff may be requested. Project workers are paused on the
    relay before stop.json; a short hold keeps stop latency near poll_seconds.
    """
    return min(config["claim_wait_seconds"], config["poll_seconds"]) if child else 0


def serve(manager: WorkerManager, launch_id: str, worker_id: str | None) -> None:
    # Do not acquire the manager lock here: start holds it while waiting for
    # readiness. Worker state locks serialize real process ownership.
    if worker_id:
        directory, _, config = manager.local_child(worker_id)
    else:
        directory, config = manager.parent_directory, dict(manager.config)
        config["progress_path"] = str(directory / "progress.json")
    lifecycle = safe_json(directory / "lifecycle.json", {})
    if lifecycle.get("launch_id") != launch_id:
        raise ValueError("Obsolete launch request")
    mode = lifecycle.get("run_mode", "normal")
    if mode not in ("normal", "admin") or lifecycle.get("entry", "serve") not in ("serve", "standby"):
        raise privileges.PrivilegeError("INVALID_WORKER_PRIVILEGE_REQUEST")
    identity = None
    if privileges.WINDOWS:
        identity = privileges.inspect_process()
        if identity["mode"] != mode:
            raise privileges.PrivilegeError("ACTUAL_PRIVILEGE_MISMATCH")
        if lifecycle.get("requestor"):
            privileges.verify_peer(identity, lifecycle.get("requestor", {}), mode)
    elif mode != "normal":
        raise privileges.PrivilegeError("WINDOWS_PRIVILEGES_UNAVAILABLE")
    state = Path(config["state_dir"])
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    with WorkerLock(state):
        check_skills(config)
        interpreter = Path(sys.executable)
        if os.name == "nt" and interpreter.name.lower() == "pythonw.exe":
            interpreter = interpreter.with_name("python.exe")
            if not interpreter.is_file():
                raise privileges.PrivilegeError("MANAGER_INTERPRETER_UNAVAILABLE")
        config["manager_execution"] = {"manager_worker_id": manager.parent_id,
                "argv_prefix": [str(interpreter), "-X", "utf8", str(SOURCE / "manage_workers.py"),
                                "--parent-config", str(manager.config_path), "--data-dir", str(manager.directory)]}
        worker = Worker(config)
        atomic_json(directory / "ready.json", {"launch_id": launch_id, "pid": os.getpid(),
                                              "ready_at": time.time(), "identity": identity})
        try:
            while True:
                if safe_json(directory / "stop.json", {}).get("launch_id") == launch_id:
                    # Pause happened first on the relay. Resolve an ambiguous
                    # existing claim and flush pending results, never claim new
                    # child work. If offline, keep the receipts for next start.
                    if worker_id and (worker.claim_path.exists() or any(state.glob("*.pending.json"))):
                        try:
                            worker.run_once(claim_wait=0)  # drain only; never hold for new work
                        except (urllib.error.URLError, TimeoutError, ConnectionError):
                            _emit(worker.progress, "relay_unavailable", status="offline")
                    break
                started = time.monotonic()
                try:
                    worker.run_once(claim_wait=serve_claim_wait(worker.config, child=bool(worker_id)))
                except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
                    _emit(worker.progress, "relay_unavailable", status="offline")
                    print("Relay unavailable (" + type(error).__name__ + "); keeping journal.", flush=True)
                    time.sleep(config["poll_seconds"])
                    continue
                worker.idle_pause(started)
        finally:
            atomic_json(directory / "exited.json", {"launch_id": launch_id, "exited_at": time.time(),
                        "pending_delivery": any(state.glob("*.pending.json")),
                        "unresolved_claim": worker.claim_path.exists()})


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent-config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--data-dir", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("--workspace", type=Path, required=True)
    create.add_argument("--no-start", action="store_true")
    create.add_argument("--name", dest="display_name")
    create.add_argument("--create-directory", action="store_true",
                        help="Create this exact new project directory inside an existing parent")
    create.add_argument("--authorize-folder", action="store_true",
                        help="Authorize this exact project directory outside the default workspace roots")
    for name in ("start", "stop"):
        commands.add_parser(name).add_argument("--worker", required=True)
    rename = commands.add_parser("rename")
    rename.add_argument("--worker", required=True)
    rename.add_argument("--name", required=True)
    commands.add_parser("list")
    commands.add_parser("start-parent")
    link = commands.add_parser("link", help="Exchange a one-time web link code for this PC's worker credential")
    link.add_argument("--relay-url", default=DEFAULT_RELAY_URL)
    link.add_argument("--code", required=True, help="One-time link code from the Web dashboard")
    link.add_argument("--name", dest="display_name", default=None, help="Display name for this PC")
    for name in ("serve", "serve-parent"):
        command = commands.add_parser(name)
        command.add_argument("--launch-id", required=True)
        if name == "serve":
            command.add_argument("--worker", required=True)
    args = parser.parse_args(argv)
    if args.command == "link":
        result = link_account(args.relay_url, args.code, args.display_name, args.parent_config)
        print(json.dumps(result, ensure_ascii=False))
        return
    manager = WorkerManager(args.parent_config, args.data_dir,
                            initialize=args.command not in ("serve", "serve-parent"))
    if args.command in ("serve", "serve-parent"):
        serve(manager, args.launch_id, getattr(args, "worker", None))
        return
    if args.command == "create":
        result = manager.create(args.workspace, start=not args.no_start, authorize=args.authorize_folder,
                                display_name=args.display_name, create_directory=args.create_directory)
    elif args.command == "rename":
        result = manager.rename(args.worker, args.name)
    elif args.command in ("start", "stop"):
        result = getattr(manager, args.command)(args.worker)
    elif args.command == "start-parent":
        result = manager.start_parent()
    else:
        result = manager.status()
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        # HTTP failures can include proxy URLs; no raw credentials/body/traceback.
        detail = "HTTP " + str(error.code) if isinstance(error, urllib.error.HTTPError) else type(error).__name__
        print(json.dumps({"ok": False, "error": detail, "hint": "Check local manager status and NUC manager capability"}))
        raise SystemExit(1)

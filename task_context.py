"""Load locally configured instruction files without running or installing anything.

A ready context proves bounded files were read, not that a model understood or
followed them. Rechecking hashes before mutations detects changed policy files.
This is not an OS sandbox or proof that arbitrary shell code obeys the policies.
"""
from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
import re
import stat
import time


REQUIRED_SKILLS = ("superpowers", "graphify", "ponytail")
MAX_INSTRUCTION_BYTES = 65536


class PolicyRejected(ValueError):
    def __init__(self, message: str, data: dict | None = None):
        super().__init__(message)
        self.data = {"policy_ready": False, **(data or {})}


def _within(path: Path, roots: list[Path]) -> bool:
    return any(path == root or root in path.parents for root in roots)


def _roots(config: dict) -> list[Path]:
    values = config.get("allowed_roots")
    if not isinstance(values, list) or not values:
        raise PolicyRejected("allowed_roots must contain existing absolute directories")
    roots = []
    for value in values:
        if not isinstance(value, str) or "\0" in value:
            raise PolicyRejected("Invalid allowed_root")
        root = Path(value)
        if not root.is_absolute() or not root.is_dir():
            raise PolicyRejected("Every allowed_root must be an existing absolute directory")
        # validate_config canonicalizes these once at worker startup. Do not
        # silently grant a different root if a later command changes a symlink.
        roots.append(root)
    return roots


def _absolute(raw: object) -> Path:
    if not isinstance(raw, str) or not raw or "\0" in raw:
        raise PolicyRejected("An absolute filesystem path is required")
    path = Path(raw)
    if not path.is_absolute():
        raise PolicyRejected("An absolute filesystem path is required")
    return path


def _workspace(raw: object, config: dict) -> Path:
    workspace = _absolute(raw).resolve(strict=True)
    if not workspace.is_dir() or not _within(workspace, _roots(config)):
        raise PolicyRejected("Workspace must be an existing directory inside allowed_roots")
    return workspace


def _instruction(raw: object, *, require_nonempty: bool) -> dict:
    path = _absolute(raw).resolve(strict=True)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise PolicyRejected("Instruction path must be a regular file")
        if before.st_size > MAX_INSTRUCTION_BYTES:
            raise PolicyRejected("Instruction file exceeds 65536 bytes")
        payload = stream.read(MAX_INSTRUCTION_BYTES + 1)
        after = os.fstat(stream.fileno())
    signature = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    if len(payload) > MAX_INSTRUCTION_BYTES:
        raise PolicyRejected("Instruction file exceeds 65536 bytes")
    if signature(before) != signature(after) or len(payload) != after.st_size:
        raise PolicyRejected("Instruction file changed while reading; begin the task again")
    content = payload.decode("utf-8-sig", errors="strict")
    if require_nonempty and not content.strip():
        raise PolicyRejected("Required instruction file is empty")
    return {"path": str(path), "sha256": hashlib.sha256(payload).hexdigest(), "content": content}


def _skills(config: dict) -> dict:
    configured = config.get("skill_files")
    if not isinstance(configured, dict):
        configured = {}
    missing = []
    skills = {}
    for name in REQUIRED_SKILLS:
        raw_path = configured.get(name)
        try:
            if raw_path is None:
                raise PolicyRejected("Not configured in worker skill_files")
            skills[name] = _instruction(raw_path, require_nonempty=True)
        except (OSError, ValueError, RuntimeError) as error:
            missing.append({"name": name, "path": raw_path if isinstance(raw_path, str) else None,
                            "reason": str(error)})
    extra = sorted(str(key) for key in configured if key not in REQUIRED_SKILLS)
    if missing or extra:
        raise PolicyRejected("Exactly three usable local instruction files are required", {
            "missing": missing, "unexpected_skill_names": extra,
            "required_skill_names": list(REQUIRED_SKILLS),
        })
    return skills


def _runtime_context(config: dict) -> dict:
    """Expose only nonsecret runtime facts supplied by the managed worker process."""
    data = {
        "worker_id": config.get("worker_id"),
        "allowed_roots": [str(root) for root in _roots(config)],
        "worker_routing": {
            "question": "Use an existing worker (choose its exact ID) or create/reuse a worker for this project?",
            "instructions": (
                "Honor the user's explicit selection for this task; otherwise ask once before project work. "
                "A context or a new chat never creates a worker. Use pc_status for shared project workers, "
                "display names, IDs, workspaces and current jobs. The same canonical project folder reuses "
                "one worker across chats. For a new project, use the configured manager worker's context "
                "and append create --workspace <project_folder> to manager_execution.argv_prefix; do not "
                "guess Python, source or config paths. Use --authorize-folder only for the exact folder "
                "authorized by the user; --create-directory creates only that requested project directory "
                "inside an existing parent. Read the returned child ID, then load and read that child's own "
                "context before project commands. Keep the choice for this task, not per command. "
                "The worker_choice handshake requires the updated relay tool schema; this guidance "
                "alone does not add server-side selection binding to an older relay."
            ),
        },
    }
    execution = config.get("manager_execution")
    if execution is not None:
        if (not isinstance(execution, dict)
                or not isinstance(execution.get("manager_worker_id"), str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", execution["manager_worker_id"])
                or not isinstance(execution.get("argv_prefix"), list)
                or not 1 <= len(execution["argv_prefix"]) <= 32
                or any(not isinstance(value, str) or not 1 <= len(value) <= 4096 or "\0" in value
                       for value in execution["argv_prefix"])):
            raise PolicyRejected("Invalid manager execution metadata in worker runtime")
        data["manager_execution"] = {"manager_worker_id": execution["manager_worker_id"],
                                     "argv_prefix": list(execution["argv_prefix"])}
    return data


def run_context_job(job: dict, config: dict) -> dict:
    result = {"status": "succeeded", "steps": [], "started_at": time.time()}
    try:
        expires = job.get("expires_at")
        if (type(expires) not in (int, float)
                or (type(expires) is float and not math.isfinite(expires))
                or expires <= time.time()):
            raise PolicyRejected("Context job expired or expires_at is invalid")
        arguments = job.get("arguments")
        if not isinstance(arguments, dict) or set(arguments) != {"workspace"}:
            raise PolicyRejected("Context arguments must contain only workspace; policy paths come from worker configuration")
        raw_workspace = arguments["workspace"]
        workspace = _workspace(str(_roots(config)[0]) if raw_workspace is None else raw_workspace, config)
        skills = _skills(config)
        agents = workspace / "AGENTS.md"
        project_instructions = None
        if agents.exists() or agents.is_symlink():
            if not _within(agents.resolve(strict=True), _roots(config)):
                raise PolicyRejected("Workspace AGENTS.md resolves outside allowed_roots")
            project_instructions = _instruction(str(agents), require_nonempty=False)
        result["data"] = {**_runtime_context(config), "workspace": str(workspace), "skills": skills,
                          "project_instructions": project_instructions, "policy_ready": True}
    except (OSError, ValueError, RuntimeError, TypeError) as error:
        result.update(status="rejected", error=str(error),
                      data=getattr(error, "data", {"policy_ready": False}))
    result["finished_at"] = time.time()
    return result


def assert_current_policy(job: dict, config: dict) -> None:
    """Verify a server-bound context is still current before a mutation starts."""
    expected = job.get("expected_skill_hashes")
    if (not isinstance(expected, dict) or set(expected) != set(REQUIRED_SKILLS)
            or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
                   for value in expected.values())):
        raise PolicyRejected("expected_skill_hashes must include all three lowercase SHA-256 hashes")
    skills = _skills(config)
    changed = [name for name in REQUIRED_SKILLS if skills[name]["sha256"] != expected[name]]
    if changed:
        raise PolicyRejected("Instruction files changed; begin the task again", {"changed": changed})
    workspace = _workspace(job.get("expected_workspace"), config)
    if job.get("kind", "commands") == "commands":
        steps = job.get("steps")
        if not isinstance(steps, list):
            raise PolicyRejected("steps must be a list")
        paths = []
        for step in steps:
            if not isinstance(step, dict):
                raise PolicyRejected("Each step must be an object")
            paths.append(step.get("cwd"))
    elif job.get("kind") == "file" and job.get("operation") in ("write", "edit"):
        arguments = job.get("arguments")
        if not isinstance(arguments, dict):
            raise PolicyRejected("File arguments must be an object")
        paths = [arguments.get("path")]
    else:
        raise PolicyRejected("Policy binding is only valid for commands and file mutations")
    for raw_path in paths:
        # A preceding command may create a child checkout or venv directory.
        resolved = _absolute(raw_path).resolve(strict=False)
        if not _within(resolved, [workspace]):
            raise PolicyRejected("Command cwd or file target is outside the task workspace")

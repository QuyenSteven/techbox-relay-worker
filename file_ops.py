"""Bounded deterministic file operations for the relay worker (Python 3.11+).

allowed_roots restricts these operations' resolved paths, not the OS permissions
of shell commands. It is not an OS sandbox. Hash preconditions protect ordinary
stale edits; callers must not concurrently modify the same path outside this
worker. Portable Python cannot make os.replace a compare-and-swap against an
uncooperative editor or a concurrently replaced parent directory.
"""
from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
import re
import stat
import tempfile
import time


MAX_READ_BYTES = 65536
MAX_HASH_BYTES = 16 * 1024 * 1024
MAX_WRITE_BYTES = 1024 * 1024
MAX_LIST_ENTRIES = 200


class FileJobRejected(ValueError):
    """Invalid, stale, expired, or out-of-scope request; no write is performed."""


def _integer(arguments: dict, name: str, default: int, low: int, high: int) -> int:
    value = arguments.get(name, default)
    if type(value) is not int or not low <= value <= high:
        raise FileJobRejected(f"{name} must be an integer between {low} and {high}")
    return value


def _roots(config: dict) -> list[Path]:
    values = config.get("allowed_roots")
    if not isinstance(values, list) or not values:
        raise FileJobRejected("allowed_roots must contain existing absolute directories")
    roots = []
    for value in values:
        if not isinstance(value, str) or not value or "\0" in value:
            raise FileJobRejected("Invalid allowed_root")
        candidate = Path(value)
        if not candidate.is_absolute() or not candidate.is_dir():
            raise FileJobRejected("Every allowed_root must be an existing absolute directory")
        roots.append(candidate.resolve(strict=True))
    return roots


def _within(path: Path, roots: list[Path]) -> bool:
    return any(path == root or root in path.parents for root in roots)


def _link_info(info: os.stat_result) -> bool:
    # Windows junctions and other reparse points are not all reported by
    # Path.is_symlink() on Python 3.11.
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def _reject_links(path: Path) -> None:
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if _link_info(info):
            raise FileJobRejected("Writes through symlinks or reparse points are refused")


def _resolve(raw_path: object, roots: list[Path], *, writing: bool = False) -> Path:
    if not isinstance(raw_path, str) or not raw_path or "\0" in raw_path:
        raise FileJobRejected("path must be an absolute filesystem path")
    path = Path(raw_path)
    if not path.is_absolute():
        raise FileJobRejected("path must be absolute")
    if writing:
        _reject_links(path)
    try:
        resolved = path.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise FileJobRejected("path cannot be resolved") from exc
    if not _within(resolved, roots):
        raise FileJobRejected("path is outside allowed_roots")
    if writing:
        if resolved in roots:
            raise FileJobRejected("An allowed root cannot be replaced")
        if not resolved.parent.is_dir():
            raise FileJobRejected("Parent directory does not exist")
        _reject_links(resolved)
    return resolved


def _snapshot(path: Path, limit: int = MAX_HASH_BYTES) -> tuple[bytes, os.stat_result]:
    """Read a bounded regular file and detect ordinary changes while reading."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError as exc:
        raise FileJobRejected("File does not exist") from exc
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise FileJobRejected("path must refer to a regular file")
        if before.st_size > limit:
            raise FileJobRejected(f"File exceeds the {limit}-byte operation limit")
        payload = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if len(payload) > limit:
        raise FileJobRejected(f"File exceeds the {limit}-byte operation limit")
    fingerprint = lambda info: (info.st_dev, info.st_ino, info.st_size,
                                info.st_mtime_ns, info.st_ctime_ns)
    if fingerprint(before) != fingerprint(after) or len(payload) != after.st_size:
        raise FileJobRejected("File changed during read; read it again")
    return payload, after


def _digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _expected(arguments: dict, *, allow_missing: bool) -> str:
    expected = arguments.get("expected_sha256")
    if allow_missing and expected == "MISSING":
        return expected
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        suffix = " or MISSING" if allow_missing else ""
        raise FileJobRejected("expected_sha256 must be a lowercase SHA-256 hash" + suffix)
    return expected


def _current(path: Path, expected: str, limit: int = MAX_HASH_BYTES):
    try:
        info = path.lstat()
    except FileNotFoundError:
        if expected == "MISSING":
            return None, None
        raise FileJobRejected("File does not exist; expected_sha256 does not match") from None
    if _link_info(info):
        raise FileJobRejected("Writes to symlinks or reparse points are refused")
    if not stat.S_ISREG(info.st_mode):
        raise FileJobRejected("Write target must be a regular file")
    if expected == "MISSING":
        raise FileJobRejected("File already exists; expected_sha256 does not match")
    payload, info = _snapshot(path, limit)
    if _digest(payload) != expected:
        raise FileJobRejected("File changed; expected_sha256 does not match")
    return payload, info


def _expiry(job: dict) -> None:
    value = job.get("expires_at")
    if (type(value) not in (int, float)
            or (type(value) is float and not math.isfinite(value))
            or value <= time.time()):
        raise FileJobRejected("Job expired or expires_at is invalid")


def _atomic_write(path: Path, payload: bytes, expected: str,
                  info: os.stat_result | None, job: dict, roots: list[Path]) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=".relay-write-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if info is not None:
            os.chmod(temporary, stat.S_IMODE(info.st_mode))
        _expiry(job)
        if _resolve(str(path), roots, writing=True) != path:
            raise FileJobRejected("Parent directory changed during operation")
        _current(path, expected)
        if expected == "MISSING":
            # An atomic hard-link publication also refuses a target created by
            # another process after the existence check. Both paths share a dir.
            try:
                os.link(temporary, path)
            except FileExistsError as exc:
                raise FileJobRejected("File appeared before publication") from exc
        else:
            os.replace(temporary, path)
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _list(path: Path, arguments: dict) -> dict:
    if not path.is_dir():
        raise FileJobRejected("List path must be an existing directory")
    limit = _integer(arguments, "limit", MAX_LIST_ENTRIES, 1, MAX_LIST_ENTRIES)
    entries = []
    truncated = False
    with os.scandir(path) as iterator:
        for entry in iterator:
            if len(entries) == limit:
                truncated = True
                break
            try:
                info = entry.stat(follow_symlinks=False)
                kind = ("symlink" if _link_info(info) else
                        "directory" if stat.S_ISDIR(info.st_mode) else
                        "file" if stat.S_ISREG(info.st_mode) else "other")
                size = info.st_size if kind == "file" else None
            except FileNotFoundError:
                kind, size = "unavailable", None
            entries.append({"name": entry.name, "type": kind, "size": size})
    return {"path": str(path), "entries": entries, "truncated": truncated,
            "limit": limit, "order": "filesystem"}


def _read(path: Path, arguments: dict) -> dict:
    offset = _integer(arguments, "offset", 0, 0, 2**63 - 1)
    maximum = _integer(arguments, "max_bytes", MAX_READ_BYTES, 1, MAX_READ_BYTES)
    payload, info = _snapshot(path)
    chunk = payload[offset:offset + maximum]
    return {"path": str(path), "content": chunk.decode("utf-8", errors="replace"),
            "encoding": "utf-8", "decoding_errors": "replace",
            "sha256": _digest(payload), "size": info.st_size,
            "offset": offset, "next_offset": offset + len(chunk),
            "bytes_read": len(chunk), "truncated": offset + len(chunk) < len(payload)}


def _write(path: Path, arguments: dict, job: dict, roots: list[Path], *, edit: bool) -> dict:
    expected = _expected(arguments, allow_missing=not edit)
    previous, info = _current(path, expected, MAX_WRITE_BYTES if edit else MAX_HASH_BYTES)
    if edit:
        old_text, new_text = arguments.get("old_text"), arguments.get("new_text")
        if not isinstance(old_text, str) or not old_text or not isinstance(new_text, str):
            raise FileJobRejected("edit requires nonempty old_text and a string new_text")
        if len(old_text.encode("utf-8")) > MAX_WRITE_BYTES or len(new_text.encode("utf-8")) > MAX_WRITE_BYTES:
            raise FileJobRejected("Edit text exceeds the 1-MiB limit")
        try:
            content = previous.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise FileJobRejected("Edit target must be valid UTF-8") from exc
        occurrence = content.find(old_text)
        if occurrence < 0 or content.find(old_text, occurrence + 1) >= 0:
            raise FileJobRejected("old_text must occur exactly once")
        content = content.replace(old_text, new_text, 1)
    else:
        content = arguments.get("content")
        if not isinstance(content, str):
            raise FileJobRejected("write requires a string content")
    payload = content.encode("utf-8")
    if len(payload) > MAX_WRITE_BYTES:
        raise FileJobRejected("Written content exceeds the 1-MiB limit")
    _atomic_write(path, payload, expected, info, job, roots)
    return {"path": str(path), "sha256": _digest(payload), "size": len(payload),
            "created": expected == "MISSING", "encoding": "utf-8"}


def run_file_job(job: dict, config: dict) -> dict:
    """Execute exactly one requested operation, returning a bounded JSON result."""
    result = {"status": "rejected", "steps": [], "data": {}, "started_at": time.time()}
    try:
        if not isinstance(job, dict) or job.get("kind") != "file":
            raise FileJobRejected("Expected a file job")
        _expiry(job)
        operation = job.get("operation")
        if operation not in ("list", "read", "write", "edit"):
            raise FileJobRejected("Unsupported file operation")
        arguments = job.get("arguments")
        if not isinstance(arguments, dict):
            raise FileJobRejected("arguments must be an object")
        roots = _roots(config)
        path = _resolve(arguments.get("path"), roots, writing=operation in ("write", "edit"))
        if operation == "list":
            data = _list(path, arguments)
        elif operation == "read":
            data = _read(path, arguments)
        else:
            data = _write(path, arguments, job, roots, edit=operation == "edit")
        result.update(status="succeeded", data=data)
    except (FileJobRejected, UnicodeError, ValueError, TypeError) as exc:
        result["error"] = str(exc)
    except OSError as exc:
        result.update(status="failed", error=f"{type(exc).__name__}: {exc}")
    finally:
        result["finished_at"] = time.time()
    return result

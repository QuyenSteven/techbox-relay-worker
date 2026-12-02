"""Prepare the existing Windows pc-local identity and run its worker in this terminal.

Only the worker's private config is imported from the NUC. No relay configuration,
startup task, service, model, or external package is installed here.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from file_ops import FileJobRejected, _reject_links, _snapshot, run_file_job
from task_context import REQUIRED_SKILLS, run_context_job
from worker import Worker, WorkerLock, read_json, validate_config


SOURCE = Path(__file__).resolve().parent
RELAY_ORIGIN = "https://mcp.techboxcorp.id.vn"
WORKER_ID = "pc-local"
MAX_CONFIG_BYTES = 65536
MAX_SKILL_BYTES = 512 * 1024
USER_AGENT = "TechboxHybridRelay/0.2.0"
DEFAULT_SKILL_SOURCES = {
    "superpowers": "https://raw.githubusercontent.com/obra/superpowers/main/skills/using-superpowers/SKILL.md",
    "graphify": "https://raw.githubusercontent.com/safishamsi/graphify/main/skills/graphify/SKILL.md",
    "ponytail": "https://raw.githubusercontent.com/QuyenSteven/techbox-relay-worker/main/policies/ponytail-full.md",
}

# Values are passed as data through the environment, never interpolated into
# PowerShell code. Persist only the changed DACL, retaining owner/group/auditing.
POWERSHELL_ACL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$report = [ordered]@{
    protocol = 'techbox-acl-v1'; ok = $false; stage = 'inspect'; reason = 'native_error'
    error_type = $null; hresult = $null; filesystem = 'unknown'
    language = [string]$ExecutionContext.SessionState.LanguageMode
}
if ($report.language -ne 'FullLanguage') {
    $report.reason = 'unsupported_language'
    $report | ConvertTo-Json -Compress
    exit 1
}
try {
    $path = $env:TECHBOX_PC_ACL_PATH
    $item = Get-Item -LiteralPath $path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        $report.reason = 'unsafe_path'
        throw 'Reparse point refused'
    }
    try {
        $format = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($path)).DriveFormat
        switch ($format.ToUpperInvariant()) {
            'NTFS' { $report.filesystem = 'NTFS' }
            'REFS' { $report.filesystem = 'ReFS' }
            'FAT' { $report.filesystem = 'FAT' }
            'FAT32' { $report.filesystem = 'FAT32' }
            'EXFAT' { $report.filesystem = 'exFAT' }
            default { $report.filesystem = 'other' }
        }
    } catch { $report.filesystem = 'unknown' }
    $current = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $sids = @($current,
        [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
        [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    $expected = @($sids | ForEach-Object { $_.Value })
    $sections = [Security.AccessControl.AccessControlSections]'Access, Owner, Group'
    if ($item.PSIsContainer) {
        $before = [IO.Directory]::GetAccessControl($path, $sections)
    } else {
        $before = [IO.File]::GetAccessControl($path, $sections)
    }
    $owner = $before.GetOwner([Security.Principal.SecurityIdentifier])
    $group = $before.GetGroup([Security.Principal.SecurityIdentifier])
    if ($owner.Value -notin $expected) {
        $report.reason = 'untrusted_owner'
        throw 'Private path owner is outside the allowed principals'
    }
    $report.stage = 'build'
    $inherit = [Security.AccessControl.InheritanceFlags]::None
    if ($item.PSIsContainer) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    } else {
        $acl = [Security.AccessControl.FileSecurity]::new()
    }
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $sids) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]::FullControl, $inherit,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    $report.stage = 'apply'
    if ($item.PSIsContainer) {
        [IO.Directory]::SetAccessControl($path, $acl)
    } else {
        [IO.File]::SetAccessControl($path, $acl)
    }
    $report.stage = 'verify'
    if ($item.PSIsContainer) {
        $check = [IO.Directory]::GetAccessControl($path, $sections)
    } else {
        $check = [IO.File]::GetAccessControl($path, $sections)
    }
    $rules = @($check.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    $failure = $null
    if (-not $check.AreAccessRulesProtected) { $failure = 'unprotected_dacl' }
    elseif ($rules.Count -ne 3) { $failure = 'wrong_rule_count' }
    elseif ($check.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $owner.Value) { $failure = 'owner_changed' }
    elseif ($check.GetGroup([Security.Principal.SecurityIdentifier]).Value -ne $group.Value) { $failure = 'group_changed' }
    if ($null -ne $failure) {
        $report.reason = $failure
        throw 'Private DACL verification failed'
    }
    $seen = @{}
    foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Value
        $failure = $null
        if ($seen.ContainsKey($sid)) { $failure = 'duplicate_sid' }
        elseif ($rule.IsInherited) { $failure = 'inherited_rule' }
        elseif ($sid -notin $expected) { $failure = 'unexpected_sid' }
        elseif ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { $failure = 'non_allow_rule' }
        elseif ($rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl) { $failure = 'wrong_rights' }
        elseif ($rule.InheritanceFlags -ne $inherit) { $failure = 'wrong_inheritance' }
        elseif ($rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None) { $failure = 'wrong_propagation' }
        if ($null -ne $failure) {
            $report.reason = $failure
            throw 'Private DACL verification failed'
        }
        $seen[$sid] = $true
    }
    $report.ok = $true
    $report.stage = 'verified'
    $report.reason = 'ok'
} catch {
    if ($report.reason -eq 'native_error') {
        $cause = $_.Exception.GetBaseException()
        $report.error_type = $cause.GetType().FullName
        $report.hresult = $cause.HResult
    }
    $report | ConvertTo-Json -Compress
    exit 1
}
$report | ConvertTo-Json -Compress
exit 0
"""


class InstallError(RuntimeError):
    pass


def checked_path(path: Path) -> Path:
    path = Path(path)
    if not path.is_absolute():
        raise InstallError("Installer paths must be absolute")
    try:
        _reject_links(path)
    except (OSError, FileJobRejected) as error:
        raise InstallError("Installer paths cannot contain symlinks or reparse points") from error
    return path


def _acl_report(stdout: bytes) -> dict:
    """Accept only the helper's bounded diagnostic schema, never raw stderr."""
    try:
        if not isinstance(stdout, bytes) or not 0 < len(stdout) <= 4096:
            raise ValueError("Missing or oversized response")
        report = json.loads(stdout.decode("ascii"))
        fields = {"protocol", "ok", "stage", "reason", "error_type", "hresult", "filesystem", "language"}
        if not isinstance(report, dict) or set(report) != fields:
            raise ValueError("Unexpected response fields")
        if (report["protocol"] != "techbox-acl-v1" or type(report["ok"]) is not bool
                or report["stage"] not in ("inspect", "build", "apply", "verify", "verified")
                or report["reason"] not in ("ok", "native_error", "unsupported_language", "unsafe_path", "untrusted_owner",
                                             "verification_failed", "unprotected_dacl", "wrong_rule_count", "owner_changed",
                                             "group_changed", "duplicate_sid", "inherited_rule", "unexpected_sid", "non_allow_rule",
                                             "wrong_rights", "wrong_inheritance", "wrong_propagation")
                or report["filesystem"] not in ("unknown", "other", "NTFS", "ReFS", "FAT", "FAT32", "exFAT")
                or report["language"] not in ("FullLanguage", "ConstrainedLanguage", "RestrictedLanguage", "NoLanguage")):
            raise ValueError("Unexpected response values")
        if report["reason"] == "native_error":
            kind = report["error_type"]
            if (not isinstance(kind, str) or len(kind) > 160
                    or not re.fullmatch(r"System(?:\.[A-Za-z_][A-Za-z0-9_`+]*)+", kind)
                    or type(report["hresult"]) is not int or not -(2 ** 31) <= report["hresult"] < 2 ** 31):
                raise ValueError("Invalid native diagnostic")
        elif report["error_type"] is not None or report["hresult"] is not None:
            raise ValueError("Unexpected native diagnostic")
        if report["ok"]:
            if (report["stage"], report["reason"], report["language"]) != ("verified", "ok", "FullLanguage"):
                raise ValueError("Invalid success result")
        elif report["reason"] == "ok" or report["stage"] == "verified":
            raise ValueError("Invalid failure result")
        return report
    except (UnicodeError, ValueError, TypeError, KeyError) as error:
        raise InstallError("Windows DACL helper returned an invalid diagnostic; worker was not started") from error


def protect_path(path: Path) -> None:
    path = checked_path(path)
    info = path.lstat()
    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise InstallError("Private paths must be regular files or directories")
    environment = dict(os.environ, TECHBOX_PC_ACL_PATH=str(path))
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", POWERSHELL_ACL_SCRIPT],
            env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise InstallError("Cannot apply private Windows permissions") from error
    try:
        report = _acl_report(result.stdout)
    except InstallError as error:
        raise InstallError(str(error) + "; exit=" + str(result.returncode)
                           + "; path=" + json.dumps(str(path), ensure_ascii=True)) from error
    if result.returncode or not report["ok"]:
        detail = "; ".join(key + "=" + report[key] for key in ("stage", "reason", "filesystem", "language"))
        if report["error_type"] is not None:
            detail += "; exception=" + report["error_type"] + "; hresult=0x" + format(report["hresult"] & 0xffffffff, "08X")
        raise InstallError("Windows private DACL failed: " + detail + "; exit=" + str(result.returncode)
                           + "; path=" + json.dumps(str(path), ensure_ascii=True) + "; worker was not started")
    checked_path(path)


def read_config(path: Path) -> dict:
    try:
        payload, _ = _snapshot(checked_path(path), MAX_CONFIG_BYTES)
        return json.loads(payload.decode("utf-8-sig"))
    except (OSError, ValueError) as error:
        raise InstallError("Private worker config must be regular UTF-8 JSON of at most 65536 bytes") from error


def candidate_config(raw, workspace: Path, state: Path, skill_files: dict,
                     *, existing: bool = False) -> dict:
    """Retarget only a first import; never silently migrate existing local state."""
    try:
        if not isinstance(raw, dict) or raw.get("worker_id") != WORKER_ID:
            raise ValueError("Wrong worker identity")
        if raw.get("relay_url", "").rstrip("/") != RELAY_ORIGIN:
            raise ValueError("Wrong relay origin")
        if set(skill_files) != set(REQUIRED_SKILLS):
            raise ValueError("Three instruction files are required")
        local = {
            "allowed_roots": [str(checked_path(workspace).resolve(strict=True))],
            "state_dir": str(checked_path(state).resolve()),
            "skill_files": {name: str(Path(skill_files[name])) for name in REQUIRED_SKILLS},
        }
        for path in local["skill_files"].values():
            if not Path(path).is_absolute():
                raise ValueError("Skill paths must be absolute")
        if existing:
            if any(raw.get(key) != value for key, value in local.items()):
                raise ValueError("Existing configuration targets another local layout")
        else:
            previous = raw.get("state_dir")
            if isinstance(previous, str):
                old_state = Path(previous)
                if (old_state.is_absolute() and old_state.exists()
                        and old_state.resolve() != Path(local["state_dir"])):
                    raise ValueError("An existing state directory would be abandoned")
        return validate_config(dict(raw, **local))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        raise InstallError("Invalid or conflicting pc-local configuration; existing files were preserved") from error


def _fetch_skill_url(url: str) -> bytes:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise InstallError("Skill source URL must use HTTPS")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = response.read(MAX_SKILL_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise InstallError(f"Could not download skill from {parsed.hostname}: {type(error).__name__}") from error
    if len(data) > MAX_SKILL_BYTES:
        raise InstallError("Downloaded skill file exceeds 512 KiB limit")
    return data


def download_skills(target_dir: Path, *, sources: dict[str, str] | None = None,
                    repair: bool = False, fetch=None) -> dict[str, str]:
    """Download Superpowers, Graphify and Ponytail skill files from GitHub into target_dir.

    Existing non-empty UTF-8 skill files are preserved unless repair=True.
    Missing or corrupted files still block tasks until repaired.
    """
    source_map = dict(DEFAULT_SKILL_SOURCES if sources is None else sources)
    root = checked_path(Path(target_dir)).resolve()
    root.mkdir(parents=True, exist_ok=True)
    fetcher = fetch or _fetch_skill_url
    paths = {}
    for name in REQUIRED_SKILLS:
        dest = checked_path(root / name / "SKILL.md")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not repair and dest.is_file():
            try:
                existing = dest.read_bytes()
                if 0 < len(existing) <= MAX_SKILL_BYTES:
                    existing.decode("utf-8")
                    paths[name] = str(dest)
                    continue
            except (OSError, UnicodeDecodeError):
                pass
        url = source_map.get(name)
        if not url:
            raise InstallError(f"Missing skill download URL for {name}")
        raw = fetcher(url)
        if not isinstance(raw, (bytes, bytearray)) or not raw or len(raw) > MAX_SKILL_BYTES:
            raise InstallError(f"Downloaded skill {name} is empty or too large")
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise InstallError(f"Downloaded skill {name} is not valid UTF-8") from error
        fd, tmp = tempfile.mkstemp(prefix=".skill-", dir=dest.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, dest)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        paths[name] = str(dest)
    return paths


def update_config_skills(config_path: Path, skill_files: dict[str, str]) -> dict:
    """Point an existing worker config's skill_files at downloaded/repaired skill files."""
    path = checked_path(Path(config_path)).resolve(strict=True)
    config = read_config(path)
    config["skill_files"] = dict(skill_files)
    fd, tmp = tempfile.mkstemp(prefix=".cfg-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(config, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return config


def check_skills(config: dict) -> None:
    result = run_context_job({"kind": "context", "expires_at": time.time() + 30,
                              "arguments": {"workspace": config["allowed_roots"][0]}}, config)
    if result.get("status") != "succeeded" or not result.get("data", {}).get("policy_ready"):
        missing = [entry["name"] for entry in result.get("data", {}).get("missing", [])
                   if entry.get("name") in REQUIRED_SKILLS]
        detail = " (" + ", ".join(missing) + ")" if missing else ""
        raise InstallError("Real skill files and workspace instructions must be readable, bounded UTF-8" + detail)


def check_state(state: Path) -> None:
    """Refuse unowned state instead of adopting or discarding recovery journals."""
    checked_path(state)
    entries = list(state.iterdir())
    for path in entries:
        checked_path(path)
        known = path.name in (".worker.lock", "owner.json", "current_claim.json") or bool(
            re.fullmatch(r"[A-Za-z0-9_-]{1,128}\.(?:pending|done)\.json", path.name)
            or re.fullmatch(r"\.write-[A-Za-z0-9_-]+", path.name))
        if not known or not stat.S_ISREG(path.lstat().st_mode):
            raise InstallError("State directory contains unmanaged entries; nothing was removed")
    owner = state / "owner.json"
    if not owner.exists():
        if any(path.name != ".worker.lock" for path in entries):
            raise InstallError("Existing worker journals have no owner; state was not adopted")
        return
    try:
        if read_json(owner).get("worker_id") != WORKER_ID:
            raise ValueError("Wrong state owner")
        claim = state / "current_claim.json"
        if claim.exists() and read_json(claim).get("worker_id") != WORKER_ID:
            raise ValueError("Wrong claim owner")
    except (OSError, ValueError, AttributeError) as error:
        raise InstallError("Existing state belongs to another worker or is invalid; it was preserved") from error


def run_worker_tests(source: Path, private_directory: Path) -> None:
    with tempfile.TemporaryDirectory(prefix=".pc-tests-", dir=private_directory) as name:
        environment = dict(os.environ, TMP=name, TEMP=name, TMPDIR=name, PYTHONUTF8="1")
        try:
            result = subprocess.run(
                [sys.executable, "-X", "utf8", "-m", "unittest", "-v",
                 "test_worker", "test_file_ops", "test_task_context", "test_pc_acl"],
                cwd=source, env=environment, check=False, timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise InstallError("Windows worker tests could not finish; worker was not started") from error
        if result.returncode:
            raise InstallError("Windows worker tests failed; worker was not started")


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download-skills", action="store_true",
                        help="Download missing Superpowers, Graphify and Ponytail skill files from GitHub")
    parser.add_argument("--repair-skills", action="store_true",
                        help="Re-download all three mandatory skill files from GitHub")
    parser.add_argument("--skills-dir", type=Path, default=None,
                        help="Target directory for downloaded skill files")
    parser.add_argument("--config", type=Path, default=None,
                        help="Optional worker config JSON to update with downloaded skill_files")
    args = parser.parse_args(argv)
    if args.download_skills or args.repair_skills:
        skills_dir = args.skills_dir or (Path.home() / ".techbox-relay" / "skills")
        paths = download_skills(skills_dir, repair=args.repair_skills)
        if args.config is not None:
            update_config_skills(args.config, paths)
        print(json.dumps({"ok": True, "skill_files": paths}, ensure_ascii=False))
        return
    parser.print_help()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Worker/setup stopped; existing config and recovery state were preserved.", file=sys.stderr)
    except (InstallError, OSError, ValueError, RuntimeError) as error:
        message = str(error) if isinstance(error, InstallError) else type(error).__name__
        print("PC_SETUP_FAILED: " + message, file=sys.stderr)
        sys.exit(1)

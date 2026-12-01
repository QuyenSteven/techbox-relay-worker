"""Prepare the existing Windows pc-local identity and run its worker in this terminal.

Only the worker's private config is imported from the NUC. No relay configuration,
startup task, service, model, or external package is installed here.
"""
from __future__ import annotations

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

from file_ops import FileJobRejected, _reject_links, _snapshot, run_file_job
from task_context import REQUIRED_SKILLS, run_context_job
from worker import Worker, WorkerLock, read_json, validate_config


SOURCE = Path(__file__).resolve().parent
RELAY_ORIGIN = "https://mcp.techboxcorp.id.vn"
REMOTE_CONFIG = ""
WORKER_ID = "pc-local"
MAX_CONFIG_BYTES = 65536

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


def import_config(private_directory: Path) -> dict:
    scp = shutil.which("scp")
    if not scp:
        raise InstallError("Windows OpenSSH scp is required")
    # A relative destination avoids interpreting a Windows drive colon as SCP's
    # host separator. The temporary directory inherits the private parent DACL.
    with tempfile.TemporaryDirectory(prefix=".pc-import-", dir=private_directory) as name:
        directory = Path(name)
        protect_path(directory)
        try:
            result = subprocess.run([scp, REMOTE_CONFIG, "./pc-local.config.json"],
                                    cwd=directory, check=False, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise InstallError("SCP import failed; no local configuration was replaced") from error
        if result.returncode:
            raise InstallError("SCP import failed; no local configuration was replaced")
        path = checked_path(directory / "pc-local.config.json")
        protect_path(path)
        return read_config(path)


def ensure_config(config_path: Path, workspace: Path, state: Path, skill_files: dict) -> dict:
    config_path = checked_path(config_path)
    if config_path.exists():
        protect_path(config_path)
        raw = read_config(config_path)
        return candidate_config(raw, workspace, state, skill_files, existing=True)
    config = candidate_config(import_config(config_path.parent), workspace, state, skill_files)
    check_skills(config)
    try:
        content = json.dumps(config, ensure_ascii=False, allow_nan=False, indent=2) + "\n"
    except (ValueError, TypeError) as error:
        raise InstallError("Imported configuration cannot be serialized safely") from error
    if len(content.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise InstallError("Prepared private worker configuration exceeds 65536 bytes")
    # Reuse the worker's no-clobber, fsynced, same-directory publication. It
    # refuses a config that appears during SCP or immediately before publication.
    result = run_file_job({
        "kind": "file", "operation": "write", "expires_at": time.time() + 30,
        "arguments": {"path": str(config_path), "content": content, "expected_sha256": "MISSING"},
    }, {"allowed_roots": [str(config_path.parent)]})
    if result.get("status") != "succeeded":
        raise InstallError("Private configuration could not be published; no existing file was replaced")
    protect_path(config_path)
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


def install(source: Path, private_directory: Path, workspace: Path, state: Path,
            skill_files: dict) -> None:
    paths = [checked_path(path).resolve() for path in (source, private_directory, workspace, state)]
    for index, path in enumerate(paths):
        if any(path == other or path in other.parents or other in path.parents for other in paths[index + 1:]):
            raise InstallError("Source, private config, workspace and state directories must be separate")
    for filename in ("worker.py", "file_ops.py", "task_context.py", "test_worker.py", "test_file_ops.py", "test_task_context.py", "test_pc_acl.py"):
        if not (source / filename).is_file():
            raise InstallError("The checked-out worker source or test suite is incomplete")
    for path in (private_directory, workspace, state):
        checked_path(path).mkdir(parents=True, exist_ok=True)
    for path in private_directory.iterdir():
        checked_path(path)
        if path.name != "pc-local.config.json" or not stat.S_ISREG(path.lstat().st_mode):
            raise InstallError("Private directory contains unmanaged entries; nothing was removed")
    check_state(state)
    with WorkerLock(state):
        check_state(state)
        protect_path(private_directory)
        protect_path(state)
        for path in state.iterdir():
            protect_path(path)
        config_path = private_directory / "pc-local.config.json"
        config = ensure_config(config_path, workspace, state, skill_files)
        check_skills(config)
        print("LOCAL_SKILL_FILES=PASS", flush=True)
        run_worker_tests(source, private_directory)
        print("WINDOWS_WORKER_TESTS=PASS", flush=True)
        # No --once or claim is used as an authentication probe. Starting the
        # foreground loop below is the first operation that may accept real jobs.
        executor = Worker(config)
        print("PC_WORKER_STARTING=pc-local", flush=True)
        print("Keep this terminal open. Ctrl+C stops the worker. Confirm online separately using pc_status.", flush=True)
        executor.run_forever()


def main() -> None:
    if sys.platform != "win32":
        raise InstallError("This installer is for the Windows PC only")
    if sys.version_info < (3, 11):
        raise InstallError("Python 3.11+ is required; use the confirmed Python 3.12 installation")
    if not Path("E:\\").is_dir():
        raise InstallError("Drive E is unavailable")
    profile = Path.home()
    skill_files = {
        "superpowers": str(profile / ".superpowers" / "obra" / "skills" / "using-superpowers" / "SKILL.md"),
        "graphify": str(profile / ".codex" / "skills" / "graphify" / "SKILL.md"),
        "ponytail": str(profile / ".codex" / "skills" / "ponytail" / "SKILL.md"),
    }
    install(SOURCE, Path(r"E:\AI-Relay\private"), Path(r"E:\AI-Workspaces"),
            Path(r"E:\AI-Workspaces-worker-state"), skill_files)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Worker/setup stopped; existing config and recovery state were preserved.", file=sys.stderr)
    except (InstallError, OSError, ValueError, RuntimeError) as error:
        message = str(error) if isinstance(error, InstallError) else type(error).__name__
        print("PC_SETUP_FAILED: " + message, file=sys.stderr)
        sys.exit(1)


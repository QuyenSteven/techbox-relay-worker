"""Real Windows ACL round trips on disposable fixtures, never on user config.

Linux runs skip these tests explicitly. Windows runs must actually apply and
read permissions successfully; a missing PowerShell or native failure is not a
skip. The script below independently snapshots owner/group and access entries.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from install_pc import protect_path


FIXTURE_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
if ([string]$ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    [ordered]@{ ok = $false; stage = 'language' } | ConvertTo-Json -Compress
    exit 1
}
$stage = 'inspect'
try {
    $path = $env:TECHBOX_ACL_TEST_PATH
    $item = Get-Item -LiteralPath $path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Test fixture must not be a reparse point'
    }
    $sidType = [Security.Principal.SecurityIdentifier]
    $before = Get-Acl -LiteralPath $path
    $owner = $before.GetOwner($sidType).Value
    $group = $before.GetGroup($sidType).Value
    $inherit = [Security.AccessControl.InheritanceFlags]::None
    if ($item.PSIsContainer) {
        $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    }
    if ($env:TECHBOX_ACL_TEST_MODE -eq 'seed') {
        $stage = 'seed'
        $access = $item.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
        $everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $everyone, [Security.AccessControl.FileSystemRights]::FullControl,
            $inherit, [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        $access.AddAccessRule($rule)
        $item.SetAccessControl($access)
    }
    $stage = 'snapshot'
    $after = Get-Acl -LiteralPath $path
    $rules = @(foreach ($rule in $after.GetAccessRules($true, $true, $sidType)) {
        [ordered]@{
            sid = $rule.IdentityReference.Value
            type = [int]$rule.AccessControlType
            rights = [int]$rule.FileSystemRights
            inheritance = [int]$rule.InheritanceFlags
            propagation = [int]$rule.PropagationFlags
            inherited = $rule.IsInherited
        }
    })
    $report = [ordered]@{
        ok = $true
        before_owner = $owner
        before_group = $group
        owner = $after.GetOwner($sidType).Value
        group = $after.GetGroup($sidType).Value
        current = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        protected = $after.AreAccessRulesProtected
        inheritance = [int]$inherit
        full_control = [int][Security.AccessControl.FileSystemRights]::FullControl
        rules = $rules
    }
    $report | ConvertTo-Json -Depth 5 -Compress
    exit 0
} catch {
    [ordered]@{
        ok = $false
        stage = $stage
        error_type = $_.Exception.GetType().FullName
        hresult = $_.Exception.HResult
    } | ConvertTo-Json -Compress
    exit 1
}
"""


@unittest.skipUnless(sys.platform == "win32", "Requires real Windows PowerShell and filesystem ACLs")
class NativePcAclTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="techbox-acl-native-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def snapshot(self, path, *, seed=False):
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", FIXTURE_SCRIPT],
            env=dict(os.environ, TECHBOX_ACL_TEST_PATH=str(path),
                     TECHBOX_ACL_TEST_MODE="seed" if seed else "inspect"),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=30,
        )
        self.assertLessEqual(len(result.stdout), 16384, "Native ACL fixture response is oversized")
        try:
            report = json.loads(result.stdout.decode("ascii"))
        except (ValueError, UnicodeError):
            self.fail("Native ACL fixture returned no readable JSON; native ACLs are not verified")
        self.assertIsInstance(report, dict)
        if result.returncode or report.get("ok") is not True:
            # Diagnostic fields come only from this fixed fixture script. Never
            # print raw PowerShell stderr, filesystem contents or config data.
            details = {key: report.get(key) for key in ("stage", "error_type", "hresult")}
            self.fail("Native ACL fixture failed: " + json.dumps(details, ensure_ascii=True))
        return report

    def assert_private_roundtrip(self, path):
        seeded = self.snapshot(path, seed=True)
        self.assertEqual(seeded["owner"], seeded["before_owner"])
        self.assertEqual(seeded["group"], seeded["before_group"])
        self.assertIn("S-1-1-0", {rule["sid"] for rule in seeded["rules"]})
        for attempt in range(2):
            with self.subTest(attempt=attempt + 1):
                protect_path(path)
                actual = self.snapshot(path)
                self.assertEqual(actual["owner"], seeded["owner"])
                self.assertEqual(actual["group"], seeded["group"])
                self.assertIs(actual["protected"], True)
                expected = {actual["current"], "S-1-5-18", "S-1-5-32-544"}
                self.assertEqual({rule["sid"] for rule in actual["rules"]}, expected)
                self.assertEqual(len(actual["rules"]), len(expected))
                for rule in actual["rules"]:
                    self.assertEqual(rule["type"], 0)  # AccessControlType.Allow
                    self.assertEqual(rule["rights"], actual["full_control"])
                    self.assertEqual(rule["inheritance"], actual["inheritance"])
                    self.assertEqual(rule["propagation"], 0)
                    self.assertIs(rule["inherited"], False)

    def test_directory_removes_broad_access_preserves_owner_group_and_is_idempotent(self):
        directory = self.root / "private-directory"
        directory.mkdir()
        self.assert_private_roundtrip(directory)

    def test_file_removes_broad_access_preserves_owner_group_bytes_and_is_idempotent(self):
        path = self.root / "private-file.json"
        contents = b'{"synthetic":"native ACL fixture, no credentials"}\n'
        path.write_bytes(contents)
        self.assert_private_roundtrip(path)
        self.assertEqual(path.read_bytes(), contents)


if __name__ == "__main__":
    unittest.main(verbosity=2)

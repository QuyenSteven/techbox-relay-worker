"""Behavioral tests for file jobs; execute with python -m unittest test_file_ops."""
import hashlib
import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest import mock

import file_ops


def digest(data):
    return hashlib.sha256(data).hexdigest()


class FileOperationsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "workspace"
        self.root.mkdir()
        self.config = {"allowed_roots": [str(self.root)]}

    def run_job(self, operation, **arguments):
        return file_ops.run_file_job({"kind": "file", "operation": operation,
                                     "arguments": arguments, "expires_at": time.time() + 30},
                                    self.config)

    def assertRejected(self, result):
        self.assertEqual(result["status"], "rejected", result)
        self.assertTrue(result.get("error"))
        self.assertEqual(result["steps"], [])
        self.assertLessEqual(result["started_at"], result["finished_at"])

    def test_create_read_edit_and_mode_preservation(self):
        target = self.root / "example.txt"
        result = self.run_job("write", path=str(target), content="xin chào\nold\n", expected_sha256="MISSING")
        self.assertEqual(result["status"], "succeeded", result)
        self.assertTrue(result["data"]["created"])
        read = self.run_job("read", path=str(target))
        self.assertEqual(read["data"]["content"], "xin chào\nold\n")
        self.assertEqual(read["data"]["sha256"], digest(target.read_bytes()))
        if os.name != "nt":
            target.chmod(0o640)
        before_mode = stat.S_IMODE(target.stat().st_mode)
        result = self.run_job("edit", path=str(target), old_text="old", new_text="new",
                              expected_sha256=read["data"]["sha256"])
        self.assertEqual(result["status"], "succeeded", result)
        self.assertEqual(target.read_text(), "xin chào\nnew\n")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), before_mode)
        self.assertEqual(result["data"]["sha256"], digest(target.read_bytes()))
        self.assertFalse(list(self.root.glob(".relay-write-*")))

    def test_stale_write_and_edit_leave_bytes_unchanged(self):
        target = self.root / "existing.txt"
        target.write_bytes(b"current")
        stale = digest(b"old")
        for operation, fields in (("write", {"content": "overwrite"}),
                                  ("edit", {"old_text": "current", "new_text": "overwrite"})):
            self.assertRejected(self.run_job(operation, path=str(target), expected_sha256=stale, **fields))
            self.assertEqual(target.read_bytes(), b"current")
        self.assertRejected(self.run_job("write", path=str(target), content="overwrite", expected_sha256="MISSING"))
        self.assertEqual(target.read_bytes(), b"current")

    def test_duplicate_or_absent_old_text_rejected(self):
        target = self.root / "duplicate.txt"
        target.write_bytes(b"same same")
        for old_text in ("same", "absent", ""):
            self.assertRejected(self.run_job("edit", path=str(target), old_text=old_text,
                                              new_text="new", expected_sha256=digest(b"same same")))
        self.assertEqual(target.read_bytes(), b"same same")
        target.write_bytes(b"aaa")
        self.assertRejected(self.run_job("edit", path=str(target), old_text="aa",
                                          new_text="new", expected_sha256=digest(b"aaa")))
        self.assertEqual(target.read_bytes(), b"aaa")

    def test_outside_and_prefix_sibling_rejected(self):
        sibling = self.base / "workspace-other"
        sibling.mkdir()
        target = sibling / "private.txt"
        target.write_bytes(b"outside")
        for operation in ("read", "list", "write"):
            fields = {"path": str(target if operation != "list" else sibling)}
            if operation == "write":
                fields.update(content="bad", expected_sha256=digest(b"outside"))
            self.assertRejected(self.run_job(operation, **fields))
        self.assertRejected(self.run_job("read", path=str(self.root / ".." / "workspace-other" / "private.txt")))
        self.assertEqual(target.read_bytes(), b"outside")

    def _symlink(self, link, target, is_directory=False):
        try:
            link.symlink_to(target, target_is_directory=is_directory)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Symlink creation unavailable: {exc}")

    def test_symlink_escape_and_symlink_writes_rejected(self):
        outside = self.base / "private.txt"
        outside.write_bytes(b"private")
        escape = self.root / "escape"
        self._symlink(escape, outside)
        self.assertRejected(self.run_job("read", path=str(escape)))
        self.assertRejected(self.run_job("write", path=str(escape), content="bad", expected_sha256=digest(b"private")))
        own = self.root / "own.txt"
        own.write_bytes(b"inside")
        alias = self.root / "alias"
        self._symlink(alias, own)
        self.assertEqual(self.run_job("read", path=str(alias))["data"]["content"], "inside")
        self.assertRejected(self.run_job("write", path=str(alias), content="bad", expected_sha256=digest(b"inside")))
        listing = self.run_job("list", path=str(self.root))
        by_name = {entry["name"]: entry for entry in listing["data"]["entries"]}
        self.assertEqual(by_name["escape"], {"name": "escape", "type": "symlink", "size": None})
        self.assertEqual(own.read_bytes(), b"inside")
        self.assertEqual(outside.read_bytes(), b"private")

    def test_directory_symlink_write_rejected(self):
        directory = self.root / "real"
        directory.mkdir()
        alias = self.root / "alias-dir"
        self._symlink(alias, directory, True)
        self.assertRejected(self.run_job("write", path=str(alias / "new.txt"), content="bad", expected_sha256="MISSING"))
        self.assertFalse((directory / "new.txt").exists())

    def test_missing_parent_and_allowed_root_replacement_rejected(self):
        target = self.root / "absent" / "new.txt"
        self.assertRejected(self.run_job("write", path=str(target), content="bad", expected_sha256="MISSING"))
        self.assertFalse(target.parent.exists())
        self.assertRejected(self.run_job("write", path=str(self.root), content="bad", expected_sha256="MISSING"))
        self.assertTrue(self.root.is_dir())

    def test_read_is_bounded_with_correct_hash_and_offsets(self):
        target = self.root / "large.txt"
        payload = b"a" * (file_ops.MAX_READ_BYTES + 25)
        target.write_bytes(payload)
        first = self.run_job("read", path=str(target))["data"]
        self.assertEqual(len(first["content"]), file_ops.MAX_READ_BYTES)
        self.assertEqual(first["next_offset"], file_ops.MAX_READ_BYTES)
        self.assertTrue(first["truncated"])
        self.assertEqual(first["sha256"], digest(payload))
        second = self.run_job("read", path=str(target), offset=first["next_offset"])["data"]
        self.assertEqual(second["content"], "a" * 25)
        self.assertFalse(second["truncated"])
        self.assertEqual(second["next_offset"], len(payload))
        self.assertRejected(self.run_job("read", path=str(target), max_bytes=file_ops.MAX_READ_BYTES + 1))
        self.assertRejected(self.run_job("read", path=str(target), offset=-1))

    def test_hash_and_write_size_limits(self):
        target = self.root / "too-large.txt"
        with target.open("wb") as stream:
            stream.truncate(file_ops.MAX_HASH_BYTES + 1)
        self.assertRejected(self.run_job("read", path=str(target)))
        new = self.root / "huge-new.txt"
        self.assertRejected(self.run_job("write", path=str(new), content="a" * (file_ops.MAX_WRITE_BYTES + 1),
                                          expected_sha256="MISSING"))
        self.assertFalse(new.exists())

    def test_list_has_bounded_entries_and_no_extra_metadata(self):
        for index in range(8):
            (self.root / f"file-{index}").write_bytes(b"x")
        result = self.run_job("list", path=str(self.root), limit=3)
        self.assertEqual(result["status"], "succeeded", result)
        self.assertEqual(len(result["data"]["entries"]), 3)
        self.assertTrue(result["data"]["truncated"])
        for entry in result["data"]["entries"]:
            self.assertEqual(set(entry), {"name", "type", "size"})
        self.assertRejected(self.run_job("list", path=str(self.root), limit=201))

    def test_utf8_replacement_read_strict_edit(self):
        target = self.root / "invalid.txt"
        target.write_bytes(b"text\xff")
        result = self.run_job("read", path=str(target))
        self.assertEqual(result["data"]["content"], "text\ufffd")
        self.assertEqual(result["data"]["decoding_errors"], "replace")
        self.assertRejected(self.run_job("edit", path=str(target), old_text="text", new_text="other",
                                          expected_sha256=digest(b"text\xff")))
        self.assertEqual(target.read_bytes(), b"text\xff")

    def test_expired_invalid_or_unconditional_requests_rejected(self):
        for expiry in (time.time() - 1, float("nan"), float("inf"), True, None):
            result = file_ops.run_file_job({"kind": "file", "operation": "list", "arguments": {"path": str(self.root)},
                                           "expires_at": expiry}, self.config)
            self.assertRejected(result)
        self.assertRejected(self.run_job("write", path=str(self.root / "new"), content="no precondition"))
        self.assertRejected(self.run_job("read", path="relative.txt"))
        self.assertRejected(self.run_job("delete", path=str(self.root)))

    def test_existing_target_remains_if_replace_fails(self):
        target = self.root / "locked.txt"
        target.write_bytes(b"original")
        with mock.patch.object(file_ops.os, "replace", side_effect=PermissionError("locked")):
            result = self.run_job("write", path=str(target), content="replacement", expected_sha256=digest(b"original"))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(target.read_bytes(), b"original")
        self.assertFalse(list(self.root.glob(".relay-write-*")))

    def test_missing_precondition_never_overwrites_newly_appeared_file(self):
        target = self.root / "race.txt"
        real_link = os.link

        def raced_link(source, destination, **kwargs):
            Path(destination).write_bytes(b"other writer")
            return real_link(source, destination, **kwargs)

        with mock.patch.object(file_ops.os, "link", side_effect=raced_link):
            result = self.run_job("write", path=str(target), content="ours", expected_sha256="MISSING")
        self.assertRejected(result)
        self.assertEqual(target.read_bytes(), b"other writer")
        self.assertFalse(list(self.root.glob(".relay-write-*")))


if __name__ == "__main__":
    unittest.main()

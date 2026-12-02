"""Synthetic instruction fixtures; these tests do not certify real skill installs."""
import hashlib
from pathlib import Path
import sys
import tempfile
import time
import unittest

from task_context import assert_current_policy, PolicyRejected, run_context_job
from worker import run_job, validate_config


class TaskContextTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.workspace = self.root / "project"
        self.workspace.mkdir()
        skills = {}
        for name in ("superpowers", "graphify", "ponytail"):
            path = self.root / (name + ".md")
            path.write_text("Synthetic test instruction: " + name + "\n", encoding="utf-8")
            skills[name] = str(path)
        self.config = validate_config({
            "relay_url": "http://127.0.0.1:8765", "worker_id": "test-pc",
            "worker_token": "t" * 48, "allowed_roots": [str(self.root)],
            "state_dir": str(self.root / "state"), "skill_files": skills,
        })

    def context_job(self):
        return {"kind": "context", "id": "context-test", "claim_token": "c" * 48,
                "expires_at": time.time() + 120, "arguments": {"workspace": str(self.workspace)}}

    def bound_job(self):
        context = run_context_job(self.context_job(), self.config)
        self.assertEqual(context["status"], "succeeded")
        return {"kind": "commands", "id": "command-test", "claim_token": "c" * 48,
                "expires_at": time.time() + 120, "stop_on_error": True,
                "expected_workspace": context["data"]["workspace"],
                "expected_skill_hashes": {name: value["sha256"] for name, value in context["data"]["skills"].items()},
                "steps": [{"argv": [sys.executable, "-c", "from pathlib import Path; Path('marker').write_text('ran')"],
                           "cwd": str(self.workspace), "timeout_seconds": 5}]}

    def test_loads_all_configured_skills_and_project_agents(self):
        agents = self.workspace / "AGENTS.md"
        agents.write_text("Synthetic project instructions.\n", encoding="utf-8")
        result = run_job(self.context_job(), self.config)
        self.assertEqual(result["status"], "succeeded")
        data = result["data"]
        self.assertTrue(data["policy_ready"])
        self.assertEqual(data["workspace"], str(self.workspace))
        self.assertEqual(set(data["skills"]), {"superpowers", "graphify", "ponytail"})
        for name, skill in data["skills"].items():
            path = Path(self.config["skill_files"][name])
            payload = path.read_bytes()
            self.assertEqual(skill["content"], payload.decode("utf-8-sig"))
            self.assertEqual(skill["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(skill["path"], str(path))
        payload = agents.read_bytes()
        self.assertEqual(data["project_instructions"]["content"], payload.decode("utf-8-sig"))
        self.assertEqual(data["project_instructions"]["sha256"], hashlib.sha256(payload).hexdigest())

    def test_default_workspace_uses_first_configured_root_with_runtime_routing(self):
        config = dict(self.config, allowed_roots=[str(self.workspace), str(self.root)])
        job = self.context_job()
        job["arguments"]["workspace"] = None
        result = run_context_job(job, config)
        self.assertEqual(result["status"], "succeeded", result)
        self.assertEqual(result["data"]["workspace"], str(self.workspace))
        self.assertEqual(result["data"]["allowed_roots"], config["allowed_roots"])
        self.assertEqual(result["data"]["worker_id"], "test-pc")
        self.assertIn("choose its exact ID", result["data"]["worker_routing"]["question"])
        self.assertNotIn("manager_execution", result["data"])
        # Defaults are limited to context acquisition; a missing bound workspace
        # must never expand the scope of an already authorized command.
        command = self.bound_job()
        command["expected_workspace"] = None
        with self.assertRaises(PolicyRejected):
            assert_current_policy(command, config)

    def test_manager_command_prefix_is_runtime_only_and_nonsecret_fields_are_allowlisted(self):
        prefix = [sys.executable, "-X", "utf8", str(self.root / "manage_workers.py"),
                  "--parent-config", str(self.root / "private" / "parent.json")]
        config = dict(self.config, manager_execution={"manager_worker_id": "parent-test", "argv_prefix": prefix,
                                                     "worker_token": "NEVER_RETURN_PRIVATE_VALUE"})
        result = run_context_job(self.context_job(), config)
        self.assertEqual(result["status"], "succeeded", result)
        self.assertEqual(result["data"]["manager_execution"], {"manager_worker_id": "parent-test", "argv_prefix": prefix})
        self.assertNotIn("NEVER_RETURN_PRIVATE_VALUE", str(result))
        self.assertNotIn("worker_token", result["data"])
        job = self.context_job()
        job["arguments"]["manager_execution"] = config["manager_execution"]
        self.assertEqual(run_context_job(job, self.config)["status"], "rejected")
        for bad in ({}, {"manager_worker_id": "parent", "argv_prefix": "shell command"},
                    {"manager_worker_id": "parent", "argv_prefix": ["x\0bad"]}):
            with self.subTest(bad=bad):
                self.assertEqual(run_context_job(self.context_job(), dict(self.config, manager_execution=bad))["status"], "rejected")

    def test_instruction_content_preserves_lf_crlf_and_hashes_include_utf8_bom(self):
        agents = self.workspace / "AGENTS.md"
        for newline in ("\n", "\r\n"):
            for prefix in (b"", b"\xef\xbb\xbf"):
                with self.subTest(newline=repr(newline), bom=bool(prefix)):
                    expected = {}
                    for name, raw_path in self.config["skill_files"].items():
                        content = "Synthetic skill: " + name + newline + "Đọc đủ hướng dẫn." + newline
                        payload = prefix + content.encode("utf-8")
                        Path(raw_path).write_bytes(payload)
                        expected[name] = (content, payload)
                    project_content = "Synthetic project instructions." + newline + "Giữ đúng nội dung." + newline
                    project_payload = prefix + project_content.encode("utf-8")
                    agents.write_bytes(project_payload)

                    result = run_context_job(self.context_job(), self.config)
                    self.assertEqual(result["status"], "succeeded", result)
                    for name, (content, payload) in expected.items():
                        actual = result["data"]["skills"][name]
                        self.assertEqual(actual["content"], content)
                        self.assertEqual(actual["sha256"], hashlib.sha256(payload).hexdigest())
                    actual = result["data"]["project_instructions"]
                    self.assertEqual(actual["content"], project_content)
                    self.assertEqual(actual["sha256"], hashlib.sha256(project_payload).hexdigest())

    def test_newline_only_policy_change_blocks_execution(self):
        path = Path(self.config["skill_files"]["superpowers"])
        path.write_bytes(b"Synthetic policy line one.\nLine two.\n")
        job = self.bound_job()
        path.write_bytes(b"Synthetic policy line one.\r\nLine two.\r\n")
        result = run_job(job, self.config)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["data"]["changed"], ["superpowers"])
        self.assertFalse((self.workspace / "marker").exists())

    def test_missing_required_skill_is_rejected_without_fallback(self):
        missing = Path(self.config["skill_files"]["graphify"])
        missing.unlink()
        result = run_context_job(self.context_job(), self.config)
        self.assertEqual(result["status"], "rejected")
        self.assertFalse(result["data"]["policy_ready"])
        self.assertEqual(result["data"]["missing"][0]["name"], "graphify")
        self.assertEqual(result["data"]["missing"][0]["path"], str(missing))
        self.assertFalse(missing.exists())

    def test_unconfigured_extra_or_task_supplied_paths_are_rejected(self):
        config = dict(self.config)
        del config["skill_files"]
        result = run_context_job(self.context_job(), config)
        self.assertEqual({x["name"] for x in result["data"]["missing"]}, {"superpowers", "graphify", "ponytail"})
        config = dict(self.config, skill_files={**self.config["skill_files"], "other": "not-authorized"})
        self.assertEqual(run_context_job(self.context_job(), config)["status"], "rejected")
        job = self.context_job()
        job["arguments"]["skill_files"] = self.config["skill_files"]
        self.assertEqual(run_context_job(job, self.config)["status"], "rejected")

    def test_empty_oversized_non_utf8_or_expired_are_rejected(self):
        path = Path(self.config["skill_files"]["ponytail"])
        original = path.read_bytes()
        for content in (b" \n", b"a" * 65537, b"\xff"):
            with self.subTest(content_size=len(content)):
                path.write_bytes(content)
                self.assertEqual(run_context_job(self.context_job(), self.config)["status"], "rejected")
        path.write_bytes(original)
        for expires in (True, float("nan"), float("inf"), time.time() - 1):
            job = self.context_job()
            job["expires_at"] = expires
            self.assertEqual(run_context_job(job, self.config)["status"], "rejected")

    def test_hash_recheck_blocks_changed_policy_before_command_or_file_write(self):
        job = self.bound_job()
        Path(self.config["skill_files"]["superpowers"]).write_text("Changed synthetic policy")
        result = run_job(job, self.config)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["data"]["changed"], ["superpowers"])
        self.assertFalse((self.workspace / "marker").exists())
        job.update(kind="file", operation="write", arguments={
            "path": str(self.workspace / "new.txt"), "content": "must not write", "expected_sha256": "MISSING"})
        self.assertEqual(run_job(job, self.config)["status"], "rejected")
        self.assertFalse((self.workspace / "new.txt").exists())

    def test_bound_workspace_and_unchanged_policy(self):
        job = self.bound_job()
        assert_current_policy(job, self.config)
        self.assertEqual(run_job(job, self.config)["status"], "succeeded")
        self.assertEqual((self.workspace / "marker").read_text(), "ran")
        job["steps"][0]["cwd"] = str(self.root)  # Allowed machine root, outside task workspace.
        with self.assertRaises(PolicyRejected):
            assert_current_policy(job, self.config)
        job["steps"][0]["cwd"] = str(self.workspace / "will-be-created-later")
        assert_current_policy(job, self.config)
        job["expected_workspace"] = str(self.root.parent)
        with self.assertRaises(PolicyRejected):
            assert_current_policy(job, self.config)

    def test_policy_removed_after_context_and_symlink_escape(self):
        job = self.bound_job()
        Path(self.config["skill_files"]["graphify"]).unlink()
        result = run_job(job, self.config)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["data"]["missing"][0]["name"], "graphify")
        self.assertFalse((self.workspace / "marker").exists())
        if sys.platform != "win32":
            Path(self.config["skill_files"]["graphify"]).write_text("Restored synthetic policy")
            job = self.bound_job()
            escaped = self.root / "other-project"
            escaped.mkdir()
            (self.workspace / "linked").symlink_to(escaped, target_is_directory=True)
            job["steps"][0]["cwd"] = str(self.workspace / "linked")
            with self.assertRaises(PolicyRejected):
                assert_current_policy(job, self.config)


if __name__ == "__main__":
    unittest.main(verbosity=2)

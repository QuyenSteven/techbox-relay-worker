"""Real subprocess and restart tests; no external service or model needed."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import urllib.error

from worker import Worker, WorkerLock, _kill_tree, atomic_json, read_json, run_job, validate_config


class FakeRelay:
    def __init__(self, job):
        self.job = job
        self.claim_ids = []
        self.results = []
        self.fail_claim = False
        self.fail_upload = False

    def post(self, path, payload):
        if path == "/worker/claim":
            self.claim_ids.append(payload["claim_id"])
            if self.fail_claim:
                self.fail_claim = False
                raise urllib.error.URLError("simulated response loss")
            result, self.job = self.job, None
            return {"job": result}
        if path == "/worker/result":
            if self.fail_upload:
                self.fail_upload = False
                raise urllib.error.URLError("simulated offline")
            self.results.append(payload["result"])
            return {"ok": True}
        return {"ok": True}


class ClaimPollingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        (root / "work").mkdir()
        self.config = {"relay_url": "http://127.0.0.1:8765", "worker_id": "test-pc",
                       "worker_token": "x" * 48, "allowed_roots": [str(root / "work")],
                       "state_dir": str(root / "state")}

    def test_claim_wait_config_defaults_and_bounds(self):
        self.assertEqual(validate_config(self.config)["claim_wait_seconds"], 10)
        self.assertEqual(validate_config({**self.config, "claim_wait_seconds": 0})["claim_wait_seconds"], 0)
        with self.assertRaises(ValueError):
            validate_config({**self.config, "claim_wait_seconds": 21})

    def test_claim_asks_relay_to_wait(self):
        payloads = []
        class Relay(FakeRelay):
            def post(self, path, payload):
                payloads.append(dict(payload))
                return super().post(path, payload)
        Worker(self.config, Relay(None)).run_once()
        self.assertEqual(payloads[0]["wait_seconds"], 10)

    def test_run_once_can_override_claim_wait(self):
        payloads = []
        class Relay(FakeRelay):
            def post(self, path, payload):
                payloads.append(dict(payload))
                return super().post(path, payload)
        Worker(self.config, Relay(None)).run_once(claim_wait=0)
        self.assertEqual(payloads[0]["wait_seconds"], 0)

    def test_manager_serve_claim_wait_policy(self):
        from manage_workers import serve_claim_wait
        config = validate_config(self.config)
        # pc-local cannot be paused on the relay, so it must not hold a claim open
        # while a stop/handoff is requested; project workers are paused first.
        self.assertEqual(serve_claim_wait(config, child=False), 0)
        self.assertEqual(serve_claim_wait(config, child=True), 2)  # min(claim_wait 10, poll 2)

    def run_forever_with(self, seconds_per_claim):
        from unittest.mock import patch
        clock = [1000.0]
        sleeps = []
        class Stop(Exception):
            pass
        class Relay(FakeRelay):
            calls = 0
            def post(self, path, payload):
                Relay.calls += 1
                if Relay.calls > 2:
                    raise Stop()
                clock[0] += seconds_per_claim
                return super().post(path, payload)
        worker = Worker(self.config, Relay(None))
        with patch("worker.time.monotonic", lambda: clock[0]), \
             patch("worker.time.sleep", lambda value: sleeps.append(value)):
            with self.assertRaises(Stop):
                worker.run_forever()
        return sleeps

    def test_idle_sleep_kept_when_relay_answers_at_once(self):
        # An older relay ignores wait_seconds; the worker must not hammer it.
        self.assertEqual(self.run_forever_with(0), [2, 2])

    def test_idle_sleep_skipped_after_relay_waited(self):
        self.assertEqual(self.run_forever_with(10), [])


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.work = self.root / "work"
        self.work.mkdir()
        self.config = validate_config({
            "relay_url": "http://127.0.0.1:8765", "worker_id": "test-pc",
            "worker_token": "x" * 48, "allowed_roots": [str(self.work)],
            "state_dir": str(self.root / "state"), "max_output_bytes": 1024,
        })

    def step(self, code, cwd=None, timeout=5):
        return {"argv": [sys.executable, "-c", code],
                "cwd": str(cwd or self.work), "timeout_seconds": timeout}

    def job(self, steps, stop=True):
        return {"id": "job-1", "claim_token": "c" * 48,
                "steps": steps, "stop_on_error": stop, "expires_at": time.time() + 120}

    def test_order_and_environment_created_by_previous_step(self):
        child = self.work / "isolated-checkout"
        job = self.job([
            self.step("from pathlib import Path; Path('isolated-checkout').mkdir(); Path('isolated-checkout/order').write_text('first')"),
            self.step("from pathlib import Path; p=Path('order'); assert p.read_text()=='first'; p.write_text('second'); print('completed')", cwd=child),
        ])
        result = run_job(job, self.config)
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual((child / "order").read_text(), "second")
        self.assertIn("completed", result["steps"][1]["stdout"])
        self.assertEqual([s["argv"] for s in result["steps"]], [s["argv"] for s in job["steps"]])

    def test_stops_at_failed_command_and_continues_only_when_requested(self):
        steps = [self.step("import sys; sys.exit(7)"),
                 self.step("from pathlib import Path; Path('later').write_text('ran')")]
        result = run_job(self.job(steps), self.config)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["steps"][0]["exit_code"], 7)
        self.assertEqual(len(result["steps"]), 1)
        self.assertFalse((self.work / "later").exists())
        result = run_job(self.job(steps, stop=False), self.config)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(len(result["steps"]), 2)
        self.assertTrue((self.work / "later").exists())

    def test_real_venv_creation_then_new_executable(self):
        environment = self.work / "isolated-venv"
        executable = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        job = self.job([
            {"argv": [sys.executable, "-m", "venv", "--without-pip", str(environment)],
             "cwd": str(self.work), "timeout_seconds": 30},
            {"argv": [str(executable), "-c", "import sys; from pathlib import Path; assert sys.prefix != sys.base_prefix; Path('verified').write_text(sys.prefix); print('VENV_PASS')"],
             "cwd": str(environment), "timeout_seconds": 10},
        ])
        self.assertFalse(executable.exists())
        result = run_job(job, self.config)
        self.assertEqual(result["status"], "succeeded", result)
        self.assertIn("VENV_PASS", result["steps"][1]["stdout"])
        self.assertEqual(Path((environment / "verified").read_text()), environment)

    def test_malformed_plan_rejected_and_slow_taskkill_still_kills_parent(self):
        for expiry in (True, float("nan"), float("inf")):
            with self.subTest(expiry=expiry):
                job = self.job([self.step("print('must not run')")])
                job["expires_at"] = expiry
                self.assertEqual(run_job(job, self.config)["status"], "rejected")
        self.assertEqual(run_job(self.job([None]), self.config)["status"], "rejected")
        with self.assertRaises(ValueError):
            validate_config(dict(self.config, max_output_bytes=65537))
        process = Mock(pid=123)
        process.poll.return_value = None
        with patch("worker.os.name", "nt"), patch("worker.subprocess.run", side_effect=subprocess.TimeoutExpired("taskkill", 15)):
            self.assertFalse(_kill_tree(process))
        process.kill.assert_called_once()
        process.wait.assert_called_once_with(timeout=5)

    def test_timeout_stops_plan(self):
        result = run_job(self.job([
            self.step("import time; print('start', flush=True); time.sleep(30)", timeout=1),
            self.step("from pathlib import Path; Path('later').touch()"),
        ]), self.config)
        self.assertEqual(result["status"], "timed_out")
        self.assertTrue(result["steps"][0]["timed_out"])
        self.assertIsNotNone(result["steps"][0]["exit_code"])
        self.assertLess(result["finished_at"] - result["started_at"], 8)
        self.assertFalse((self.work / "later").exists())

    def test_bounded_output_does_not_deadlock(self):
        result = run_job(self.job([self.step(
            "import sys; sys.stdout.write('x'*200000); sys.stderr.write('y'*200000)"
        )]), self.config)
        self.assertEqual(result["status"], "succeeded")
        step = result["steps"][0]
        self.assertTrue(step["truncated"])
        self.assertLessEqual(len(step["stdout"]) + len(step["stderr"]), 1024)

    def test_outside_cwd_rejects_entire_plan_before_any_execution(self):
        result = run_job(self.job([
            self.step("from pathlib import Path; Path('first').touch()"),
            self.step("print('bad')", cwd=self.root),
        ]), self.config)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["steps"], [])
        self.assertFalse((self.work / "first").exists())

    def test_restart_after_execution_retries_delivery_not_command(self):
        job = self.job([self.step("from pathlib import Path; p=Path('count'); p.write_text(str(int(p.read_text())+1) if p.exists() else '1')")])
        relay = FakeRelay(job)
        relay.fail_upload = True
        worker = Worker(self.config, relay)
        with self.assertRaises(urllib.error.URLError):
            worker.run_once()
        self.assertEqual((self.work / "count").read_text(), "1")
        Worker(self.config, relay).run_once()
        self.assertEqual((self.work / "count").read_text(), "1")
        self.assertEqual(relay.results[0]["status"], "succeeded")
        self.assertTrue((Path(self.config["state_dir"]) / "job-1.done.json").exists())

    def test_completed_payload_expires_but_receipt_prevents_replay(self):
        job = self.job([self.step("from pathlib import Path; p=Path('count'); p.write_text(str(int(p.read_text())+1) if p.exists() else '1'); print('temporary-private-output')")])
        relay = FakeRelay(job)
        worker = Worker(self.config, relay)
        worker.run_once()
        path = worker.state / "job-1.done.json"
        self.assertIn("temporary-private-output", path.read_text())
        worker.purge_completed(now=time.time() + 901)
        receipt = read_json(path)
        self.assertEqual(receipt["receipt_version"], 1)
        self.assertEqual(receipt["status"], "succeeded")
        self.assertNotIn("job", receipt)
        self.assertNotIn("result", receipt)
        self.assertNotIn("claim_token", receipt)
        self.assertNotIn("temporary-private-output", path.read_text())
        relay.job = job  # Simulate a stale relay database reissuing old work.
        with self.assertRaisesRegex(RuntimeError, "Refusing replay"):
            Worker(self.config, relay).run_once()
        self.assertEqual((self.work / "count").read_text(), "1")

    def test_retention_preserves_result_until_relay_acknowledges(self):
        job = self.job([self.step("print('pending-delivery-output')")])
        relay = FakeRelay(job)
        relay.fail_upload = True
        worker = Worker(self.config, relay)
        with self.assertRaises(urllib.error.URLError):
            worker.run_once()
        worker.purge_completed(now=time.time() + 86400)
        pending = read_json(worker.state / "job-1.pending.json")
        self.assertIn("pending-delivery-output", pending["result"]["steps"][0]["stdout"])
        self.assertNotIn("delivered_at", pending)
        worker.run_once()
        self.assertEqual(relay.results[0]["status"], "succeeded")

    def test_restart_unfinished_job_becomes_unknown_and_claim_id_is_durable(self):
        job = self.job([self.step("from pathlib import Path; Path('must-not-run').touch()")])
        relay = FakeRelay(None)
        worker = Worker(self.config, relay)
        atomic_json(worker.state / "job-1.pending.json", {"job": job, "received_at": time.time()})
        worker.run_once()
        self.assertEqual(relay.results[0]["status"], "unknown")
        self.assertFalse((self.work / "must-not-run").exists())
        relay.fail_claim = True
        with self.assertRaises(urllib.error.URLError):
            worker.run_once()
        first_id = relay.claim_ids[-1]
        Worker(self.config, relay).run_once()
        self.assertEqual(relay.claim_ids[-1], first_id)

    def test_expiry_and_state_lock(self):
        job = self.job([self.step("print('should not run')")])
        job["expires_at"] = time.time() - 1
        self.assertEqual(run_job(job, self.config)["status"], "rejected")
        state = Path(self.config["state_dir"])
        state.mkdir()
        with WorkerLock(state):
            with self.assertRaises(RuntimeError):
                with WorkerLock(state):
                    pass
        with self.assertRaises(ValueError):
            validate_config(dict(self.config, relay_url="http://remote.example"))

    def test_lock_contends_across_processes_then_reacquires_without_changing_file(self):
        state = Path(self.config["state_dir"])
        state.mkdir()
        child = (
            "import sys\nfrom pathlib import Path\nfrom worker import WorkerLock\n"
            "try:\n"
            "    with WorkerLock(Path(sys.argv[1])):\n"
            "        print('ACQUIRED')\n"
            "except RuntimeError:\n"
            "    print('BUSY')\n"
            "    sys.exit(23)\n"
        )
        command = [sys.executable, "-X", "utf8", "-c", child, str(state)]
        for initial in (b"", b"existing lock marker"):
            with self.subTest(initial=initial):
                lock_path = state / ".worker.lock"
                lock_path.write_bytes(initial)
                lock = WorkerLock(state)
                with lock:
                    blocked = subprocess.run(command, cwd=Path(__file__).parent,
                                             capture_output=True, text=True, timeout=10)
                    self.assertEqual(blocked.returncode, 23, blocked.stderr)
                    self.assertEqual(blocked.stdout.strip(), "BUSY")
                self.assertIsNone(lock.stream)
                acquired = subprocess.run(command, cwd=Path(__file__).parent,
                                          capture_output=True, text=True, timeout=10)
                self.assertEqual(acquired.returncode, 0, acquired.stderr)
                self.assertEqual(acquired.stdout.strip(), "ACQUIRED")
                self.assertEqual(lock_path.read_bytes(), initial)

    def test_windows_lock_never_reads_locked_bytes_and_closes_failed_handles(self):
        state = Path(self.config["state_dir"])
        state.mkdir()
        for failure in (None, "busy", "seek", "interrupted"):
            with self.subTest(failure=failure):
                lock = WorkerLock(state)
                real_stream = lock.path.open("a+b")
                self.addCleanup(real_stream.close)
                stream = Mock(wraps=real_stream)
                stream.read.side_effect = PermissionError("Another handle locked this byte")
                stream.write.side_effect = PermissionError("Another handle locked this byte")
                native = SimpleNamespace(LK_NBLCK=2, locking=Mock())
                if failure == "busy":
                    native.locking.side_effect = OSError("Lock is held")
                elif failure == "seek":
                    stream.seek.side_effect = OSError("Cannot seek")
                elif failure == "interrupted":
                    native.locking.side_effect = KeyboardInterrupt()
                with patch.object(Path, "open", return_value=stream), \
                     patch("worker.os", SimpleNamespace(name="nt")), \
                     patch.dict(sys.modules, {"msvcrt": native}):
                    if failure is None:
                        with lock:
                            self.assertFalse(real_stream.closed)
                            native.locking.assert_called_once_with(real_stream.fileno(), 2, 1)
                    else:
                        expected = {"busy": RuntimeError, "seek": OSError,
                                    "interrupted": KeyboardInterrupt}[failure]
                        with self.assertRaises(expected):
                            lock.__enter__()
                stream.read.assert_not_called()
                stream.write.assert_not_called()
                self.assertTrue(real_stream.closed)
                self.assertIsNone(lock.stream)


if __name__ == "__main__":
    unittest.main(verbosity=2)

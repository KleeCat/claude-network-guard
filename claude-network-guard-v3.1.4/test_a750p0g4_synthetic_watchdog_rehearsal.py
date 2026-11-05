"""Cross-platform CI exercises only temporary synthetic JSON restoration.

Never invokes auditpol, Guest, WFP, networking, PowerShell or writer code.
"""
import ast
import json
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path
import unittest
from unittest import mock

import a750p0g4_synthetic_watchdog_rehearsal as watchdog

HERE = Path(__file__).resolve().parent
PROGRAM = HERE / "a750p0g4_synthetic_watchdog_rehearsal.py"
APPROVAL = HERE / "a732_wfp_guest_approval_manifest.json"


def await_file(path, seconds=6.0):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if path.exists():
            return path.read_bytes()
        time.sleep(0.035)
    raise AssertionError("synthetic result timed out")


class P0G4IndependentProcessSyntheticRehearsalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix=watchdog.PREFIX)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.token = secrets.token_hex(16)
        watchdog.initialize(str(self.root), self.token)

    def spawn(self, mode, delay=500):
        process = subprocess.Popen(
            [sys.executable, "-I", str(PROGRAM), mode, str(self.root),
             self.token, str(delay)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True,
        )
        self.addCleanup(watchdog.reap, process)
        return process

    def result(self):
        data = json.loads(await_file(self.root / "result.json"))
        self.assertTrue(data["simulated"])
        self.assertFalse(data["actual_guest_audit_policy_changed"])
        self.assertFalse(data["actual_guest_audit_policy_restored"])
        self.assertFalse(data["real_independent_supervisor_ready"])
        self.assertFalse(data["hard_deadline_proved"])
        self.assertFalse(data["wfp_writer_or_network_executed"])
        return data

    def test_real_independent_synthetic_watchdog_survives_abrupt_producer_exit(self):
        producer = self.spawn("crash-producer", 1000)
        self.assertEqual(producer.wait(timeout=5), 29)
        # The producer exited non-gracefully; the other watchdog process still
        # restores a fixed *fake* config using only synthetic tempfile writes.
        status = self.result()
        self.assertEqual(status["code"], "SIM_RESTORED")
        self.assertTrue(status["request_accepted"])
        self.assertIsNone(status["primary_error"])
        self.assertTrue(status["synthetic_file_restore_observed"])
        self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.PRE))

    def test_no_mutation_means_no_false_restore_claim(self):
        watcher = self.spawn("watch", 350)
        await_file(self.root / "ready.json")
        self.assertEqual(watcher.wait(timeout=5), 0)
        r = self.result()
        self.assertEqual(r["code"], "SIM_ALREADY_PRE")
        self.assertFalse(r["synthetic_file_restore_observed"])

    def test_unexpected_changed_state_is_not_overwritten(self):
        watcher = self.spawn("watch", 450)
        await_file(self.root / "ready.json")
        different = watchdog.encode({**watchdog.POST, "connection": "UNKNOWN_EXTERNAL_CHANGE"})
        watchdog.fixed_write(self.root / "current.json", different)
        self.assertEqual(watcher.wait(timeout=5), 15)
        r = self.result()
        self.assertEqual(r["code"], "SIM_CONFLICT_UNVERIFIED")
        self.assertFalse(r["synthetic_file_restore_observed"])
        self.assertEqual((self.root / "current.json").read_bytes(), different)

    def test_tampered_baseline_refuses_restoration(self):
        # Readiness follows initial PRE validation, but does not reserve time
        # before the watchdog's deadline. Pause the child after publication
        # until both fixture writes finish, even if the parent is descheduled.
        gated_watch = """
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("watchdog", sys.argv[1])
watchdog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watchdog)
fixed_write = watchdog.fixed_write

def publish_then_wait(path, value):
    fixed_write(path, value)
    if path.name == "ready.json" and sys.stdin.buffer.read(1) != b"!":
        raise RuntimeError("synthetic test fixture gate closed")

watchdog.fixed_write = publish_then_wait
sys.exit(watchdog.watch(sys.argv[2], sys.argv[3], 450))
"""
        watcher = subprocess.Popen(
            [sys.executable, "-I", "-c", gated_watch, str(PROGRAM),
             str(self.root), self.token],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True,
        )
        self.addCleanup(watchdog.reap, watcher)
        self.addCleanup(watcher.stdin.close)
        await_file(self.root / "ready.json")
        watchdog.fixed_write(self.root / "current.json", watchdog.encode(watchdog.POST))
        tampered = b'{"wrong":"baseline"}\n'
        (self.root / "pre.json").write_bytes(tampered)
        watcher.stdin.write(b"!")
        watcher.stdin.flush()
        self.assertEqual(watcher.wait(timeout=5), 15)
        r = self.result()
        self.assertEqual(r["code"], "SIM_PRE_SNAPSHOT_CHANGED_UNVERIFIED")
        self.assertFalse(r["synthetic_file_restore_observed"])
        self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.POST))
        self.assertEqual((self.root / "pre.json").read_bytes(), tampered)

    def test_watchdog_process_death_cannot_be_claimed_as_restored(self):
        watcher = self.spawn("watch", 1800)
        await_file(self.root / "ready.json")
        watchdog.fixed_write(self.root / "current.json", watchdog.encode(watchdog.POST))
        watcher.kill()
        self.assertNotEqual(watcher.wait(timeout=5), 0)
        self.assertFalse((self.root / "result.json").exists())
        self.assertEqual((self.root / "current.json").read_bytes(),
                         watchdog.encode(watchdog.POST))
        # Deliberately no restoration claim: a watchdog process can also fail.

    def test_marker_tampering_after_ready_refuses_to_touch_fake_state(self):
        watcher = self.spawn("watch", 550)
        await_file(self.root / "ready.json")
        watchdog.fixed_write(self.root / "current.json", watchdog.encode(watchdog.POST))
        (self.root / "marker.txt").write_bytes(b"INVALID_MARKER\n")
        self.assertEqual(watcher.wait(timeout=5), 15)
        result = self.result()
        self.assertEqual(result["code"], "SIM_CONFLICT_UNVERIFIED")
        self.assertFalse(result["synthetic_file_restore_observed"])
        self.assertEqual((self.root / "current.json").read_bytes(),
                         watchdog.encode(watchdog.POST))

    def test_late_producer_cannot_change_state_after_watchdog_expiry(self):
        watcher = self.spawn("watch", 250)
        await_file(self.root / "ready.json")
        self.assertEqual(watcher.wait(timeout=5), 0)
        # The stale ready marker previously allowed producer-side writes after
        # the watchdog had already exited and reported SIM_ALREADY_PRE.
        producer = self.spawn("request", 350)
        self.assertEqual(producer.wait(timeout=5), 12)
        self.assertFalse((self.root / "request.json").exists())
        self.assertFalse((self.root / "applied.json").exists())
        self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.PRE))
        self.assertEqual(self.result()["code"], "SIM_ALREADY_PRE")

    def test_late_producer_cannot_undo_completed_restore(self):
        watcher = self.spawn("watch", 1500)
        await_file(self.root / "ready.json")
        first = self.spawn("request", 1000)
        self.assertEqual(first.wait(timeout=5), 0)
        self.assertEqual(watcher.wait(timeout=5), 0)
        before = (self.root / "result.json").read_bytes()
        late = self.spawn("request", 350)
        self.assertEqual(late.wait(timeout=5), 12)
        self.assertEqual((self.root / "result.json").read_bytes(), before)
        self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.PRE))
        self.assertEqual(self.result()["code"], "SIM_RESTORED")

    def test_dead_watchdog_cannot_acknowledge_or_apply_late_request(self):
        watcher = self.spawn("watch", 1800)
        await_file(self.root / "ready.json")
        watcher.kill()
        watcher.wait(timeout=5)
        producer = self.spawn("request", 350)
        self.assertEqual(producer.wait(timeout=5), 12)
        self.assertFalse((self.root / "applied.json").exists())
        self.assertFalse((self.root / "result.json").exists())
        self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.PRE))

    def test_two_producers_cannot_replace_or_replay_each_others_request(self):
        watcher = self.spawn("watch", 1800)
        await_file(self.root / "ready.json")
        producers = [self.spawn("request", 1000), self.spawn("request", 1000)]
        self.assertEqual(sorted(p.wait(timeout=5) for p in producers), [0, 12])
        self.assertEqual(watcher.wait(timeout=5), 0)
        self.assertEqual(self.result()["code"], "SIM_RESTORED")
        self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.PRE))

    def test_invalid_request_is_nonzero_even_when_no_restore_is_needed(self):
        watcher = self.spawn("watch", 1800)
        await_file(self.root / "ready.json")
        watchdog.fixed_write(self.root / "request.json", b'{"request":"UNTRUSTED"}\n')
        self.assertEqual(watcher.wait(timeout=5), 15)
        result = self.result()
        self.assertEqual(result["code"], "SIM_ALREADY_PRE")
        self.assertEqual(result["primary_error"], "SIM_REQUEST_REJECTED")
        self.assertFalse(result["request_accepted"])
        self.assertFalse(result["synthetic_file_restore_observed"])

    def test_startup_failure_reaps_the_created_watchdog(self):
        children = []
        popen = subprocess.Popen

        def record_child(*args, **kwargs):
            child = popen(*args, **kwargs)
            children.append(child)
            self.addCleanup(watchdog.reap, child)
            return child

        with mock.patch.object(watchdog.subprocess, "Popen", side_effect=record_child):
            with self.assertRaises(RuntimeError):
                watchdog.crash_producer(str(self.root), self.token, 9999)
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0].poll(), 12)
        self.assertFalse((self.root / "request.json").exists())
        self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.PRE))

    def test_producer_error_after_apply_waits_for_restore_and_reaps_watchdog(self):
        children = []
        popen = subprocess.Popen
        request_change = watchdog.request_change

        def record_child(*args, **kwargs):
            child = popen(*args, **kwargs)
            children.append(child)
            self.addCleanup(watchdog.reap, child)
            return child

        def fail_after_apply(*args):
            request_change(*args)
            self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.POST))
            raise RuntimeError("injected producer failure after fake apply")

        with mock.patch.object(watchdog.subprocess, "Popen", side_effect=record_child):
            with mock.patch.object(watchdog, "request_change", side_effect=fail_after_apply):
                with self.assertRaisesRegex(RuntimeError, "injected producer failure"):
                    watchdog.crash_producer(str(self.root), self.token, 1000)
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0].poll(), 0)
        self.assertEqual(self.result()["code"], "SIM_RESTORED")
        self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.PRE))

    def test_acknowledgement_failure_restores_but_preserves_failure_exit(self):
        watcher = self.spawn("watch", 1800)
        await_file(self.root / "ready.json")
        (self.root / ".applied.json.safe-new").write_bytes(b"injected stale temporary file")
        producer = self.spawn("request", 1000)
        self.assertEqual(watcher.wait(timeout=5), 15)
        self.assertEqual(producer.wait(timeout=5), 12)
        result = self.result()
        self.assertTrue(result["request_accepted"])
        self.assertEqual(result["code"], "SIM_RESTORED")
        self.assertEqual(result["primary_error"], "SIM_REQUEST_REJECTED")
        self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.PRE))

    def test_unmarked_dir_and_wrong_token_abort_before_touch(self):
        self.assertRaises(ValueError, watchdog.validate, str(self.root), "0" * 32)
        with tempfile.TemporaryDirectory(prefix="not-cng-") as other:
            with self.assertRaises(ValueError):
                watchdog.initialize(other, self.token)
        p = self.spawn("watch", 9999)
        self.assertEqual(p.wait(timeout=5), 12)
        self.assertFalse((self.root / "result.json").exists())

    def test_proposal_remains_not_granted(self):
        p = json.loads(APPROVAL.read_text(encoding="utf-8"))
        self.assertEqual(p["authorization"]["state"], "NOT_GRANTED")
        self.assertFalse(p["authorization"]["explicit_case_by_case_permission"])
        self.assertFalse(p["authorization"]["automatic_execution_allowed"])

    def test_source_has_no_real_security_network_vm_or_audit_actions(self):
        source = PROGRAM.read_text(encoding="utf-8")
        tree = ast.parse(source)
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        self.assertEqual(imports, {
            "json", "os", "pathlib", "subprocess", "sys", "tempfile", "time"
        })
        self.assertNotIn("auditpol.exe", source)
        self.assertNotIn("FwpmEngine", source)
        self.assertNotIn("Get-VM", source)
        self.assertNotIn("powershell.exe", source)


if __name__ == "__main__":
    unittest.main()

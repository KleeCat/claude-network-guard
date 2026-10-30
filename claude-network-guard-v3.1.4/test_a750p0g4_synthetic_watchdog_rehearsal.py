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
        return subprocess.Popen(
            [sys.executable, "-I", str(PROGRAM), mode, str(self.root),
             self.token, str(delay)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True,
        )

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
        producer = self.spawn("crash-producer", 650)
        self.assertEqual(producer.wait(timeout=5), 29)
        # The producer exited non-gracefully; the other watchdog process still
        # restores a fixed *fake* config using only synthetic tempfile writes.
        status = self.result()
        self.assertEqual(status["code"], "SIM_RESTORED")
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
        self.assertEqual(watcher.wait(timeout=5), 0)
        r = self.result()
        self.assertEqual(r["code"], "SIM_CONFLICT_UNVERIFIED")
        self.assertFalse(r["synthetic_file_restore_observed"])
        self.assertEqual((self.root / "current.json").read_bytes(), different)

    def test_tampered_baseline_refuses_restoration(self):
        watcher = self.spawn("watch", 450)
        await_file(self.root / "ready.json")
        watchdog.fixed_write(self.root / "current.json", watchdog.encode(watchdog.POST))
        (self.root / "pre.json").write_bytes(b'{"wrong":"baseline"}\n')
        self.assertEqual(watcher.wait(timeout=5), 0)
        r = self.result()
        self.assertEqual(r["code"], "SIM_PRE_SNAPSHOT_CHANGED_UNVERIFIED")
        self.assertFalse(r["synthetic_file_restore_observed"])
        self.assertEqual((self.root / "current.json").read_bytes(), watchdog.encode(watchdog.POST))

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
        self.assertEqual(watcher.wait(timeout=5), 0)
        result = self.result()
        self.assertEqual(result["code"], "SIM_CONFLICT_UNVERIFIED")
        self.assertFalse(result["synthetic_file_restore_observed"])
        self.assertEqual((self.root / "current.json").read_bytes(),
                         watchdog.encode(watchdog.POST))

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

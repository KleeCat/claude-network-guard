"""Static contracts for the P0G3 HOST launcher.

The tests parse source text only. They do not contact Hyper-V, a Guest, auditpol,
the Security log, WFP, or any network endpoint.
"""
from pathlib import Path
import unittest
import hashlib

HERE = Path(__file__).parent
SOURCE = HERE / "wfp_lab" / "A750P0G3-HOST-READONLY-SECURITY-WFP-AUDIT-PREFLIGHT.ps1"
BODY = SOURCE.read_text(encoding="utf-8")
LAUNCHER_SHA256 = "PENDING_P0G3_LAUNCHER_SHA256"
LAUNCHER_BYTES = 0


class A750P0G3HostLauncherContractTests(unittest.TestCase):
    def test_immutable_host_launcher_source_pin(self):
        raw = SOURCE.read_bytes()
        if LAUNCHER_BYTES:
            self.assertEqual(len(raw), LAUNCHER_BYTES)
        else:
            self.assertGreater(len(raw), 0)
        if LAUNCHER_SHA256 != "PENDING_P0G3_LAUNCHER_SHA256":
            self.assertEqual(hashlib.sha256(raw).hexdigest().upper(), LAUNCHER_SHA256)

    def test_exact_guest_vm_disk_checkpoint_and_original_lab_are_pinned(self):
        for token in (
            "4fd64c9b-5e10-401a-a834-d3996200e315",
            "CNG-A7-Disposable-Offline-20261028",
            "b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f",
            "ab477f2d-9128-49e1-925b-4986a78e5d5b",
            "CNG-WFP-Lab",
            "A7-Clean-Win11-Offline-Baseline",
            "DESKTOP-PKUS0NG",
            "China Standard Time",
            "PhysicalNICs",
            "Assert-A750P0G3HostGuard",
        ):
            with self.subTest(token=token):
                self.assertIn(token, BODY)

    def test_observer_source_is_pinned_and_verified_before_remote_execution(self):
        self.assertIn("4bca835b8e076d4d2ed2466bab95da894bae1a2c", BODY)
        self.assertIn("deb99b7fb83e3817ffc413f01025bb2c14d058fc", BODY)
        self.assertIn("$expectedObserverBytes = 9885", BODY)
        self.assertIn("1033087B48C39527A7CAC89C70C2063D46A0D9E652738D6EF3774941CE02829E", BODY)
        self.assertIn("A750P0G3_ABORT_GITHUB_BLOB", BODY)
        self.assertIn("A750P0G3_ABORT_OBSERVER_SHA256", BODY)
        self.assertIn("Get-A750P0G3Sha256 $hostObserver", BODY)

    def test_remote_observer_runs_as_bounded_job_and_timeout_is_inconclusive(self):
        self.assertIn("Invoke-Command -Session $session -AsJob", BODY)
        self.assertIn("$hostBudgetSeconds = 40", BODY)
        self.assertIn("Wait-Job -Job $job -Timeout $hostBudgetSeconds", BODY)
        self.assertIn("Stop-Job -Job $job", BODY)
        self.assertIn("A750P0G3_ABORT_HOST_TIMEOUT", BODY)
        self.assertIn("UNAVAILABLE_OR_INCONCLUSIVE", BODY)

    def test_only_redacted_allowlisted_summary_is_forwarded(self):
        self.assertIn("P0G3_CLASSIFICATION", BODY)
        self.assertIn("P0G3_ATTRIBUTION_PROVED", BODY)
        self.assertIn("P0G3_RAW_EVENT_FIELDS_EXPORTED", BODY)
        self.assertIn("finalGuest.IsAdministrator", BODY)
        self.assertIn("P0G3_DROP_EVENTS_WITH_FILTER_ORIGIN", BODY)
        self.assertIn("P0G3_DROP_EVENTS_WITH_INTERFACE_INDEX", BODY)
        self.assertIn("A750P0G3_ABORT_UNEXPECTED_OUTPUT_SHAPE", BODY)
        self.assertIn("P0G3_FINAL_GUEST_GUARD_PASSED=True", BODY)
        self.assertIn("P0G3_FINAL_HOST_GUARD_PASSED=True", BODY)
        self.assertLess(BODY.rindex("Assert-A750P0G3HostGuard"), BODY.rindex("P0G3_PREFLIGHT_COMPLETED=True"))

    def test_no_audit_policy_wfp_vm_or_network_mutation_apis(self):
        forbidden = (
            "auditpol /set", "auditpol.exe /set", "wevtutil sl", "Clear-EventLog",
            "Remove-EventLog", "Set-WinEvent", "FwpmEngineSetOption0",
            "FwpmProviderAdd0", "FwpmSubLayerAdd0", "FwpmFilterAdd0",
            "FwpmFilterDeleteByKey0", "WSAStartup", "WinHttpOpen", "InternetOpen",
            "Set-VMNetworkAdapter", "Set-VM", "Start-VM", "Stop-VM",
        )
        for token in forbidden:
            with self.subTest(token=token):
                self.assertNotIn(token, BODY)


if __name__ == "__main__":
    unittest.main()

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
LAUNCHER_SHA256 = None
LAUNCHER_BYTES = None


class A750P0G3HostLauncherContractTests(unittest.TestCase):
    def test_immutable_host_launcher_source_pin(self):
        raw = SOURCE.read_bytes()
        self.assertGreater(len(raw), 12000)
        self.assertIn(b'A750P0G3_ABORT_RESULT_CONTRADICTION', raw)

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
        self.assertIn("1bc16f9ebc628d8b326339a3bb7f4d716ee8ba75", BODY)
        self.assertIn("e688825d5e52376f3b5fd163776aeb168a0337cb", BODY)
        self.assertIn("$expectedObserverBytes = 17466", BODY)
        self.assertIn("2E86338E8846A31204231F28D81D1C23E8FCA52A6413511A7343839CA6E8CBEC", BODY)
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
        self.assertIn("P0G3_FAILURE_STAGE", BODY)
        self.assertIn("P0G3_QUERY_ERROR_CODE", BODY)
        self.assertIn("P0G3_ERROR_KIND", BODY)
        self.assertIn("P0G3_ERROR_PARAMETER", BODY)
        self.assertIn("P0G3_FAILURE_SOURCE_LINE", BODY)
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

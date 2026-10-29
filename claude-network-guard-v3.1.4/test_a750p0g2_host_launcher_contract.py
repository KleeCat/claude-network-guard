"""Static contracts for the P0G2 HOST launcher.

Tests parse source text only; they do not access Hyper-V, a Guest, WFP, or artifacts.
"""
from pathlib import Path
import unittest

HERE = Path(__file__).parent
SOURCE = HERE / "wfp_lab" / "A750P0G2-HOST-READONLY-EVENT-AVAILABILITY-PREFLIGHT.ps1"
BODY = SOURCE.read_text(encoding="utf-8")
LAUNCHER_SHA256 = "PENDING_FINAL_LAUNCHER_PIN"
LAUNCHER_BYTES = 0


class A750P0G2HostLauncherContractTests(unittest.TestCase):
    def test_immutable_host_launcher_source_pin(self):
        import hashlib
        raw = SOURCE.read_bytes()
        if LAUNCHER_BYTES:
            self.assertEqual(len(raw), LAUNCHER_BYTES)
        else:
            self.assertGreater(len(raw), 0)
        if LAUNCHER_SHA256 != "PENDING_FINAL_LAUNCHER_PIN":
            self.assertEqual(hashlib.sha256(raw).hexdigest().upper(), LAUNCHER_SHA256)

    def test_exact_artifact_and_guest_identity_are_pinned(self):
        for token in (
            "$runId = 40874132642",
            "$artifactName = 'p0g2-readonly-observer'",
            "A66C10F9E35D1F594E083F8623B5B471DE316C4AF0862CEC917D7C8C7BD8234B",
            "201E3FDD0BED505D8D40BBD107C57FC265B51AA38487F2F6510D0D4080530711",
            "4fd64c9b-5e10-401a-a834-d3996200e315",
            "DESKTOP-PKUS0NG",
            "China Standard Time",
            "[int]$guestInfo.Build -ne 26300",
            "[int]$guestInfo.PhysicalNICs -ne 0",
            "IsAdministrator",
        ):
            with self.subTest(token=token):
                self.assertIn(token, BODY)

    def test_full_host_isolation_guard_before_and_after_guest_session(self):
        self.assertIn("function Assert-A750P0G2HostGuard", BODY)
        for token in (
            "Get-VMHardDiskDrive",
            "Get-VMDvdDrive",
            "Get-VMSnapshot",
            "CNG-WFP-Lab",
            "CNG-A7-Disposable-Offline-20261028",
            "A7-Clean-Win11-Offline-Baseline",
            "$guestAdapters.Count -ne 0",
            "$sw.Count -ne 0",
            "Assert-A750P0G2HostGuard",
            "$finalGuardPassed = $true",
        ):
            with self.subTest(token=token):
                self.assertIn(token, BODY)
        self.assertLess(BODY.rindex("Remove-PSSession"), BODY.rindex("Assert-A750P0G2HostGuard"))
        self.assertIn("New-PSSession -VMId $vmId -Credential $credential", BODY)
        self.assertIn("P0G2_FINAL_GUEST_GUARD_PASSED=True", BODY)

    def test_artifact_manifest_and_guest_copy_are_hash_checked(self):
        self.assertIn("gh run download", BODY)
        self.assertIn("P0G2-ReadonlyObserver.exe", BODY)
        self.assertIn("manifest.txt", BODY)
        self.assertIn("'RUN_ID=' + $runId", BODY)
        self.assertIn("Copy-Item -LiteralPath $hostExe -Destination $guestExe -ToSession $session", BODY)
        self.assertIn("A750P0G2_ABORT_GUEST_EXE_HASH", BODY)
        self.assertIn("A750P0G2_ABORT_ARTIFACT_EXE_HASH", BODY)
        self.assertIn("$guestFolderName = 'CNG-A750-P0G2-ReadonlyObserver-' + $runTag", BODY)
        self.assertIn("$hostStage = Join-Path 'D:\\VSBT22'", BODY)

    def test_independent_guest_and_host_timeouts_and_exact_pid_image_guard(self):
        self.assertIn("$guestBudgetSeconds = 40", BODY)
        self.assertIn("$hostBudgetSeconds = 50", BODY)
        self.assertIn("Wait-Job -Job $job -Timeout $hostBudgetSeconds", BODY)
        self.assertIn("Stop-Process -Id $process.Id -Force", BODY)
        self.assertIn("A750P0G2_ABORT_HOST_TIMEOUT", BODY)
        self.assertIn("A750P0G2_ABORT_GUEST_WATCHDOG_TIMEOUT", BODY)
        self.assertIn("ExecutablePath", BODY)
        self.assertIn("A750P0G2_ABORT_TIMEOUT_PID_IDENTITY", BODY)

    def test_only_redacted_summary_is_forwarded_and_no_mutation_api_is_present(self):
        self.assertIn("P0G2_ATTRIBUTION_PROVED", BODY)
        self.assertIn("P0G2_WFP_POLICY_WRITES", BODY)
        self.assertIn("P0G2_WFP_OPTION_WRITES", BODY)
        self.assertIn("P0G2_NETWORK_PROBES", BODY)
        self.assertIn("A750P0G2_ABORT_UNEXPECTED_OUTPUT_SHAPE", BODY)
        for token in (
            "FwpmEngineSetOption0", "FwpmProviderAdd0", "FwpmSubLayerAdd0",
            "FwpmFilterAdd0", "FwpmFilterDeleteByKey0", "WSAStartup",
            "WinHttpOpen", "InternetOpen", "Remove-Item", "Set-VMNetworkAdapter",
            "Set-VM", "Start-VM", "Stop-VM",
        ):
            with self.subTest(token=token):
                self.assertNotIn(token, BODY)

    def test_final_guest_success_marker_is_after_final_session_cleanup(self):
        self.assertLess(BODY.rindex("Remove-PSSession"), BODY.rindex("P0G2_FINAL_GUEST_GUARD_PASSED=True"))
        self.assertIn("ObserverProcessStillRunning", BODY)
        self.assertIn("ObserverPidIdentityMismatch", BODY)

    def test_no_success_marker_on_timeout_or_failed_final_guard(self):
        self.assertIn("if (-not $finalGuardPassed)", BODY)
        self.assertIn("if ($primaryError)", BODY)
        self.assertIn("P0G2_PREFLIGHT_COMPLETED=True", BODY)
        self.assertLess(BODY.index("if (-not $finalGuardPassed)"), BODY.index("P0G2_PREFLIGHT_COMPLETED=True"))
        self.assertIn("P0G2_PRODUCTION_NO_GO=True", BODY)


if __name__ == "__main__":
    unittest.main()

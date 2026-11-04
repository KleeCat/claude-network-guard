"""Audit the dormant HOST proposal without accessing Windows or a Guest."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent
DRIVER = ROOT / "wfp_lab/A750P0-V3-HOST-RUNTIME-REVIEW.ps1"


def audit_host_source(source: str) -> list[str]:
    errors = []
    gate = "$RuntimeAuthorization = 'NOT_GRANTED'\nif ($RuntimeAuthorization -cne 'GRANTED') { throw 'A750P0_V3_RUNTIME_NOT_GRANTED' }"
    if source.count(gate) != 1:
        errors.append("RUNTIME_GATE_MUST_REMAIN_CLOSED")
    else:
        before = source[:source.index(gate)]
        if re.search(r"(?im)^\s*(?:Import-Module|Get-VM|Get-Credential|New-|Copy-|Invoke-|Start-|Stop-)", before):
            errors.append("ACTION_BEFORE_RUNTIME_GATE")
    if "$EmergencyPowerOffAuthorization = 'NOT_GRANTED'" not in source:
        errors.append("EMERGENCY_POWER_OFF_REQUIRES_SEPARATE_GRANT")
    for marker in (
        "[string]$ExpectedPackageManifestSha256 = ''",
        "'CNG_A750P0_V3_RUNTIME_SOURCE_BUNDLE_V1'",
        "A750P0_V3_PACKAGE_INDEX_HASH", "A750P0_V3_PACKAGE_SCOPE_BINDING",
        "A750P0_V3_PACKAGE_INDEX_FILE_SET", "A750P0_V3_PACKAGE_ACTUAL_FILE_SET",
        "A750P0_V3_PACKAGE_INPUT_HASH", "A750P0_V3_PACKAGE_REPARSE_ENTRY",
        "A750P0_V3_HOST_SCRIPT_NOT_IN_APPROVED_PACKAGE",
        "-ExpectedPackageManifestSha256 $IndexHash",
        "A750P0_V3_GUEST_SOURCE_TRANSFER_HASH",
        "A750P0_V3_RUN_NONCE_ALREADY_CONSUMED", "[IO.FileMode]::CreateNew",
    ):
        if marker not in source:
            errors.append("PACKAGE_OR_SINGLE_RUN_BINDING_MISSING:" + marker)
    for marker in (
        "4fd64c9b-5e10-401a-a834-d3996200e315",
        "842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx",
        "b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f",
        "ab477f2d-9128-49e1-925b-4986a78e5d5b",
        "A7-Clean-Win11-Offline-Baseline", "CNG-WFP-Lab",
        "$adapters.Count -ne 0", "$oldSwitches.Count -ne 0",
        "DESKTOP-PKUS0NG", "China Standard Time", "$physical.Count -ne 0",
        "TargetSha256 = $expected[0]", "NonTargetSha256 = $expected[1]",
        "CNG-A750L-NonTarget-L1\\CNG-NonTargetProbe.exe",
    ):
        if marker not in source:
            errors.append("ISOLATION_OR_PROBE_PIN_MISSING:" + marker)
    if source.count("Get-Credential -Message") != 1:
        errors.append("EXACTLY_ONE_CREDENTIAL_PROMPT_REQUIRED")
    for marker in (
        "$hostBudgetSeconds = 420", "$rescueBudgetSeconds = 10",
        "Wait-Job -Job $job -Timeout $hostBudgetSeconds",
        "Wait-Job -Job $rescue -Timeout $rescueBudgetSeconds",
        "[Diagnostics.Process]::GetProcessById([int]$receipt.ProcessId)",
        "$null = $process.Handle", "$process.StartTime.ToUniversalTime().ToFileTimeUtc()",
        "$process.MainModule.FileName", "$receipt.ExeSha256",
        "$process.Kill()", "$process.WaitForExit(3000)",
        "$result.RescueRequired -isnot [bool]", "$rescueRequired = $true",
        "$rescueRequired = $result.RescueRequired -or $result.TimedOut -or $result.BuildTimedOut",
        "if ($rescueRequired) {", "$emergencyOff = Invoke-A750P0V3EmergencyContainment",
        "if ($EmergencyPowerOffAuthorization -ceq 'GRANTED')",
        "Stop-VM -VM $target -TurnOff -Force -Confirm:$false",
        "$target = Get-VM -Id $vmId -ErrorAction Stop",
    ):
        if marker not in source:
            errors.append("INDEPENDENT_EXACT_RESCUE_MISSING:" + marker)
    for forbidden in (
        r"\bRestore-VMSnapshot\b", r"\bStart-VM\b", r"\bCheckpoint-VM\b",
        r"\bRemove-Item\b", r"\bStop-Process\b", r"\bInvoke-Expression\b",
        r"\bSet-VMNetworkAdapter\b", r"\bNew-VMNetworkAdapter\b",
        r"\bgh\s+run\s+download\b", r"\bStart-Process\b",
        r"\b(?:Invoke-WebRequest|Invoke-RestMethod|curl|wget)\b",
        r"\bGet-Process\s+-Name\b", r"\bStop-VM\s+-Name\b",
    ):
        if re.search(forbidden, source, re.IGNORECASE):
            errors.append("UNREVIEWED_OPERATION:" + forbidden)
    for marker in (
        "finally {", "FINAL_GUEST_GUARD:", "FINAL_HOST_GUARD:",
        "SESSION_CLEANUP:", "HOST_JOB_CLEANUP:",
        "'REQUIRES_OFFLINE_EVIDENCE_REVIEW'", "ProductionAuthorized=$false",
        "AutomaticRetry=$false", "ManualRedactionReviewRequired=$true",
        "WriterBinariesExported=$false", "@('.json','.txt','.log')",
        "$file.Length -gt 2097152", "$total -gt 16777216",
        "A750P0_V3_EXPORTED_EVIDENCE_HASH", "A750P0_V3_EVIDENCE_DIRECTORY_IDENTITY",
    ):
        if marker not in source:
            errors.append("EVIDENCE_OR_FINAL_GUARD_MISSING:" + marker)
    policy_commands = re.findall(r"(?im)^\s*(Set-ExecutionPolicy[^\r\n]+)", source)
    expected_policy_commands = [
        "Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction Stop",
        "Set-ExecutionPolicy -Scope Process -ExecutionPolicy $originalProcess -Force -ErrorAction Stop",
    ]
    if policy_commands != expected_policy_commands:
        errors.append("UNREVIEWED_EXECUTION_POLICY_MUTATION")
    for marker in ("Get-ExecutionPolicy -Scope MachinePolicy", "Get-ExecutionPolicy -Scope UserPolicy",
                   "A750P0_V3_MANAGED_EXECUTION_POLICY_REQUIRES_REVIEW",
                   "A750P0_V3_GUEST_PROCESS_POLICY_RESTORE_UNVERIFIED",
                   "-ScriptBlock (Get-A750P0V3GuestInvocation)"):
        if marker not in source:
            errors.append("PROCESS_POLICY_BOUNDARY_MISSING:" + marker)
    if "CandidateExitCode -eq 0" in source or "ExitCode -eq 3" in source:
        errors.append("EXIT_CODE_ALONE_CANNOT_APPROVE_EVIDENCE")
    return errors


class DormantHostRuntimeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = DRIVER.read_text(encoding="utf-8")

    def test_checked_in_proposal_preserves_all_boundaries(self):
        self.assertEqual(audit_host_source(self.source), [])

    def test_opening_runtime_or_emergency_gate_requires_new_review(self):
        for before, after in (
            ("$RuntimeAuthorization = 'NOT_GRANTED'", "$RuntimeAuthorization = 'GRANTED'"),
            ("$EmergencyPowerOffAuthorization = 'NOT_GRANTED'", "$EmergencyPowerOffAuthorization = 'GRANTED'"),
        ):
            self.assertTrue(audit_host_source(self.source.replace(before, after, 1)))

    def test_preapproval_os_action_is_detected(self):
        gate = "$RuntimeAuthorization = 'NOT_GRANTED'"
        changed = self.source.replace(gate, "Get-VM\n" + gate, 1)
        self.assertIn("ACTION_BEFORE_RUNTIME_GATE", audit_host_source(changed))

    def test_binary_transfer_broad_kill_and_automatic_restore_are_rejected(self):
        for injection in (
            "gh run download 123\n", "Stop-Process -Name CNG*\n",
            "Restore-VMSnapshot -Name baseline\n", "Stop-VM -Name CNG-WFP-Lab\n",
            "Start-VM -Name CNG-WFP-Lab\n", "Remove-Item -Recurse C:\\temp\n",
        ):
            with self.subTest(injection=injection):
                self.assertTrue(any(e.startswith("UNREVIEWED_OPERATION:")
                                    for e in audit_host_source(self.source + injection)))

    def test_removed_package_or_process_identity_gate_is_rejected(self):
        for marker in ("A750P0_V3_PACKAGE_INDEX_HASH", "A750P0_V3_HOST_SCRIPT_NOT_IN_APPROVED_PACKAGE",
                       "$process.StartTime.ToUniversalTime().ToFileTimeUtc()",
                       "$process.MainModule.FileName", "A750P0_V3_PACKAGE_REPARSE_ENTRY",
                       "$result.RescueRequired -isnot [bool]"):
            with self.subTest(marker=marker):
                self.assertTrue(audit_host_source(self.source.replace(marker, "REMOVED", 1)))

    def test_policy_mutation_cannot_use_persistent_scope_or_skip_restore(self):
        for before, after in (
            ("Set-ExecutionPolicy -Scope Process", "Set-ExecutionPolicy -Scope LocalMachine"),
            ("Set-ExecutionPolicy -Scope Process", "Set-ExecutionPolicy -Scope CurrentUser"),
            ("-ExecutionPolicy $originalProcess", "-ExecutionPolicy Bypass"),
        ):
            with self.subTest(after=after):
                self.assertIn("UNREVIEWED_EXECUTION_POLICY_MUTATION",
                              audit_host_source(self.source.replace(before, after)))

    def test_managed_policy_and_restore_verification_must_remain(self):
        for marker in ("A750P0_V3_MANAGED_EXECUTION_POLICY_REQUIRES_REVIEW",
                       "A750P0_V3_GUEST_PROCESS_POLICY_RESTORE_UNVERIFIED"):
            self.assertTrue(any(error.startswith("PROCESS_POLICY_BOUNDARY_MISSING:")
                                for error in audit_host_source(self.source.replace(marker, "REMOVED"))))

    def test_missing_final_guard_or_false_production_claim_is_rejected(self):
        for before, after in (("FINAL_HOST_GUARD:", "REMOVED:"),
                              ("FINAL_GUEST_GUARD:", "REMOVED:"),
                              ("ProductionAuthorized=$false", "ProductionAuthorized=$true")):
            self.assertTrue(audit_host_source(self.source.replace(before, after)))


if __name__ == "__main__":
    unittest.main()

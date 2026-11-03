"""Source-boundary regression tests, not Windows runtime evidence."""
import unittest

import a750p0_supervisor_windows_source_audit as audit


class WindowsSupervisorSourceAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = audit.SOURCE.read_bytes()

    def test_reviewed_fixture_is_exactly_pinned_and_scoped(self):
        self.assertEqual(audit.audit_source(self.source), ())

    def test_byte_drift_is_rejected(self):
        findings = audit.audit_source(self.source + b"\n")
        self.assertIn("SOURCE_HASH_MISMATCH", findings)
        self.assertIn("SOURCE_SIZE_MISMATCH", findings)

    def test_network_wfp_policy_and_external_execution_are_rejected(self):
        for call in (b"FwpmEngineOpen0()", b"WSAStartup()", b"WinHttpOpen()",
                     b"RegSetValueExW()", b"OpenSCManagerW()", b"ShellExecuteW()",
                     b"system(command)", b"auditpol.exe", b"powershell.exe",
                     b"DuplicateHandle()", b"OpenJobObjectW()",
                     b"CREATE_BREAKAWAY_FROM_JOB", b"JOB_OBJECT_LIMIT_BREAKAWAY_OK"):
            with self.subTest(call=call):
                self.assertIn("FORBIDDEN_CAPABILITY",
                              audit.audit_source(self.source + b"\n" + call))

    def test_additional_process_paths_are_rejected(self):
        for call, finding in ((b"CreateProcessW()", "UNEXPECTED_SPAWN_PATH"),
                              (b"OpenProcess()", "UNEXPECTED_PROCESS_LOOKUP"),
                              (b"TerminateProcess()", "UNEXPECTED_PROCESS_TERMINATION_PATH")):
            with self.subTest(call=call):
                self.assertIn(finding, audit.audit_source(self.source + call))

    def test_assignment_before_resume_cannot_be_removed(self):
        changed = self.source.replace(b"AssignProcessToJobObject(", b"SkippedAssignment(")
        self.assertIn("ASSIGN_BEFORE_RESUME_MISSING", audit.audit_source(changed))

    def test_console_hosts_cannot_be_reintroduced_into_exact_job_counts(self):
        for flag in (b"CREATE_NO_WINDOW", b"CREATE_NEW_CONSOLE"):
            changed = self.source.replace(b"DETACHED_PROCESS", flag)
            with self.subTest(flag=flag):
                findings = audit.audit_source(changed)
                self.assertIn("FORBIDDEN_CAPABILITY", findings)
                self.assertIn("MISSING_SCOPE_CONTRACT", findings)

    def test_rescue_job_close_cannot_replace_independent_observation(self):
        changed = self.source.replace(b"rescue.AwaitEmpty()", b"rescue.handle.Close()", 1)
        self.assertIn("PARENT_OBSERVATION_AFTER_RESCUE_CLOSE", audit.audit_source(changed))

    def test_real_wfp_or_timing_success_claim_is_rejected(self):
        for claim in (b"REAL_WFP_EXECUTED", b"REAL_AUDIT_CHANGED",
                      b"HARD_DEADLINE_PROVED", b"PRODUCTION_AUTHORIZED"):
            changed = self.source.replace(claim + b"=False", claim + b"=True")
            with self.subTest(claim=claim):
                self.assertIn("MISSING_SCOPE_CONTRACT", audit.audit_source(changed))

    def test_non_utf8_source_fails_closed(self):
        self.assertIn("SOURCE_NOT_UTF8", audit.audit_source(b"\xff"))


if __name__ == "__main__":
    unittest.main()

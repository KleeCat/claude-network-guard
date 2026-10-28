"""A7.27 strict source pin and fail-closed Windows process capability tests."""
import unittest
import a727_process_dup_capability_audit as gate

class A727Capabilities(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = gate.SOURCE.read_bytes()
        cls.src = cls.raw.decode("utf-8")

    def test_exact_source_pin(self):
        gate.audit(self.raw)

    def test_changed_source_not_run(self):
        with self.assertRaisesRegex(ValueError, "SOURCE_SHA256_CHANGED"):
            gate.audit(self.raw + b"x")

    def test_eight_distinct_scenarios(self):
        for label in gate.CASES:
            with self.subTest(label=label):
                self.assertEqual(self.src.count("A727_CASE_PASSED " + label), 1)

    def test_exact_self_exe_whitelist(self):
        self.assertIn('leaf == L"CNG-A727-cap.exe"', self.src)
        self.assertIn("CreateProcessW(exe.c_str(), mutableCommand.data()", self.src)

    def test_unexpected_create_process_denied(self):
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_WIN32_CALL_SITE"):
            gate.verify_scope(self.src + "\nCreateProcessW(")

    def test_no_resume_of_child(self):
        self.assertIn("CREATE_SUSPENDED | CREATE_NO_WINDOW", self.src)
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_HOST_OR_PRIVILEGE_SITE"):
            gate.verify_scope(self.src + "\nResumeThread(")

    def test_job_kill_close_and_exact_wait(self):
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", self.src)
        self.assertIn("own.exitConfirmed", self.src)
        self.assertIn("WaitForSingleObject(process.Get(), kCleanupDeadlineMs)", self.src)

    def test_own_image_sid_job_verified(self):
        self.assertIn("QueryFullProcessImageNameW", self.src)
        self.assertIn("VerifySameLogon(process.Get())", self.src)
        self.assertIn("IsProcessInJob(process.Get(), job.Get()", self.src)

    def test_reduced_process_has_query_and_sync_not_dup(self):
        self.assertIn("kReducedProcess = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE", self.src)

    def test_reduced_source_duplicate_denied(self):
        self.assertIn("DuplicateHandle(reduced.Get(), remoteValue", self.src)
        self.assertIn('ExpectDenied("A727_REDUCED_SOURCE_DUP",', self.src)

    def test_reduced_target_duplicate_denied(self):
        self.assertIn("reduced.Get(), &targetAttempt, kSourceEventAccess", self.src)
        self.assertIn('ExpectDenied("A727_REDUCED_TARGET_DUP",', self.src)

    def test_error_access_denied_mandatory(self):
        self.assertIn("err == ERROR_ACCESS_DENIED", self.src)
        with self.assertRaisesRegex(ValueError, "REQUIRED_SELF_ONLY_SCOPE_MISSING"):
            gate.verify_scope(self.src.replace('ExpectDenied("A727_REDUCED_SOURCE_DUP",', "REMOVED", 1))

    def test_full_exact_handle_same_event(self):
        self.assertIn("WaitForSingleObject(exactCopy.Get(), 0) == WAIT_TIMEOUT", self.src)
        self.assertIn("SetEvent(event.Get())", self.src)
        self.assertIn("WaitForSingleObject(exactCopy.Get(), 0) == WAIT_OBJECT_0", self.src)

    def test_only_owned_child_pid_for_open_process(self):
        gate.verify_scope(self.src)
        self.assertIn("ownedPid == own.pid && ownedPid != GetCurrentProcessId()", self.src)

    def test_unreviewed_open_process_site_denied(self):
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_WIN32_CALL_SITE"):
            gate.verify_scope(self.src + "\nOpenProcess(")

    def test_fresh_open_validation_cannot_be_removed(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SELF_ONLY_SCOPE_MISSING"):
            gate.verify_scope(self.src.replace(
                "ownedPid == own.pid && ownedPid != GetCurrentProcessId()",
                "ownedPid == own.pid", 1))

    def test_fresh_process_handle_has_dup_right(self):
        self.assertIn("OpenProcess(kFullDupQuery, FALSE, ownedPid)", self.src)
        self.assertIn("DuplicateHandle(reopened.Get(), remoteValue", self.src)
        self.assertIn("A727_FRESH_PROCESS_HANDLE_NOT_SAME_EVENT", self.src)

    def test_fresh_reduced_open_has_no_dup_right(self):
        self.assertIn("OpenProcess(kReducedProcess, FALSE, ownedPid)", self.src)
        self.assertIn("DuplicateHandle(reopenedReduced.Get(), remoteValue", self.src)

    def test_exact_child_in_job_before_any_duplicate(self):
        self.assertIn("AssignProcessToJobObject(job.Get(), process.Get())", self.src)
        self.assertIn("VerifyReducedProcessIdentity(reduced.Get(), own)", self.src)

    def test_no_external_process_or_privilege_adjustment(self):
        for forbidden in ("ReadProcessMemory(", "WriteProcessMemory(",
                          "AdjustTokenPrivileges(", "SeDebugPrivilege",
                          "PROCESS_ALL_ACCESS", "CreateRemoteThread("):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_HOST_OR_PRIVILEGE_SITE"):
                    gate.verify_scope(self.src + forbidden)

    def test_no_wfp_or_network(self):
        for forbidden in ("Fwpm", "WSAStartup(", "WinHttp", "CreateNamedPipeW("):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_HOST_OR_PRIVILEGE_SITE"):
                    gate.verify_scope(self.src + forbidden)

    def test_dangerous_duplicate_close_source_forbidden(self):
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_HOST_OR_PRIVILEGE_SITE"):
            gate.verify_scope(self.src + "\nDUPLICATE_CLOSE_SOURCE")

    def test_no_strong_auth_claim(self):
        self.assertIn("A727_REDUCED_HANDLE_IS_NOT_FULL_PROCESS_DACL_ISOLATION", self.src)
        self.assertIn("A727_OWN_CHILD_OPENS_DO_NOT_PROVE_CROSS_USER_ACCESS", self.src)
        self.assertIn("A727_EVENT_HANDLE_TEST_IS_NOT_NAMED_PIPE_PID_RETEST", self.src)

if __name__ == "__main__":
    unittest.main()

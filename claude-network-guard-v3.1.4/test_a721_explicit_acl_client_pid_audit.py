"""A7.21 source-boundary regression only; Windows API cases run in separate CI."""
import unittest
import a721_explicit_acl_client_pid_audit as gate


class A721AccessControlAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = gate.SOURCE.read_bytes()
        cls.text = cls.raw.decode("utf-8")

    def test_exact_pin(self):
        gate.audit(self.raw)

    def test_mutation_refused(self):
        with self.assertRaisesRegex(ValueError, "PINNED_CPP_SHA256_CHANGED"):
            gate.audit(self.raw + b"x")

    def test_exact_three_case_names(self):
        for case in gate.CASE_NAMES:
            with self.subTest(case=case):
                self.assertEqual(self.text.count(case), 1)

    def test_explicit_dacl_required(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SECURITY_OR_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW(",
                "NoSecurityDescriptorConversion(", 1))

    def test_token_user_sid_required(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SECURITY_OR_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace("EqualSid(", "AlwaysTrue(", 1))

    def test_no_world_or_anonymous_allow_ace(self):
        self.assertIn('std::wstring(L"D:P(A;;GA;;;"', self.text)
        self.assertNotIn(";;;WD)", self.text)
        self.assertNotIn(";;;AN)", self.text)
        self.assertNotIn(";;;AU)", self.text)

    def test_on_object_dacl_readback_required(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SECURITY_OR_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace(
                "GetSecurityInfo(pipe, SE_FILE_OBJECT", "SkippedGetSecurityInfo(", 1))

    def test_acl_protected_and_exact_ace_count(self):
        self.assertIn("SE_DACL_PROTECTED", self.text)
        self.assertIn("info.AceCount == (denyAll ? 0u : 1u)", self.text)

    def test_remote_clients_rejected(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SECURITY_OR_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace("PIPE_REJECT_REMOTE_CLIENTS", "0", 1))

    def test_first_pipe_instance_mandatory(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SECURITY_OR_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace("FILE_FLAG_FIRST_PIPE_INSTANCE", "0", 1))

    def test_client_pid_direct_kernel_api(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SECURITY_OR_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace(
                "GetNamedPipeClientProcessId(pipe, &pid)",
                "GetUntrustedPidFromClient(", 1))

    def test_wrong_client_rejected_before_dispatch(self):
        self.assertIn("actual == wrongPid && actual != expectedPid", self.text)
        self.assertIn("bool payloadReadAttempted = false; // read routine is gated", self.text)
        self.assertIn("secured.server.Close(); // fail CLOSED", self.text)

    def test_exact_process_exe_and_job_check(self):
        self.assertIn("QueryFullProcessImageNameW(", self.text)
        self.assertIn("IsProcessInJob(own.expected.Get()", self.text)

    def test_no_outside_process_spawns(self):
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_CREATEPROCESS_SITE"):
            gate.verify_scope(self.text + "\nCreateProcessW(")

    def test_wfp_and_network_api_forbidden(self):
        for name in ("Fwpm", "WSAStartup(", "WinHttp", "CreateRemoteThread("):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_NETWORK"):
                    gate.verify_scope(self.text + "\n" + name)

    def test_cancel_io_acknowledgment_lifetime(self):
        self.assertIn("WaitForSingleObject(event.Get(), kCancelSettleMs)", self.text)
        self.assertIn("ExitProcess(74)", self.text)
        self.assertIn("ExitProcess(75)", self.text)

    def test_self_only_process_and_job_isolation(self):
        self.assertEqual(self.text.count("CreateProcessW("), 1)
        self.assertIn("CREATE_SUSPENDED | CREATE_NO_WINDOW", self.text)
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", self.text)

    def test_deny_all_same_user_write(self):
        self.assertIn('denyAll ? L"D:P"', self.text)
        self.assertIn("denied == ERROR_ACCESS_DENIED", self.text)

    def test_no_identity_overclaim(self):
        self.assertIn("PID checks are NOT cryptographic", self.text)
        self.assertIn("A721_PID_MATCH_NOT_CRYPTOGRAPHIC_IDENTITY", self.text)


if __name__ == "__main__":
    unittest.main()

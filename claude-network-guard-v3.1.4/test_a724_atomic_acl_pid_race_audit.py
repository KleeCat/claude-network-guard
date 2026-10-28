"""A7.24 exact source and negative security boundary tests (offline only)."""
import unittest
import a724_atomic_acl_pid_race_audit as gate


class A724AtomicAclPinnedPidGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = gate.SOURCE.read_bytes()
        cls.src = cls.raw.decode("utf-8")

    def test_original_source_pin(self):
        gate.audit(self.raw)

    def test_modified_cpp_rejected(self):
        with self.assertRaisesRegex(ValueError, "SOURCE_SHA256_CHANGED"):
            gate.audit(self.raw + b"invalid")

    def test_five_distinct_cases(self):
        for label in gate.CASES:
            with self.subTest(label=label):
                self.assertEqual(self.src.count("A724_CASE_PASSED " + label), 1)

    def test_create_time_descriptor_not_mutated(self):
        self.assertIn("&security.attributes", self.src)
        self.assertIn("VerifyActualCreatedDacl(server.Get(), own)", self.src)
        self.assertNotIn("SetSecurityInfo(", self.src)

    def test_no_post_create_dacl_mutation_admitted(self):
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_NETWORK_PROCESS_OR_DACL_MUTATION"):
            gate.verify_scope(self.src + "SetSecurityInfo(")

    def test_logon_sid_required_not_merely_user_sid(self):
        self.assertIn("SE_GROUP_LOGON_ID", self.src)
        self.assertIn("FindEnabledLogonSid", self.src)
        self.assertNotIn("TokenUser", self.src)

    def test_owner_rights_read_control_only(self):
        self.assertIn('0x00020000;;;S-1-3-4', self.src)
        self.assertIn("ownerAce->Mask == READ_CONTROL", self.src)
        self.assertIn("info.AceCount == 2", self.src)

    def test_actual_dacl_readback_is_obligatory(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SECURITY_OR_PROVENANCE_MISSING"):
            gate.verify_scope(self.src.replace(
                "VerifyActualCreatedDacl(server.Get(), own)",
                "SkipReadback()", 1))

    def test_client_requests_exact_write_data_and_synchronize(self):
        self.assertIn("kClientDesired = FILE_WRITE_DATA | SYNCHRONIZE", self.src)
        self.assertIn("0x00100082", self.src)
        self.assertIn("A724_CLIENT_ACE_NOT_MINIMAL", self.src)

    def test_expected_process_pinned_before_resume(self):
        self.assertIn("CREATE_SUSPENDED | CREATE_NO_WINDOW", self.src)
        self.assertIn("AssignProcessToJobObject(job.Get(), process.Get())", self.src)
        self.assertIn("VerifyExactChild(job.expected, job, logon)", self.src)
        self.assertIn("job.Resume(job.expected)", self.src)

    def test_actual_client_pid_from_kernel(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SECURITY_OR_PROVENANCE_MISSING"):
            gate.verify_scope(self.src.replace(
                "GetNamedPipeClientProcessId(pipe, &pid)",
                "GetClientPidFromPayload()", 1))

    def test_wrong_child_identical_security_environment(self):
        self.assertIn("VerifyExactChild(job.expected, job, logon)", self.src)
        self.assertIn("VerifyExactChild(job.wrong, job, logon)", self.src)
        self.assertIn("actual == wrongPid && actual != expectedPid", self.src)

    def test_no_application_read_on_wrong_client(self):
        gate.verify_scope(self.src)
        with self.assertRaisesRegex(ValueError, "ROGUE_BRANCH_CAN_READ_APPLICATION_DATA"):
            text = self.src.replace(
                '    // FAIL CLOSED: we NEVER call ReadApplicationAfterPidGate on this path.',
                '    // FAIL CLOSED: ReadApplicationAfterPidGate(pipe.server.Get());', 1)
            gate.verify_scope(text)

    def test_wrong_child_never_resumes_expected(self):
        with self.assertRaisesRegex(ValueError, "SUSPENDED_EXPECTED_CLIENT_ACTIVATED"):
            start = self.src.index("void CaseWrongSameLogonClientFirst(")
            source = (self.src[:start] +
                      self.src[start:].replace(
                          "job.Resume(job.wrong);",
                          "job.Resume(job.expected); job.Resume(job.wrong);", 1))
            gate.verify_scope(source)

    def test_job_contains_only_our_exact_children(self):
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", self.src)
        self.assertIn("WaitForSingleObject(job.expected.process.Get(), 0) == WAIT_TIMEOUT", self.src)
        self.assertIn("A724_BOTH_EXACT_CHILDREN_EXIT_CONFIRMED", self.src)

    def test_forbid_external_process_creation_sites(self):
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_API_SITE_OR_CASE_COUNT"):
            gate.verify_scope(self.src + "CreateProcessW(")

    def test_forbid_wfp_and_network_apis(self):
        for symbol in ("Fwpm", "WSAStartup(", "WinHttp", "CreateRemoteThread("):
            with self.subTest(symbol=symbol):
                with self.assertRaisesRegex(ValueError, "UNREVIEWED_NETWORK_PROCESS_OR_DACL_MUTATION"):
                    gate.verify_scope(self.src + "\n" + symbol)

    def test_only_one_owned_termination_fallback(self):
        self.assertEqual(self.src.count("TerminateProcess("), 1)
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_API_SITE_OR_CASE_COUNT"):
            gate.verify_scope(self.src + "\nTerminateProcess(")

    def test_no_unbounded_peek(self):
        self.assertNotIn("PeekNamedPipe(", self.src)
        self.assertIn("CancelIoEx(server, &read)", self.src)

    def test_no_generic_write_client_rights(self):
        self.assertIn("GENERIC_WRITE", self.src)
        self.assertIn("kClientDesired", self.src)
        self.assertIn("A724_BROAD_CLIENT_WAS_GRANTED_ACCESS", self.src)

    def test_not_claim_strong_authentication(self):
        self.assertIn("A724_SAME_LOGON_CLIENT_CAN_STILL_CONNECT_NOT_AUTHENTICATED", self.src)
        self.assertIn("A724_PID_CHECK_IS_NOT_CRYPTOGRAPHIC_AUTHENTICATION", self.src)

    def test_five_expected_runtime_markers(self):
        self.assertIn("A724_APPLICATION_READ_ATTEMPTS_TOTAL=1", self.src)
        self.assertIn("A724_FIVE_WFP_FREE_WINDOWS_SCENARIOS_PASSED=5", self.src)


if __name__ == "__main__":
    unittest.main()

"""A7.26 offline hash and security-fail-closed scope regression tests."""
import unittest
import a726_duplicated_handle_pid_audit as gate

class A726DuplicatedPipeHandleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = gate.SOURCE.read_bytes()
        cls.src = cls.raw.decode("utf-8")

    def test_source_sha_pin(self):
        gate.audit(self.raw)

    def test_source_byte_mutation_rejected(self):
        with self.assertRaisesRegex(ValueError, "SOURCE_SHA256_CHANGED"):
            gate.audit(self.raw + b"mutation")

    def test_six_distinct_win32_scenarios(self):
        for case in gate.CASES:
            with self.subTest(case=case):
                self.assertEqual(self.src.count("A726_CASE_PASSED " + case), 1)

    def test_create_time_target_and_duplex_control_dacls(self):
        self.assertIn('L"0x00100083" : L"0x00100082"', self.src)
        self.assertIn("CheckActualPipeAcl(server.Get(), logon, descriptor.actualMask)", self.src)
        self.assertIn("&descriptor.attributes", self.src)

    def test_postcreate_dacl_update_is_forbidden(self):
        for forbidden in ("SetSecurityInfo(", "SetNamedSecurityInfo("):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(ValueError, "WFP_EXTERNAL_PROCESS_OR_ACL_MUTATION_SITE"):
                    gate.verify_scope(self.src + "\n" + forbidden)

    def test_owner_rights_and_enabled_logon_sid(self):
        self.assertIn("SE_GROUP_LOGON_ID", self.src)
        self.assertIn('0x00020000;;;S-1-3-4', self.src)
        self.assertIn("second->Mask == READ_CONTROL", self.src)
        self.assertNotIn("TokenUser", self.src)

    def test_128_bit_random_local_only_names(self):
        self.assertIn("BCryptGenRandom(nullptr, bytes.data()", self.src)
        self.assertIn("value.size() != prefix.size() + 32", self.src)
        self.assertIn("A726_ONLY_DISPOSABLE_CHILD_PIPE_ARGUMENTS", self.src)

    def test_only_self_executable_can_run(self):
        self.assertIn("OwnExecutable()", self.src)
        self.assertIn("A726_ONLY_RENAMED_DISPOSABLE_SELF_EXE", self.src)
        self.assertEqual(self.src.count("CreateProcessW("), 1)

    def test_suspended_before_job_assignment_and_resume(self):
        self.assertIn("CREATE_SUSPENDED | CREATE_NO_WINDOW", self.src)
        self.assertIn("AssignProcessToJobObject(job.Get(), p.Get())", self.src)
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", self.src)
        self.assertIn("QueryFullProcessImageNameW(child.process.Get()", self.src)

    def test_only_exact_owned_suspended_child_termination_fallback(self):
        self.assertEqual(self.src.count("TerminateProcess("), 1)
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_API_SITE_OR_SCENARIO_COUNT"):
            gate.verify_scope(self.src + "TerminateProcess(")

    def test_no_untrusted_pid_open_process(self):
        for forbidden in ("OpenProcess(", "CreateRemoteThread(", "taskkill"):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(ValueError, "WFP_EXTERNAL_PROCESS_OR_ACL_MUTATION_SITE"):
                    gate.verify_scope(self.src + forbidden)

    def test_duplicate_handle_site_only_one(self):
        self.assertEqual(self.src.count("DuplicateHandle("), 1)
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_API_SITE_OR_SCENARIO_COUNT"):
            gate.verify_scope(self.src + "\nDuplicateHandle(")

    def test_duplicate_source_and_target_exact_process_handles(self):
        self.assertIn("DuplicateHandle(job.expected.process.Get(),", self.src)
        self.assertIn("job.wrong.process.Get(), &remoteRaw, 0, FALSE", self.src)

    def test_duplicate_noninheritable_same_access(self):
        self.assertIn("DUPLICATE_SAME_ACCESS", self.src)
        self.assertIn("GetHandleInformation(duplicate.Get(), &flags)", self.src)
        self.assertIn("(flags & HANDLE_FLAG_INHERIT) == 0", self.src)

    def test_original_opener_does_not_write_payload(self):
        opener = gate.block(self.src, "int ChildOriginalOpener(", "int ChildDuplicateWriter(")
        self.assertNotIn("ExactTransfer(targetHandle.Get()", opener)
        self.assertIn("A726_SOURCE_HANDLE_CANNOT_BE_NULL", opener)

    def test_writer_does_not_open_target_by_name(self):
        writer = gate.block(self.src, "int ChildDuplicateWriter(", "void ParentOnly()")
        self.assertNotIn("OpenSelfPipe(target,", writer)
        self.assertNotIn("CreateFileW(", writer)
        self.assertIn("ExactTransfer(duplicate.Get(), content.data()", writer)

    def test_writer_direct_open_injection_rejected(self):
        writerStart = self.src.index("int ChildDuplicateWriter(")
        old = "Handle controlHandle = OpenSelfPipe(control, kControlClientDesired);"
        bad = (self.src[:writerStart] +
               self.src[writerStart:].replace(
                   old, "Handle bad = OpenSelfPipe(target, kTargetClientDesired);\n    " + old, 1))
        with self.assertRaisesRegex(ValueError, "DUPLICATE_WRITER_MUST_NOT_OPEN_TARGET_BY_NAME"):
            gate.verify_scope(bad)

    def test_opener_exit_before_writer_is_resumed(self):
        self.assertIn("A726_OPENER_NATURAL_EXIT_ZERO_BEFORE_WRITER_RESUMED", self.src)
        self.assertIn("ConfirmNaturalZero(job.expected, \"A726_ORIGINAL_OPENER_NOT_NATURAL_ZERO\")", self.src)

    def test_target_pid_is_original_opener_not_writer(self):
        self.assertIn("ConnectedPid(target.server.Get()) == job.expected.Id()", self.src)
        self.assertIn("ConnectedPid(target.server.Get()) != job.wrong.Id()", self.src)

    def test_duplicate_order_is_security_critical(self):
        bad = self.src.replace(
            "job.Resume(job.wrong);\n    CheckRealControlPeer(writerControl, job.wrong);",
            "job.Resume(job.wrong);\n    ApplicationReadAfterGate(target.server.Get());\n"
            "    CheckRealControlPeer(writerControl, job.wrong);", 1)
        with self.assertRaisesRegex(ValueError, "SELF_HANDLE_DUPLICATION_PID_ORDER_BROKEN"):
            gate.verify_scope(bad)

    def test_wrong_direct_client_rejected_before_read(self):
        wrong = gate.block(self.src, "void CaseWrongDirectRejected(", "void CaseHandleDuplicatedIntoDifferentWriter(")
        self.assertNotIn("ApplicationReadAfterGate(", wrong)
        self.assertIn("A726_WRONG_CLIENT_TRIGGERED_APPLICATION_READ", wrong)

    def test_wrong_direct_read_injection_rejected(self):
        bad = self.src.replace(
            "Must(gAppReadCount == 1, \"A726_WRONG_CLIENT_TRIGGERED_APPLICATION_READ\");",
            "ApplicationReadAfterGate(target.server.Get());\n"
            "    Must(gAppReadCount == 1, \"A726_WRONG_CLIENT_TRIGGERED_APPLICATION_READ\");", 1)
        with self.assertRaisesRegex(ValueError, "WRONG_DIRECT_CLIENT_DID_NOT_FAIL_CLOSED"):
            gate.verify_scope(bad)

    def test_natural_exit_zero_required_for_both_children(self):
        self.assertIn("ConfirmNaturalZero(job.expected,", self.src)
        self.assertIn("ConfirmNaturalZero(job.wrong,", self.src)
        self.assertIn("GetExitCodeProcess(child.process.Get(), &exitCode)", self.src)
        self.assertIn("exitCode == 0", self.src)

    def test_no_phantom_application_reads(self):
        self.assertIn("A726_APPLICATION_READ_ENTRIES_TOTAL=2", self.src)
        self.assertIn("gAppReadCount == 2", self.src)

    def test_cancel_overlapped_has_settlement_fail_closed(self):
        self.assertIn("CancelIoEx(h, ov)", self.src)
        self.assertIn("A726_PENDING_IO_CANNOT_BE_SETTLED_FAIL_CLOSED", self.src)
        self.assertIn("GetOverlappedResult(h, ov, &ignored", self.src)

    def test_no_wfp_network_execution_sites(self):
        for forbidden in ("Fwpm", "WSAStartup(", "WinHttp", "PeekNamedPipe("):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(ValueError, "WFP_EXTERNAL_PROCESS_OR_ACL_MUTATION_SITE"):
                    gate.verify_scope(self.src + forbidden)

    def test_no_claim_of_cryptographic_client_auth(self):
        self.assertIn("A726_PID_CANNOT_PROVE_WHICH_PROCESS_WROTE_DUPLICATED_HANDLE", self.src)
        self.assertIn("A726_NOT_PROOF_OF_INJECTION_OR_STRONG_AUTH_BYPASS", self.src)
        self.assertIn("A726_PRODUCTION_AUTHORIZED=False", self.src)

if __name__ == "__main__":
    unittest.main()

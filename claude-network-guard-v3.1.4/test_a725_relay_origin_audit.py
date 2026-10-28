"""A7.25 offline negative audit tests; Win32 behavior checked separately."""
import unittest
import a725_relay_origin_audit as gate

class A725OriginalSenderRelayAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = gate.SOURCE.read_bytes()
        cls.src = cls.raw.decode("utf-8")

    def test_exact_pinned_source(self):
        gate.audit(self.raw)

    def test_mutated_source_rejected(self):
        with self.assertRaisesRegex(ValueError, "CXX_SHA256_CHANGED"):
            gate.audit(self.raw + b"x")

    def test_six_unique_scenario_markers(self):
        for name in gate.CASES:
            with self.subTest(name=name):
                self.assertEqual(self.src.count("A725_CASE_PASSED " + name), 1)

    def test_create_time_security_descriptor(self):
        self.assertIn("&security.attributes", self.src)
        self.assertIn("VerifyActualCreatedDacl(server.Get(), own)", self.src)

    def test_post_creation_acl_mutation_denied(self):
        for bad in ("SetSecurityInfo(", "SetNamedSecurityInfo("):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "UNREVIEWED_NETWORK_PROCESS_DACL_OR_HANDLE_SITE"):
                    gate.verify_scope(self.src + bad)

    def test_owner_rights_and_session_sid(self):
        self.assertIn('0x00100082', self.src)
        self.assertIn('0x00020000;;;S-1-3-4', self.src)
        self.assertIn('SE_GROUP_LOGON_ID', self.src)
        self.assertNotIn("TokenUser", self.src)

    def test_local_nonce_name_with_exact_prefix(self):
        self.assertIn("BCryptGenRandom(nullptr, nonce.data()", self.src)
        self.assertIn('name.size() != prefix.size() + 32', self.src)
        self.assertIn("ExactDisposablePipeName", self.src)

    def test_no_unknown_exe_creation(self):
        self.assertEqual(self.src.count("CreateProcessW("), 1)
        self.assertIn("OwnExe()", self.src)
        self.assertIn("CREATE_SUSPENDED | CREATE_NO_WINDOW", self.src)

    def test_job_membership_and_exact_handle_validation(self):
        self.assertIn("IsProcessInJob(child.process.Get(), job.job.Get()", self.src)
        self.assertIn("QueryFullProcessImageNameW(child.process.Get()", self.src)
        self.assertIn("OpenProcessToken(child.process.Get(), TOKEN_QUERY", self.src)

    def test_same_logon_rogue_direct_gate_preserved(self):
        gate.verify_scope(self.src)
        self.assertIn("A725_WRONG_CLIENT_REJECTED_WITHOUT_APPLICATION_READ", self.src)

    def test_direct_wrong_client_read_insertion_rejected(self):
        bad = self.src.replace(
            "const bool refusedBeforeRead = (actual != expectedPid);",
            "const bool refusedBeforeRead = (actual != expectedPid); "
            "ReadApplicationAfterPidGate(pipe.server.Get());", 1)
        with self.assertRaisesRegex(ValueError, "WRONG_DIRECT_CLIENT_APPLICATION_READ_PATH"):
            gate.verify_scope(bad)

    def test_direct_expected_child_remains_suspended(self):
        bad = self.src.replace(
            "job.Resume(job.wrong);\n    AwaitConnect(pipe.server.Get());",
            "job.Resume(job.expected); job.Resume(job.wrong);\n"
            "    AwaitConnect(pipe.server.Get());", 1)
        with self.assertRaisesRegex(ValueError, "DIRECT_WRONG_CLIENT_FAIL_CLOSED_CHANGED"):
            gate.verify_scope(bad)

    def test_real_rogue_origin_is_separate_child(self):
        self.assertIn('job.Spawn(job.wrong, relayName, L"--a725-rogue-origin")', self.src)
        self.assertIn("expectedPid != originPid && expectedPid != 0 && originPid != 0", self.src)

    def test_expected_pid_gate_passes_for_forwarded_origin(self):
        self.assertIn("visiblePid == expectedPid && visiblePid != originPid", self.src)
        self.assertIn("A725_DIRECT_CONNECTED_PID_WAS_EXPECTED_NOT_ROGUE", self.src)

    def test_pid_gate_cannot_observe_original_sender(self):
        self.assertIn("A725_ROGUE_ORIGIN_CONTENT_ACCEPTED_AFTER_LEGITIMATE_PID_GATE", self.src)
        self.assertIn("A725_ORIGIN_RELAY_DEMONSTRATES_PID_GATE_LIMIT", self.src)

    def test_relay_order_cannot_receive_before_pid_gate(self):
        bad = self.src.replace(
            "const ULONG visiblePid = ConnectedPid(protectedPipe.server.Get());",
            "ReadApplicationAfterPidGate(protectedPipe.server.Get());\n"
            "    const ULONG visiblePid = ConnectedPid(protectedPipe.server.Get());", 1)
        with self.assertRaisesRegex(ValueError, "RELAY_PID_GATE_OR_EXIT_ORDER_BROKEN"):
            gate.verify_scope(bad)

    def test_origin_payload_is_not_hardcoded_by_relay(self):
        relay = gate._block(self.src, "int ChildExpectedRelay(", "int ChildConnect(")
        self.assertNotIn("CNG-A725-ROGUE-ORIGIN", relay)
        self.assertIn("WriteFile(outbound.Get(), fromOrigin.data()", relay)

    def test_relay_cannot_forge_origin_literal(self):
        marker = "    OwnLogon own;\n    SecuredPipe relay(own, relayName);"
        bad = self.src.replace(marker,
            '    const char* forged = "CNG-A725-ROGUE-ORIGIN";\n'+marker, 1)
        with self.assertRaisesRegex(ValueError, "RELAY_CLIENT_CANNOT_MANUFACTURE_SOURCE_PAYLOAD"):
            gate.verify_scope(bad)

    def test_both_origin_and_relay_exit_zero(self):
        self.assertIn("rogueExit == 0", self.src)
        self.assertIn("relayExit == 0", self.src)
        self.assertIn("A725_BOTH_RELAY_PARTICIPANTS_EXIT_INDEPENDENTLY_CONFIRMED", self.src)

    def test_origin_exit_check_mandatory(self):
        bad = self.src.replace("rogueExit == 0", "rogueExit == 1", 1)
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_OR_EVIDENCE_MISSING"):
            gate.verify_scope(bad)

    def test_exact_two_application_read_entries(self):
        self.assertIn("gApplicationReadEntries == 2", self.src)
        self.assertIn("A725_APPLICATION_READ_ATTEMPTS_TOTAL=2", self.src)

    def test_bounded_local_wait_and_cancel_ack(self):
        self.assertIn("kRelayOpenDeadlineMs = 4000", self.src)
        self.assertIn("CancelIoEx(server, &pending)", self.src)
        self.assertIn("CancelIoEx(server, &read)", self.src)
        self.assertIn("GetOverlappedResult(server, &read", self.src)

    def test_relay_input_pipe_created_narrow_from_first_call(self):
        self.assertIn("SecuredPipe relay(own, relayName)", self.src)
        self.assertIn("VerifyActualCreatedDacl(server.Get(), own)", self.src)

    def test_no_wfp_or_external_process(self):
        for bad in ("Fwpm", "WSAStartup(", "WinHttp", "CreateRemoteThread(",
                    "OpenProcess(", "DuplicateHandle("):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "UNREVIEWED_NETWORK_PROCESS_DACL_OR_HANDLE_SITE"):
                    gate.verify_scope(self.src + bad)

    def test_pid_not_cryptographic_identity(self):
        self.assertIn("A725_PID_CHECK_IS_NOT_CRYPTOGRAPHIC_AUTHENTICATION", self.src)
        self.assertIn("A725_SAME_LOGON_CLIENT_CAN_STILL_CONNECT_NOT_AUTHENTICATED", self.src)

    def test_only_self_termination_fallback(self):
        self.assertEqual(self.src.count("TerminateProcess("), 1)
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_API_SITE_OR_CASE_COUNT"):
            gate.verify_scope(self.src + "TerminateProcess(")

    def test_reading_through_one_overlapped_site(self):
        self.assertEqual(self.src.count("ReadFile("), 1)
        self.assertEqual(self.src.count("ReadLocalMessageWithDeadline("), 3)

if __name__ == "__main__":
    unittest.main()

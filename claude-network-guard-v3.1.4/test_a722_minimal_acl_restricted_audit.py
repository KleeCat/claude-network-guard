"""Offline source and negative boundary tests; actual Win32 behavior in Actions."""
import unittest
import a722_minimal_acl_restricted_audit as gate


class MinimalRightsRestrictedTokenAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = gate.SOURCE.read_bytes()
        cls.src = cls.raw.decode("utf-8")

    def test_original_sha_pin(self):
        gate.audit(self.raw)

    def test_pin_mutation_fails(self):
        with self.assertRaisesRegex(ValueError, "SOURCE_SHA256_CHANGED"):
            gate.audit(self.raw + b"x")

    def test_six_case_labels_unique(self):
        for label in gate.CASES:
            with self.subTest(label=label):
                self.assertEqual(self.src.count("A722_CASE_PASSED " + label), 1)

    def test_precise_narrow_mask_and_requested_client_rights(self):
        self.assertIn("kClientDesired = FILE_WRITE_DATA | SYNCHRONIZE;", self.src)
        self.assertIn("kClientMinimal = kClientDesired | FILE_READ_ATTRIBUTES;", self.src)
        self.assertIn("0x00100082", self.src)
        self.assertIn("D:P(A;;0x00100082;;;", self.src)
        self.assertIn("A722_READ_ATTRIBUTES_REQUIRED_BY_WINDOWS_CLIENT_OPEN_TEST", self.src)

    def test_client_asks_for_no_more_than_write_and_synchronize(self):
        self.assertIn("CreateFileW(pipe.name.c_str(), kClientDesired", self.src)
        self.assertIn("OpenCode(pipe.name.c_str(), kClientDesired", self.src)

    def test_file_create_instance_is_omitted(self):
        self.assertIn("kClientMinimal & FILE_CREATE_PIPE_INSTANCE", self.src)
        self.assertIn("A722_SECOND_SERVER_CREATE_RIGHTS_DENIED", self.src)

    def test_generic_write_is_negative(self):
        self.assertIn("GENERIC_WRITE, opened", self.src)
        self.assertIn("A722_GENERIC_WRITE_ACCESS_DENIED", self.src)

    def test_write_attributes_is_negative(self):
        self.assertIn("FILE_WRITE_ATTRIBUTES, opened", self.src)
        self.assertIn("A722_WRITE_ATTRIBUTES_ACCESS_DENIED", self.src)

    def test_server_only_write_dac_required_for_test_update(self):
        self.assertIn("kPipeOpen = PIPE_ACCESS_INBOUND | WRITE_DAC |", self.src)
        self.assertIn("A722_SETSECURITYINFO_WIN32=", self.src)
        with self.assertRaisesRegex(ValueError, "REQUIRED_EXACT_SECURITY_SCOPE_MISSING"):
            gate.verify_scope(self.src.replace(
                "kPipeOpen = PIPE_ACCESS_INBOUND | WRITE_DAC |",
                "kPipeOpen = PIPE_ACCESS_INBOUND |", 1))

    def test_dacl_update_and_actual_readback(self):
        self.assertIn("SetSecurityInfo(server.Get(), SE_FILE_OBJECT", self.src)
        self.assertIn("GetSecurityInfo(pipe, SE_FILE_OBJECT", self.src)
        self.assertIn("ace->Mask == expected", self.src)

    def test_dacl_update_removal_denied(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_EXACT_SECURITY_SCOPE_MISSING"):
            gate.verify_scope(self.src.replace(
                "SetSecurityInfo(server.Get(), SE_FILE_OBJECT", "SkippedSetAcl(", 1))

    def test_ace_mask_check_removal_denied(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_EXACT_SECURITY_SCOPE_MISSING"):
            gate.verify_scope(self.src.replace("ace->Mask == expected", "true", 1))

    def test_restricted_user_sid_deny_only_check(self):
        self.assertIn("DISABLE_MAX_PRIVILEGE, 1, &disabled", self.src)
        self.assertIn("A722_RESTRICTED_TOKEN_USER_DENY_ONLY_ACCESS_DENIED", self.src)

    def test_restricted_impersonation_missing_denied(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_EXACT_SECURITY_SCOPE_MISSING"):
            gate.verify_scope(self.src.replace("ImpersonateLoggedOnUser(", "NeverImpersonate(", 1))

    def test_revert_to_self_required(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_EXACT_SECURITY_SCOPE_MISSING"):
            gate.verify_scope(self.src.replace("RevertToSelf()", "NeverRevert()", 1))

    def test_no_process_execution_or_wfp(self):
        for forbidden in ("CreateProcessW(", "Fwpm", "WSAStartup(", "WinHttp", "CreateRemoteThread("):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_NETWORK_OR_PROCESS_SITE"):
                    gate.verify_scope(self.src + "\n" + forbidden)

    def test_no_anonymous_pipe_or_sync_peek(self):
        self.assertNotIn("CreatePipe(", self.src)
        self.assertNotIn("PeekNamedPipe(", self.src)

    def test_unique_pipe_creation_count(self):
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_PIPE_INSTANCE_CREATION"):
            gate.verify_scope(self.src + "\nCreateNamedPipeW(")

    def test_single_restricted_token_site(self):
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_RESTRICTED_TOKEN_SITE"):
            gate.verify_scope(self.src + "\nCreateRestrictedToken(")

    def test_temporary_acl_matrix_removed_after_mechanism_identified(self):
        self.assertNotIn("DiagnoseMissingClientOpenRights", self.src)
        self.assertNotIn("UNSAFE_FILE_CREATE_PIPE_INSTANCE", self.src)
        self.assertIn("A722_MINIMAL_CLIENT_OPEN_WIN32=", self.src)

    def test_minimal_client_can_read_back_payload(self):
        self.assertIn("A722_FILE_WRITE_DATA_READ_ATTRIBUTES_SYNCHRONIZE_WRITE_READ_CONFIRMED", self.src)
        self.assertIn("GetOverlappedResult(pipe.server.Get(), &ov", self.src)

    def test_security_limit_is_not_overclaimed(self):
        self.assertIn("A722_SETSECURITYINFO_POST_CREATE_WINDOW_NOT_PRODUCTION_SAFE", self.src)
        self.assertIn("A722_OWNER_IMPLICIT_RIGHTS_AND_SAME_USER_RISK_REMAIN", self.src)
        self.assertIn("A722_RESTRICTED_TOKEN_IS_NOT_DIFFERENT_OS_USER_TEST", self.src)

    def test_source_has_no_external_child_arguments(self):
        self.assertIn("argc == 1 && argv != nullptr", self.src)
        self.assertNotIn("CREATE_SUSPENDED", self.src)


if __name__ == "__main__":
    unittest.main()

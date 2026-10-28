"""A7.23 non-executable source and scope regression tests."""
import unittest
import a723_create_time_security_audit as gate


class CreateTimePipeSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = gate.SOURCE.read_bytes()
        cls.text = cls.raw.decode("utf-8")

    def test_exact_source_pin(self):
        gate.audit(self.raw)

    def test_mutated_source_rejected(self):
        with self.assertRaisesRegex(ValueError, "SOURCE_SHA256_CHANGED"):
            gate.audit(self.raw + b"x")

    def test_exact_eight_test_cases(self):
        for label in gate.CASES:
            with self.subTest(label=label):
                self.assertEqual(self.text.count("A723_CASE_PASSED " + label), 1)

    def test_first_create_receives_full_security_attributes(self):
        self.assertIn("&descriptor.attributes", self.text)
        self.assertIn("VerifyActualDacl(server.Get(), current, hasOwnerRights)", self.text)
        self.assertIn("attributes.bInheritHandle = FALSE", self.text)

    def test_no_post_create_dacl_mutation(self):
        for forbidden in ("SetSecurityInfo(", "SetNamedSecurityInfo("):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.text)
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_PROCESS_NETWORK_OR_ACL_MUTATION"):
                    gate.verify_scope(self.text + forbidden)

    def test_logon_group_used_instead_of_user_sid(self):
        self.assertIn("SE_GROUP_LOGON_ID", self.text)
        self.assertIn("SE_GROUP_ENABLED", self.text)
        self.assertIn("current.logonSid", self.text)
        self.assertNotIn("TokenUser", self.text)

    def test_owner_rights_allow_read_control_only(self):
        self.assertIn("0x00020000;;;S-1-3-4", self.text)
        self.assertIn("second->Mask == kOwnerReadControl", self.text)
        self.assertIn("A723_OWNER_RIGHTS_DID_NOT_REMOVE_WRITE_DAC", self.text)

    def test_owner_default_control_pipe_stays_independent(self):
        self.assertIn("LocalPipe withoutOwnerRights(identity, false)", self.text)
        self.assertIn("LocalPipe secure(current, true)", self.text)
        self.assertIn("A723_OWNER_CONTROL_WIN32=", self.text)

    def test_no_pipe_create_instance_bit_in_client_ace(self):
        self.assertIn("0x00100082", self.text)
        self.assertIn("kDaclClient & FILE_CREATE_PIPE_INSTANCE", self.text)
        self.assertNotIn("GENERIC_ALL", self.text)

    def test_no_anyone_or_anonymous_ace(self):
        self.assertNotIn(";;;WD)", self.text)
        self.assertNotIn(";;;AN)", self.text)
        self.assertNotIn(";;;AU)", self.text)

    def test_session_group_token_must_be_enabled(self):
        self.assertIn("(group.Attributes & SE_GROUP_ENABLED) != 0", self.text)
        self.assertIn("count == 1 && logonSid", self.text)

    def test_restricted_logon_token_must_be_deny_only(self):
        self.assertIn("SE_GROUP_USE_FOR_DENY_ONLY", self.text)
        self.assertIn("A723_LOGON_SID_NOT_ACTUALLY_DENY_ONLY", self.text)

    def test_revert_to_self_required(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_CREATE_TIME_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace("RevertToSelf()", "NoRevert()", 1))

    def test_owner_readback_cannot_be_removed(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_CREATE_TIME_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace(
                "EqualSid(owner, current.ownerSid)", "true", 1))

    def test_client_exact_data_write_only(self):
        self.assertIn("kClientRequested = FILE_WRITE_DATA | SYNCHRONIZE", self.text)
        self.assertIn("NARROW_CLIENT_WRITES_AFTER_ATOMIC_DACL", self.text)

    def test_no_external_process_and_wfp(self):
        for forbidden in ("CreateProcessW(", "OpenProcess(", "Fwpm", "WSAStartup(",
                          "WinHttp", "CreateRemoteThread(", "TerminateProcess("):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_PROCESS_NETWORK_OR_ACL_MUTATION"):
                    gate.verify_scope(self.text + "\n" + forbidden)

    def test_only_two_pipe_creation_sites(self):
        with self.assertRaisesRegex(ValueError, "EXTRA_PIPE_CREATION_SITE"):
            gate.verify_scope(self.text + "\nCreateNamedPipeW(")

    def test_only_two_client_open_sites(self):
        with self.assertRaisesRegex(ValueError, "EXTRA_CLIENT_OPEN_SITE"):
            gate.verify_scope(self.text + "\nCreateFileW(")

    def test_remote_clients_rejected(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_CREATE_TIME_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace("PIPE_REJECT_REMOTE_CLIENTS", "0", 1))

    def test_unique_secure_pipe_name(self):
        self.assertIn("BCryptGenRandom(nullptr, bytes.data()", self.text)
        self.assertIn("CNG-A723-", self.text)

    def test_source_cannot_claim_authentication(self):
        self.assertIn("A723_LOGON_SID_IS_NOT_UNIQUE_PROCESS_AUTHENTICATION", self.text)
        self.assertIn("A723_OWNER_RIGHTS_IS_NOT_CROSS_USER_OR_INJECTION_PROOF", self.text)
        self.assertIn("A723_PRODUCTION_AUTHORIZED=False", self.text)


if __name__ == "__main__":
    unittest.main()

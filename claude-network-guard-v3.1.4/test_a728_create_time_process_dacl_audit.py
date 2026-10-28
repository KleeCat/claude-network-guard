"""A7.28 fail-closed offline security provenance and negative tests."""
import unittest
import a728_create_time_process_dacl_audit as gate

class A728ProcessDaclTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = gate.SOURCE.read_bytes()
        cls.source = cls.raw.decode("utf-8")

    def test_exact_cpp_pin(self):
        gate.audit(self.raw)

    def test_source_changed_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "PINNED_SOURCE_SHA256_CHANGED"):
            gate.audit(self.raw + b"x")

    def test_nine_unique_cases(self):
        for case in gate.CASES:
            with self.subTest(case=case):
                self.assertEqual(self.source.count("A728_CASE_PASSED "+case), 1)

    def test_create_time_explicit_security_attributes(self):
        self.assertIn("processDacl, nullptr, FALSE,", self.source)
        self.assertIn("OwnSuspendedChild hardened(&hardenedAttrs.attrs)", self.source)

    def test_absent_security_attributes_rejected(self):
        bad = self.source.replace("processDacl, nullptr, FALSE,",
                                  "nullptr, nullptr, FALSE,", 1)
        with self.assertRaisesRegex(ValueError, "REQUIRED_CREATE_TIME_OR_OWNED_CHILD"):
            gate.verify_scope(bad)

    def test_owner_rights_exact_mask(self):
        self.assertIn('0x00020000;;;S-1-3-4', self.source)
        self.assertIn("ownerAce->Mask == READ_CONTROL", self.source)

    def test_owner_rights_removed_rejected(self):
        bad = self.source.replace('0x00020000;;;S-1-3-4',
                                  '0x001f0000;;;S-1-3-4', 1)
        with self.assertRaisesRegex(ValueError, "REQUIRED_CREATE_TIME_OR_OWNED_CHILD"):
            gate.verify_scope(bad)

    def test_protected_exact_two_aces(self):
        self.assertIn("SE_DACL_PROTECTED", self.source)
        self.assertIn("info.AceCount == 2", self.source)

    def test_real_dacl_readback_needed(self):
        bad = self.source.replace("VerifyActualProcessDacl(hardened, own)",
                                  "SkipActualDacl()", 1)
        with self.assertRaisesRegex(ValueError, "OBJECT_ACL_NOT_READ_BEFORE_FRESH_OPEN"):
            gate.verify_scope(bad)

    def test_logon_sid_not_only_token_user(self):
        self.assertIn("SE_GROUP_LOGON_ID", self.source)
        self.assertIn("SE_GROUP_ENABLED", self.source)
        self.assertNotIn("TokenUser", self.source)

    def test_se_debug_enabled_must_fail_closed(self):
        self.assertIn('L"SeDebugPrivilege"', self.source)
        self.assertIn("SE_PRIVILEGE_ENABLED", self.source)
        self.assertIn("A728_RESTRICTED_THREAD_SEDEBUG_MUST_NOT_BE_ENABLED", self.source)

    def test_restricted_own_thread_impersonation_required(self):
        for text in ("CreateRestrictedToken(own.token.Get(), DISABLE_MAX_PRIVILEGE",
                     "DuplicateTokenEx(reduced.Get(),",
                     "ImpersonateLoggedOnUser(impersonation.Get())",
                     "OpenThreadToken(GetCurrentThread(), TOKEN_QUERY,",
                     "RevertToSelf()"):
            with self.subTest(text=text):
                self.assertIn(text, self.source)

    def test_openprocess_must_follow_restricted_impersonation(self):
        bad = self.source.replace("RestrictedSelfThread thread(own);",
                                  "/* token not applied */", 1)
        with self.assertRaisesRegex(ValueError, "FRESH_OPEN_BEFORE_RESTRICTED_IMPERSONATION"):
            gate.verify_scope(bad)

    def test_original_primary_token_unmodified(self):
        self.assertIn("A728_ORIGINAL_RUNNER_SEDEBUG_ENABLED=", self.source)
        self.assertIn("A728_PROCESS_PRIMARY_TOKEN_UNMODIFIED", self.source)
        self.assertIn("A728_ONLY_DISPOSABLE_THREAD_RESTRICTED_IMPERSONATION", self.source)

    def test_no_se_debug_adjustment_allowed(self):
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_HOST_OR_PRIVILEGE"):
            gate.verify_scope(self.source + "AdjustTokenPrivileges(")

    def test_hardened_query_wait_still_allowed(self):
        self.assertIn("OpenProcess(kSecurityRead, FALSE, hardenedPid)", self.source)
        self.assertIn("WaitForSingleObject(narrow.Get(), 0) == WAIT_TIMEOUT", self.source)

    def test_hardened_dup_rejected(self):
        self.assertIn('RequireOpenDenied("A728_HARDENED_OPEN_DUP", PROCESS_DUP_HANDLE, hardenedPid)', self.source)

    def test_hardened_owner_write_dac_rejected(self):
        self.assertIn('RequireOpenDenied("A728_HARDENED_OPEN_WRITE_DAC", WRITE_DAC, hardenedPid)', self.source)

    def test_hardened_terminate_rejected(self):
        self.assertIn('RequireOpenDenied("A728_HARDENED_OPEN_TERMINATE", PROCESS_TERMINATE,', self.source)

    def test_default_process_control_is_separate_child(self):
        self.assertIn("OwnSuspendedChild control(nullptr)", self.source)
        self.assertIn("defaultPid != hardened.pid", self.source)

    def test_default_reopen_required_for_positive(self):
        self.assertIn("controlFresh.Get(), remoteDefault", self.source)
        self.assertIn("A728_DEFAULT_DACL_CONTROL_NOT_GRANTED_DUP", self.source)

    def test_creator_retained_handle_still_privileged(self):
        self.assertIn("DuplicateHandle(hardened.process.Get(), remoteHardened,", self.source)
        self.assertIn("A728_CREATOR_RETAINED_PROCESS_HANDLE_UNEXPECTEDLY_REVOKED", self.source)

    def test_event_same_kernel_object(self):
        self.assertIn("SetEvent(event.Get())", self.source)
        self.assertIn("WaitForSingleObject(fromCreator.Get(), 0) == WAIT_OBJECT_0", self.source)
        self.assertIn("WaitForSingleObject(controlDuplicate.Get(), 0) == WAIT_OBJECT_0", self.source)

    def test_only_two_self_created_suspended_children(self):
        self.assertEqual(self.source.count("CreateProcessW("), 1)
        self.assertIn("CREATE_SUSPENDED | CREATE_NO_WINDOW", self.source)
        self.assertNotIn("ResumeThread(", self.source)

    def test_no_unapproved_create_process_location(self):
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_API_SITE"):
            gate.verify_scope(self.source + "CreateProcessW(")

    def test_no_external_openprocess_location(self):
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_API_SITE"):
            gate.verify_scope(self.source + "OpenProcess(")

    def test_no_dacl_post_creation_changes(self):
        for marker in ("SetSecurityInfo(", "SetNamedSecurityInfo("):
            with self.subTest(marker=marker):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_HOST_OR_PRIVILEGE"):
                    gate.verify_scope(self.source + marker)

    def test_no_wfp_and_network_apis(self):
        for marker in ("Fwpm", "WSAStartup(", "WinHttp", "CreateNamedPipeW(",
                       "CreateRemoteThread("):
            with self.subTest(marker=marker):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_HOST_OR_PRIVILEGE"):
                    gate.verify_scope(self.source + marker)

    def test_job_cleanup_and_exact_exit(self):
        self.assertIn("hardened.cleanupConfirmed && control.cleanupConfirmed", self.source)
        self.assertIn("WaitForSingleObject(process.Get(), kStopWaitMs)", self.source)

    def test_not_production_or_cross_user_auth(self):
        self.assertIn("A728_CREATOR_HANDLE_AND_PRIVILEGED_ADMIN_REMAIN_RISKS", self.source)
        self.assertIn("A728_NOT_CROSS_USER_OR_NAMED_PIPE_AUTHENTICATION", self.source)
        self.assertIn("A728_PRODUCTION_AUTHORIZED=False", self.source)

if __name__ == "__main__":
    unittest.main()

"""Offline A7.29 self-owned Win32 reduced-handle security negative tests."""
import unittest
import a729_creator_handle_quarantine_audit as gate

class A729CapabilityQuarantineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = gate.SOURCE.read_bytes()
        cls.text = cls.source.decode("utf-8")

    def test_exact_source_sha(self):
        gate.audit(self.source)

    def test_byte_mutation_rejected(self):
        with self.assertRaisesRegex(ValueError, "PINNED_CPP_SHA256_CHANGED"):
            gate.audit(self.source + b"x")

    def test_nine_unique_scenarios(self):
        for scenario in gate.CASES:
            with self.subTest(scenario=scenario):
                self.assertEqual(self.text.count("A729_CASE_PASSED "+scenario),1)

    def test_create_time_process_dacl(self):
        self.assertIn('0x00121000',self.text)
        self.assertIn('0x00020000;;;S-1-3-4',self.text)
        self.assertIn("attrs.lpSecurityDescriptor = sdOwner.ptr",self.text)

    def test_no_post_create_acl_mutation(self):
        for bad in ("SetSecurityInfo(","SetNamedSecurityInfo("):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError,"FORBIDDEN_EXTERNAL_OR_PRIVILEGE_SITE"):
                    gate.verify_scope(self.text+bad)

    def test_real_object_readback_before_low_handle(self):
        self.assertIn("CheckActualProcessAcl(child.originalProcess.Get(),own)",self.text)
        self.assertIn("SE_DACL_PROTECTED",self.text)

    def test_original_process_handle_closed(self):
        self.assertIn("Require(child.originalProcess.Close() &&",self.text)
        self.assertIn("!child.originalProcess.Valid()",self.text)

    def test_removal_of_original_close_rejected(self):
        bad=self.text.replace("Require(child.originalProcess.Close() &&",
                              "Require(true &&",1)
        with self.assertRaisesRegex(ValueError,"REQUIRED_SELF_ONLY_PROVENANCE_MISSING"):
            gate.verify_scope(bad)

    def test_exact_low_handle_preserved(self):
        self.assertIn("kLow = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE",self.text)
        self.assertIn("GetProcessId(child.reduced.Get())==child.childPid",self.text)
        self.assertIn("IsProcessInJob(child.reduced.Get(),child.job.Get()",self.text)

    def test_reduced_handle_is_noninheritable(self):
        self.assertIn("(flags & HANDLE_FLAG_INHERIT)==0",self.text)
        self.assertIn("kLow,FALSE,0)",self.text)

    def test_low_duplicate_denial(self):
        self.assertIn("DuplicateHandle(child.reduced.Get(),remote,",self.text)
        self.assertIn("deniedCode==ERROR_ACCESS_DENIED",self.text)

    def test_no_unreviewed_process_creation(self):
        with self.assertRaisesRegex(ValueError,"UNREVIEWED_WIN32_CALL_SITE"):
            gate.verify_scope(self.text+"CreateProcessW(")

    def test_no_unreviewed_open_process(self):
        with self.assertRaisesRegex(ValueError,"UNREVIEWED_WIN32_CALL_SITE"):
            gate.verify_scope(self.text+"OpenProcess(")

    def test_fresh_open_must_follow_full_close(self):
        self.assertIn("OpenProcess(PROCESS_DUP_HANDLE,FALSE,exactPid)",self.text)
        bad=self.text.replace("Require(child.originalProcess.Close() &&",
                              "Require(true &&",1)
        with self.assertRaisesRegex(ValueError,"REQUIRED_SELF_ONLY_PROVENANCE_MISSING"):
            gate.verify_scope(bad)

    def test_restricted_thread_impersonation_required(self):
        for key in ("CreateRestrictedToken(own.token.Get(), DISABLE_MAX_PRIVILEGE",
                    "ImpersonateLoggedOnUser(impersonation.Get())",
                    "OpenThreadToken(GetCurrentThread(), TOKEN_QUERY",
                    "RevertToSelf()"):
            with self.subTest(key=key):
                self.assertIn(key,self.text)

    def test_required_impersonation_before_open(self):
        bad=self.text.replace("ThreadImpersonation impersonate(own)",
                              "/* impersonation removed */",1)
        with self.assertRaisesRegex(ValueError,"REQUIRED_SELF_ONLY_PROVENANCE_MISSING"):
            gate.verify_scope(bad)

    def test_restricted_thread_debug_disabled(self):
        self.assertIn("A729_RESTRICTED_THREAD_SEDEBUG_DISABLED",self.text)
        self.assertIn("A729_RESTRICTED_THREAD_STILL_HAS_SEDEBUG",self.text)

    def test_no_primary_token_privilege_changes(self):
        with self.assertRaisesRegex(ValueError,"FORBIDDEN_EXTERNAL_OR_PRIVILEGE_SITE"):
            gate.verify_scope(self.text+"AdjustTokenPrivileges(")

    def test_restricted_fresh_dup_denied(self):
        self.assertIn("deniedOpen==ERROR_ACCESS_DENIED",self.text)
        self.assertIn("A729_RESTRICTED_FRESH_DUP_OPEN_WIN32=",self.text)

    def test_restricted_fresh_narrow_allowed(self):
        self.assertIn("OpenProcess(kLow,FALSE,exactPid)",self.text)
        self.assertIn("WaitForSingleObject(narrowFresh.Get(),0)==WAIT_TIMEOUT",self.text)

    def test_hardened_owner_write_dac_denied(self):
        self.assertIn("OpenProcess(WRITE_DAC,FALSE,exactPid)",self.text)
        self.assertIn("writeDacError==ERROR_ACCESS_DENIED",self.text)

    def test_private_job_cleanup_and_independent_wait(self):
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",self.text)
        self.assertIn("child.Finish()",self.text)
        self.assertIn("WaitForSingleObject(child.reduced.Get(),0)==WAIT_OBJECT_0",self.text)

    def test_no_network_wfp_external_process(self):
        for bad in ("Fwpm","WSAStartup(","WinHttp","CreateNamedPipeW(",
                    "CreateRemoteThread(","ReadProcessMemory("):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError,"FORBIDDEN_EXTERNAL_OR_PRIVILEGE_SITE"):
                    gate.verify_scope(self.text+bad)

    def test_no_unsupported_authentication_claim(self):
        self.assertIn("A729_DOES_NOT_PROVE_NO_OTHER_PROCESS_HOLDS_COPY",self.text)
        self.assertIn("A729_PRODUCTION_AUTHORIZED=False",self.text)

    def test_only_own_self_executable(self):
        self.assertIn('L"CNG-A729-quarantine.exe"',self.text)
        self.assertIn("CREATE_SUSPENDED | CREATE_NO_WINDOW",self.text)
        self.assertNotIn("ResumeThread(",self.text)

if __name__=="__main__":
    unittest.main()

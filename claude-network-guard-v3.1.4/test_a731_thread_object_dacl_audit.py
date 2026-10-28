"""A7.31 offline source/negative thread DACL security tests."""
import unittest
import a731_thread_object_dacl_audit as gate

class A731ThreadDaclTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = gate.SOURCE.read_bytes()
        cls.text = cls.src.decode("utf-8")
    def test_exact_source(self):
        gate.audit(self.src)
    def test_modified_source_rejected(self):
        with self.assertRaisesRegex(ValueError, "SOURCE_SHA256_CHANGED"):
            gate.audit(self.src+b"x")
    def test_ten_unique_cases(self):
        for item in gate.CASES:
            with self.subTest(item=item):
                self.assertEqual(self.text.count("A731_CASE_PASSED "+item), 1)
    def test_two_self_created_suspended_children(self):
        self.assertIn("CREATE_SUSPENDED | CREATE_NO_WINDOW", self.text)
        self.assertEqual(self.text.count("CreateProcessW("), 1)
        self.assertIn("GetProcessId(process.Get()) == pid", self.text)
    def test_process_attributes_same_control_and_hardened(self):
        self.assertIn("OwnSuspendedChild defaultThread(&processAcl.attrs, nullptr)", self.text)
        self.assertIn("OwnSuspendedChild hardenedThread(&processAcl.attrs, &threadAcl.attrs)", self.text)
    def test_thread_attributes_at_creation_required(self):
        self.assertIn("processDacl, threadDacl, FALSE,", self.text)
        with self.assertRaisesRegex(ValueError, "REQUIRED_THREAD_OR_PROCESS_DACL_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace("processDacl, threadDacl, FALSE,",
                                                 "processDacl, nullptr, FALSE,",1))
    def test_thread_access_mask_not_generic_write(self):
        self.assertIn("0x00120800", self.text)
        self.assertIn("THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | READ_CONTROL", self.text)
    def test_owner_rights_explicit_and_protected(self):
        self.assertIn("0x00020000;;;S-1-3-4", self.text)
        self.assertIn("SE_DACL_PROTECTED", self.text)
        self.assertIn("second->Mask == READ_CONTROL", self.text)
    def test_readback_real_thread_security_before_client(self):
        self.assertIn("GetSecurityInfo(thread, SE_KERNEL_OBJECT,", self.text)
        self.assertIn("VerifyRealThreadDacl(hardenedThread.thread.Get(), own)", self.text)
    def test_readback_removed_is_rejected(self):
        bad=self.text.replace("VerifyRealThreadDacl(hardenedThread.thread.Get(), own)",
                              "NoReadback()",1)
        with self.assertRaisesRegex(ValueError, "REQUIRED_THREAD_OR_PROCESS_DACL_SCOPE_MISSING"):
            gate.verify_scope(bad)
    def test_restricted_token_required_for_open_thread(self):
        self.assertIn("RestrictedSelfThread restricted(own)", self.text)
        self.assertIn("restricted.VerifyActualThreadToken()", self.text)
    def test_hardened_context_denial(self):
        self.assertIn('OpenThreadMustDeny("A731_HARDENED_THREAD_SET_CONTEXT",', self.text)
    def test_hardened_resume_denial(self):
        self.assertIn('OpenThreadMustDeny("A731_HARDENED_THREAD_SUSPEND_RESUME",', self.text)
    def test_hardened_terminate_denial(self):
        self.assertIn('OpenThreadMustDeny("A731_HARDENED_THREAD_TERMINATE",', self.text)
    def test_default_rights_positive_controls(self):
        self.assertIn("OpenThread(THREAD_SET_CONTEXT, FALSE, defaultTid)", self.text)
        self.assertIn("OpenThread(THREAD_SUSPEND_RESUME, FALSE, defaultTid)", self.text)
    def test_retained_creator_thread_rights_are_not_revoked(self):
        self.assertIn("DuplicateHandle(GetCurrentProcess(), hardenedThread.thread.Get(),", self.text)
    def test_thread_context_mutation_forbidden(self):
        for bad in ("SetThreadContext(", "ResumeThread(", "SuspendThread(", "TerminateThread("):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "UNREVIEWED_THREAD_MUTATION_WFP_OR_HOST"):
                    gate.verify_scope(self.text+bad)
    def test_network_and_wfp_forbidden(self):
        for bad in ("Fwpm", "WSAStartup(", "WinHttp", "CreateNamedPipeW("):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "UNREVIEWED_THREAD_MUTATION_WFP_OR_HOST"):
                    gate.verify_scope(self.text+bad)
    def test_process_acl_does_not_substitute_thread_acl(self):
        self.assertIn("A731_PROCESS_DACL_ALONE_NOT_THREAD_DACL", self.text)
    def test_both_jobs_must_confirm_child_exit(self):
        self.assertIn("defaultThread.cleanupConfirmed && hardenedThread.cleanupConfirmed", self.text)
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", self.text)
    def test_not_production_or_strong_authentication(self):
        self.assertIn("A731_NO_CROSS_USER_OR_PRIVILEGED_ATTACK_PROOF", self.text)
        self.assertIn("A731_PRODUCTION_AUTHORIZED=False", self.text)
if __name__ == "__main__":
    unittest.main()

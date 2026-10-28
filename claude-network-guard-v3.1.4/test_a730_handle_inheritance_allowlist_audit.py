"""A7.30 WFP-free handle inheritance and STARTUPINFOEX source controls."""
import unittest
import a730_handle_inheritance_allowlist_audit as gate

class A730HandleInheritanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=gate.SOURCE.read_bytes()
        cls.text=cls.raw.decode("utf-8")

    def test_source_sha256_pin(self):
        gate.audit(self.raw)

    def test_modified_source_not_approved(self):
        with self.assertRaisesRegex(ValueError,"SOURCE_SHA256_CHANGED"):
            gate.audit(self.raw+b"X")

    def test_four_distinct_cases(self):
        for scenario in gate.CASES:
            with self.subTest(case=scenario):
                self.assertEqual(self.text.count("A730_CASE_PASSED "+scenario),1)

    def test_two_anonymous_events(self):
        self.assertEqual(self.text.count("CreateEventW(nullptr, TRUE, TRUE, nullptr)"),2)
        self.assertIn("allowed.Get() != secret.Get()",self.text)

    def test_both_events_initially_inheritable(self):
        self.assertIn("SetHandleInformation(allowed.Get(), HANDLE_FLAG_INHERIT,",self.text)
        self.assertIn("SetHandleInformation(secret.Get(), HANDLE_FLAG_INHERIT,",self.text)

    def test_false_binherit_blocks_both(self):
        self.assertIn("false,false,false,false",self.text)
        self.assertIn("A730_CASE_PASSED INHERIT_FALSE_BLOCKS_BOTH_EVENTS",self.text)

    def test_true_binherit_exposes_both(self):
        self.assertIn("true,false,true,true",self.text)
        self.assertIn("A730_CASE_PASSED INHERIT_TRUE_LEAKS_BOTH_EVENTS",self.text)

    def test_explicit_handle_list_contains_only_allowed(self):
        self.assertIn("PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &allowed,",self.text)
        self.assertIn("true,true,true,false",self.text)

    def test_true_binherit_required_for_list(self):
        self.assertIn("Require(inherit && IsInheritable(allowed)",self.text)
        self.assertIn("EXTENDED_STARTUPINFO_PRESENT",self.text)

    def test_secret_still_inheritable_before_allowlist_case(self):
        self.assertIn('Require(IsInheritable(secret.Get())',self.text)
        self.assertIn("A730_SECRET_MUST_BE_INHERITABLE_FOR_LIST_CONTROL",self.text)

    def test_flag_clear_is_independent_comparison(self):
        self.assertIn("SetHandleInformation(secret.Get(), HANDLE_FLAG_INHERIT, 0)",self.text)
        self.assertIn("true,false,true,false",self.text)

    def test_child_validates_real_handle_table(self):
        self.assertIn("GetHandleInformation(raw, &flags)",self.text)
        self.assertIn("err == ERROR_INVALID_HANDLE",self.text)
        self.assertIn("WaitForSingleObject(raw, 0) == WAIT_OBJECT_0",self.text)

    def test_invalid_child_handles_fail_closed(self):
        self.assertIn("A730_UNLISTED_OR_DISABLED_HANDLE_WAS_USABLE",self.text)
        self.assertIn("A730_EXPECTED_INHERITED_EVENT_NOT_VALID_AND_SIGNALED",self.text)

    def test_self_executable_name_and_role(self):
        self.assertIn('L"CNG-A730-inherit.exe"',self.text)
        self.assertIn('L"--a730-test-own-inherited-events"',self.text)

    def test_only_two_createprocess_callsites(self):
        self.assertEqual(self.text.count("CreateProcessW("),2)
        with self.assertRaisesRegex(ValueError,"EXTRA_OR_MISSING_WIN32_API_SITE"):
            gate.verify_scope(self.text+"\nCreateProcessW(")

    def test_child_suspended_assigned_before_resume(self):
        self.assertIn("CREATE_SUSPENDED | CREATE_NO_WINDOW",self.text)
        self.assertIn("AssignProcessToJobObject(job.Get(), process.Get())",self.text)
        self.assertIn("ResumeThread(thread.Get()) == 1",self.text)

    def test_nonzero_child_exit_rejected(self):
        self.assertIn("GetExitCodeProcess(process.Get(), &exit)",self.text)
        self.assertIn("exit == 0",self.text)
        self.assertIn("A730_CHILD_VALIDATION_NONZERO_EXIT",self.text)

    def test_child_natural_exit_count_exact_four(self):
        self.assertIn("job.naturallyExited == 4",self.text)
        self.assertIn("A730_ALL_FOUR_CHILDREN_NATURAL_EXIT_ZERO_CONFIRMED",self.text)

    def test_private_job_has_kill_on_close(self):
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",self.text)
        self.assertIn("PrivateJob job;",self.text)

    def test_no_external_process_open(self):
        with self.assertRaisesRegex(ValueError,"FORBIDDEN_WFP_HOST_OR_EXTERNAL_API"):
            gate.verify_scope(self.text+"OpenProcess(")

    def test_no_wfp_or_network_calls(self):
        for bad in ("Fwpm","WSAStartup(","WinHttp","CreateNamedPipeW(",
                    "CreateRemoteThread("):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError,"FORBIDDEN_WFP_HOST_OR_EXTERNAL_API"):
                    gate.verify_scope(self.text+bad)

    def test_no_token_or_process_privilege_changes(self):
        with self.assertRaisesRegex(ValueError,"FORBIDDEN_WFP_HOST_OR_EXTERNAL_API"):
            gate.verify_scope(self.text+"AdjustTokenPrivileges(")

    def test_owner_not_claim_strong_authentication(self):
        self.assertIn("A730_DOES_NOT_CERTIFY_UNRELATED_HANDLE_TABLES",self.text)
        self.assertIn("A730_PRODUCTION_AUTHORIZED=False",self.text)

    def test_precise_case_order_pinned(self):
        gate.verify_scope(self.text)

if __name__=="__main__":
    unittest.main()

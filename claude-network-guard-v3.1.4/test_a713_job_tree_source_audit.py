"""No host operations: synthetic C++ scope and Job safety contract tests."""
import unittest
import a713_job_tree_source_audit as a713

class A713JobSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = a713.PATH.read_text(encoding="utf-8")

    def bad(self, source, reason):
        with self.assertRaisesRegex(ValueError, reason):
            a713.validate(source)

    def test_current_code_has_complete_safety_contract(self):
        a713.validate(self.source)

    def test_only_self_exe_can_be_spawned(self):
        self.assertIn("GetModuleFileNameW", self.source)
        self.assertIn("CreateProcessW(exe.c_str()", self.source)

    def test_job_kills_descendants_when_handle_closes(self):
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", self.source)
        self.assertIn("A713_JOB_CLOSE_KILLED_SYNTHETIC_DESCENDANT", self.source)

    def test_assignment_before_resume(self):
        self.assertLess(self.source.index("AssignProcessToJobObject("),
                        self.source.index("ResumeThread("))

    def test_suspended_child_required(self):
        self.bad(self.source.replace("CREATE_SUSPENDED | CREATE_NO_WINDOW",
                                     "CREATE_NO_WINDOW"),
                 "REQUIRED_SCOPE_OR_ORDER_MARKER_MISSING")

    def test_job_assignment_cannot_be_removed(self):
        self.bad(self.source.replace("AssignProcessToJobObject(job.handle, direct.handle)",
                                     "true"),
                 "REQUIRED_SCOPE_OR_ORDER_MARKER_MISSING")

    def test_job_close_required(self):
        self.bad(self.source.replace("job.close();", "/* not closed */"),
                 "REQUIRED_SCOPE_OR_ORDER_MARKER_MISSING")

    def test_job_limit_cannot_be_removed(self):
        self.bad(self.source.replace("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
                                     "JOB_OBJECT_LIMIT_ACTIVE_PROCESS"),
                 "REQUIRED_SCOPE_OR_ORDER_MARKER_MISSING")

    def test_external_process_launcher_denied(self):
        self.bad(self.source + "\nvoid x(){ CreateProcessW(0,0,0,0,0,0,0,0,0,0); }",
                 "UNREVIEWED_PROCESS_CREATION_SITE")

    def test_wfp_writer_denied(self):
        self.bad(self.source + "\n// FwpmFilterAdd0",
                 "FORBIDDEN_WFP_OR_SCOPE_BYPASS")

    def test_job_breakaway_denied(self):
        self.bad(self.source + "\n// CREATE_BREAKAWAY_FROM_JOB",
                 "FORBIDDEN_WFP_OR_SCOPE_BYPASS")

    def test_scope_closure_does_not_kill_unrelated(self):
        self.assertIn("!unrelatedInJob", self.source)
        self.assertIn("A713_UNRELATED_SYNTHETIC_PROCESS_PRESERVED", self.source)

    def test_scope_unrelated_process_proof_required(self):
        self.bad(self.source.replace("A713_UNRELATED_SYNTHETIC_PROCESS_PRESERVED",
                                     "UNPROVEN"),
                 "REQUIRED_SCOPE_OR_ORDER_MARKER_MISSING")

    def test_actual_descendant_job_membership_required(self):
        self.assertIn("IsProcessInJob(descendant.handle, job.handle", self.source)
        self.assertIn("descendantInJob", self.source)

    def test_inherited_writer_is_private_and_reader_is_not_inherited(self):
        self.assertIn("CreatePipe(&rawReader, &rawWriter, &attrs, 0)", self.source)
        self.assertIn("SetHandleInformation(reader.handle, HANDLE_FLAG_INHERIT, 0)",
                      self.source)

    def test_synthetic_child_lifetime_is_capped(self):
        self.assertIn("Sleep(60000)", self.source)
        self.assertIn("WaitForSingleObject(descendant.handle, 5000)", self.source)

    def test_no_user_host_process_names(self):
        for name in ("Claude.exe", "Clash.exe", "wsl.exe"):
            self.assertNotIn(name, self.source)

    def test_moved_assignment_after_resume_is_denied(self):
        assignment = "AssignProcessToJobObject(job.handle, direct.handle)"
        resume = "ResumeThread(thread.handle)"
        mutated = self.source.replace(assignment, "__SWAP_ASSIGNMENT__", 1)
        mutated = mutated.replace(resume, assignment, 1)
        mutated = mutated.replace("__SWAP_ASSIGNMENT__", resume, 1)
        self.bad(mutated, "JOB_ASSIGNMENT_MUST_PRECEDE_PROCESS_RESUME")

if __name__ == "__main__":
    unittest.main()

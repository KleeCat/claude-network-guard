"""A7.14 pure-text regressions; never executes FIX9 or Windows APIs."""
import unittest
import a714_fix9_job_delta_audit as a714


class A714ExactDeltaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = a714.BASE.read_text(encoding="utf-8")
        cls.candidate = a714.NEW.read_text(encoding="utf-8")

    def test_original_fix8_sha256_pinned(self):
        self.assertEqual(a714.sha(a714.BASE.read_bytes()), a714.PINNED_FIX8)

    def test_candidate_strict_delta_passes(self):
        job_bytes, changed_bytes = a714.check(self.original, self.candidate)
        self.assertGreater(job_bytes, 400)
        self.assertGreater(changed_bytes, 500)

    def test_separate_candidate_does_not_overwrite_fix8(self):
        self.assertNotEqual(a714.BASE, a714.NEW)
        self.assertIn("FIX8", self.original)
        self.assertIn("FIX9", self.candidate)

    def test_job_is_unnamed_and_scoped(self):
        self.assertIn("CreateJobObjectW(nullptr, nullptr)", self.candidate)
        self.assertIn("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", self.candidate)

    def test_wfp_dynamic_session_remains_inherited(self):
        self.assertIn("FWPM_SESSION_FLAG_DYNAMIC", self.candidate)
        self.assertIn("RequireNoLiveNetworkAdapters()", self.candidate)

    def test_original_user_confirmation_still_required(self):
        self.assertIn("LAB ONLY - NO CLAUDE", self.candidate)
        self.assertIn("CNG_ACK_LAB_BUILD", self.candidate)

    def test_default_read_only_compile_guard_still_exists(self):
        self.assertIn("APPLY_DISABLED_IN_BUILD", self.candidate)
        self.assertIn("#if !defined(CNG_ENABLE_LAB_APPLY)", self.candidate)

    def test_prior_pinned_probe_is_not_changed(self):
        self.assertIn("RequirePinnedProbeHash(path)", self.candidate)
        self.assertIn("kExpectedProbeSha256", self.candidate)

    def test_job_assignment_precedes_resume(self):
        self.assertLess(
            self.candidate.index("AssignProcessToJobObject(scopedJob.handle"),
            self.candidate.index("ResumeThread(thread.handle)"),
        )

    def test_remove_suspended_create_is_denied(self):
        mutated = self.candidate.replace(
            "CREATE_SUSPENDED | CREATE_NO_WINDOW", "CREATE_NO_WINDOW", 1)
        with self.assertRaises(ValueError):
            a714.check(self.original, mutated)

    def test_remove_job_assignment_is_denied(self):
        mutated = self.candidate.replace("AssignProcessToJobObject(scopedJob.handle",
                                         "FakeJobCall(scopedJob.handle", 1)
        with self.assertRaises(ValueError):
            a714.check(self.original, mutated)

    def test_remove_job_destructor_is_denied(self):
        mutated = self.candidate.replace("~ScopedPinnedJob()", "~OtherJob()", 1)
        with self.assertRaises(ValueError):
            a714.check(self.original, mutated)

    def test_remove_job_close_warning_is_denied(self):
        mutated = self.candidate.replace(
            "LAB_PINNED_JOB_CLOSE_FAILED", "HIDDEN", 1)
        with self.assertRaises(ValueError):
            a714.check(self.original, mutated)

    def test_change_wfp_action_to_allow_is_denied(self):
        mutated = self.candidate.replace("FWP_ACTION_BLOCK", "FWP_ACTION_PERMIT", 1)
        with self.assertRaisesRegex(ValueError, "OTHER_WFP_OR_LAB_CODE_MODIFIED"):
            a714.check(self.original, mutated)

    def test_modify_probe_binary_hash_is_denied(self):
        mutated = self.candidate.replace("CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E",
                                          "0000000000000000000000000000000000000000000000000000000000000000", 1)
        with self.assertRaises(ValueError):
            a714.check(self.original, mutated)

    def test_adding_unrelated_writer_call_denied(self):
        mutated = self.candidate.replace(
            "    writer.reset();",
            "    FwpmFilterAdd0(0,0,0,0);\n    writer.reset();", 1,
        )
        with self.assertRaises(ValueError):
            a714.check(self.original, mutated)

    def test_extra_job_class_is_denied(self):
        mutated = self.candidate.replace(
            a714.JOB_START, a714.JOB_START + "\n" + a714.JOB_START, 1
        )
        with self.assertRaises(ValueError):
            a714.check(self.original, mutated)

    def test_unreviewed_tail_change_is_denied(self):
        with self.assertRaisesRegex(ValueError, "OTHER_WFP_OR_LAB_CODE_MODIFIED"):
            a714.check(self.original, self.candidate + "\n// unrelated")

    def test_runpinnedprobe_continues_using_same_pipe_contract(self):
        for marker in ("PeekNamedPipe(reader.handle",
                       "LAB_PINNED_PROBE_CLEANUP_TERMINATE_FAILED",
                       "LAB_PINNED_PROBE_TERMINATION_CONFIRMED",
                       "LAB_ONLY: probe output pipe lingered after child exit"):
            self.assertIn(marker, self.candidate)

    def test_original_file_pin_retained_by_audit(self):
        result = a714.audit()
        self.assertEqual(result[0], a714.PINNED_FIX8)
        self.assertEqual(result[1], a714.sha(a714.NEW.read_bytes()))


if __name__ == "__main__":
    unittest.main()

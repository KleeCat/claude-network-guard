"""A7.20 non-executable static tests of the source-pin and safety contract."""
import unittest
import a720_descendant_writer_audit as gate
import a719_overlapped_pipe_audit as base


class DescendantWriterAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = base.SOURCE.read_bytes()
        cls.candidate = gate.SOURCE.read_bytes()
        cls.text = cls.candidate.decode("utf-8")

    def test_detached_descendant_explicit_no_pipe_mode(self):
        self.assertIn('L"--a720-writer-no-stdout"', self.text)
        self.assertIn("A720_DETACHED_DESCENDANT_MUST_NOT_HAVE_PIPE", self.text)
        self.assertIn("A720_HELD_DESCENDANT_MUST_RETAIN_PIPE", self.text)
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace(
                "A720_DETACHED_DESCENDANT_MUST_NOT_HAVE_PIPE", "REMOVED", 1))

    def test_descendant_diagnostic_preserves_failure_detail(self):
        self.assertIn("A720_DESCENDANT_DIAGNOSTIC inherited=", self.text)
        self.assertIn("childCode=", self.text)
        self.assertIn("afterJobExit=", self.text)

    def test_handle_list_value_outlives_constructor(self):
        self.assertIn("std::array<HANDLE, 2> allowedHandles{}", self.text)
        self.assertIn("allowedHandles.data(), sizeof(allowedHandles)", self.text)
        self.assertNotIn("HANDLE allow[]", self.text)
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace(
                "allowedHandles.data(), sizeof(allowedHandles)",
                "temporary.data(), sizeof(temporary)", 1))

    def test_prelaunch_exception_reports_original_error(self):
        self.assertIn("A720_CREATEPROCESS_FAILED_WIN32=", self.text)
        self.assertIn("A720_PRE_CHILD_FAILURE=", self.text)
        self.assertIn("!childWasCreated || obs.childExitConfirmed", self.text)

    def test_exact_source_pins(self):
        gate.audit(self.original, self.candidate)

    def test_candidate_mutation_is_denied(self):
        with self.assertRaisesRegex(ValueError, "CANDIDATE_SOURCE_HASH"):
            gate.audit(self.original, self.candidate + b"x")

    def test_original_a719_mutation_is_denied(self):
        with self.assertRaisesRegex(ValueError, "BASE_A719_SOURCE_HASH"):
            gate.audit(self.original + b"x", self.candidate)

    def test_two_extra_scenarios_and_original_eight(self):
        for label in base.EXPECTED_CASES + gate.NEW_CASES:
            with self.subTest(label=label):
                self.assertEqual(self.text.count('"' + label + '"'), 1)

    def test_absent_whitelist_update_denied(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace(
                "UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST",
                "RemovedAttribute(list, 0, UNKNOWN_ATTRIBUTE", 1))

    def test_removed_extended_startup_denied(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace("EXTENDED_STARTUPINFO_PRESENT", "0", 1))

    def test_missing_sentinel_negative_test_denied(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace(
                "A720_INHERITABLE_SENTINEL_LEAKED_TO_DIRECT_CHILD", "REMOVED", 1))

    def test_absent_true_job_descendant_membership_denied(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            gate.verify_scope(self.text.replace(
                "IsProcessInJob(obs.descendant.Get(), job, &isMember)", "false", 1))

    def test_both_cleanup_path_observations_required(self):
        with self.assertRaisesRegex(ValueError, "INCOMPLETE_NORMAL_OR_EXCEPTION"):
            gate.verify_scope(self.text.replace(
                "ObserveExactDescendantBeforeClose(job.Get(), child.Get(), obs);", "", 1))

    def test_both_completion_path_observations_required(self):
        with self.assertRaisesRegex(ValueError, "INCOMPLETE_POST_JOB_CLOSE"):
            gate.verify_scope(self.text.replace("VerifyDescendantExitAfterClose(obs);", "", 1))

    def test_exact_narrow_process_launch_site(self):
        with self.assertRaisesRegex(ValueError, "UNEXPECTED_SELF_PROCESS_LAUNCH_SITE"):
            gate.verify_scope(self.text + "\nCreateProcessW(")

    def test_forbid_network_and_wfp_import_scope(self):
        for symbol in ("Fwpm", "WSAStartup(", "WinHttp", "PeekNamedPipe("):
            with self.subTest(symbol=symbol):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_API_OR_SCOPE"):
                    gate.verify_scope(self.text + "\n" + symbol)

    def test_only_one_anonymous_stdin_eof_pipe_is_allowed(self):
        self.assertEqual(self.text.count("CreatePipe("), 1)
        self.assertIn("stdinWriter.Close(); // no one holds this write end", self.text)
        with self.assertRaisesRegex(ValueError, "UNEXPECTED_ANONYMOUS_PIPE_SITE"):
            gate.verify_scope(self.text + "\nCreatePipe(")

    def test_no_breakaway_or_remote_client_accept(self):
        self.assertNotIn("CREATE_BREAKAWAY_FROM_JOB", self.text)
        self.assertNotIn("JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK", self.text)
        self.assertIn("PIPE_REJECT_REMOTE_CLIENTS", self.text)

    def test_no_unreviewed_handle_duplication(self):
        with self.assertRaisesRegex(ValueError, "UNEXPECTED_DUPLICATE_HANDLE_SITE"):
            gate.verify_scope(self.text + "\nDuplicateHandle(")

    def test_descendant_stays_alive_until_job_close(self):
        self.assertIn("Sleep(60000); // disposable, Job-contained synthetic descendant", self.text)
        self.assertIn("obs.descendantJobTerminated", self.text)
        self.assertIn("obs.childAlreadyExitedBeforeJobClose", self.text)

    def test_true_descendant_inherited_vs_detached(self):
        self.assertIn("DescendantWriterCase(true);", self.text)
        self.assertIn("DescendantWriterCase(false);", self.text)

    def test_unrelated_control_is_only_stopped_after_assertions(self):
        self.assertIn("control.VerifyThenStop();", self.text)
        self.assertIn("A720_UNRELATED_CONTROL_PRESERVED_THEN_EXACT_STOP_CONFIRMED", self.text)

    def test_original_eight_case_total_preserved(self):
        self.assertIn('Require(completed == 8, "A719_EXPECTED_EIGHT_CASES")', self.text)
        self.assertIn('Require(completed == 10, "A720_EXPECTED_TEN_CASES")', self.text)


if __name__ == "__main__":
    unittest.main()

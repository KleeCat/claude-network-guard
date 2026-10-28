"""A7.19 source-scope audit tests only. Windows runtime uses separate CI."""
import unittest
import a719_overlapped_pipe_audit as guard


class NamedPipeScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = guard.SOURCE.read_bytes()
        cls.text = cls.raw.decode("utf-8")

    def test_exact_source_sha(self):
        guard.audit(self.raw)

    def test_hash_mutation_fails(self):
        with self.assertRaisesRegex(ValueError, "SHA256_CHANGED"):
            guard.audit(self.raw + b"x")

    def test_all_eight_case_names(self):
        for name in guard.EXPECTED_CASES:
            with self.subTest(name=name):
                self.assertEqual(self.text.count('"' + name + '"'), 1)

    def test_remote_client_rejection_required(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            guard.verify_scope(self.text.replace("PIPE_REJECT_REMOTE_CLIENTS", "0", 1))

    def test_no_anonymous_or_peek_fallback(self):
        for forbidden in ("CreatePipe(", "PeekNamedPipe("):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_API_OR_SCOPE"):
                    guard.verify_scope(self.text + "\n" + forbidden)

    def test_no_wfp_or_network_import_scope(self):
        for forbidden in ("Fwpm", "Fwpuclnt", "WSAStartup("):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_API_OR_SCOPE"):
                    guard.verify_scope(self.text + "\n" + forbidden)

    def test_cancellation_mandatory(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            guard.verify_scope(self.text.replace("CancelIoEx(pipe, &pending)", "RemovedIo(", 1))

    def test_cancellation_settle_mandatory(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            guard.verify_scope(self.text.replace(
                "WaitForSingleObject(event.Get(), kCancelSettleMs)", "WaitWithoutLimit()", 1))

    def test_job_assignment_mandatory(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            guard.verify_scope(self.text.replace(
                "AssignProcessToJobObject(job.Get(), child.Get())", "Unassigned()", 1))

    def test_random_generation_mandatory(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            guard.verify_scope(self.text.replace("BCryptGenRandom(nullptr, secret.data()", "rand("))

    def test_one_exact_launch(self):
        with self.assertRaisesRegex(ValueError, "UNEXPECTED_PROCESS_LAUNCH"):
            guard.verify_scope(self.text.replace(
                "CreateProcessW(self.c_str(), editable.data()",
                "CreateProcessW(nullptr, editable.data()", 1))

    def test_source_contains_real_ov_and_event(self):
        self.assertIn("OVERLAPPED pending{}", self.text)
        self.assertIn("pending.hEvent = event.Get()", self.text)
        self.assertIn("ERROR_IO_PENDING", self.text)
        self.assertIn("ERROR_OPERATION_ABORTED", self.text)

    def test_child_and_job_cleanup(self):
        self.assertIn("FinalizeExactChildAndJob(child, job, obs)", self.text)
        self.assertIn("CloseHandle(owned)", self.text)
        self.assertIn("WaitForSingleObject(child.Get(), 5000)", self.text)

    def test_output_cap_constant(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            guard.verify_scope(self.text.replace("kOutputCap = 16384", "kOutputCap = 65536"))

    def test_fresh_pipe_uniqueness_mandatory(self):
        with self.assertRaisesRegex(ValueError, "REQUIRED_SCOPE_MISSING"):
            guard.verify_scope(self.text.replace("FILE_FLAG_FIRST_PIPE_INSTANCE", "0", 1))

    def test_single_instance_denial_reports_both_expected_windows_codes(self):
        self.assertIn("ERROR_PIPE_BUSY", self.text)
        self.assertIn("ERROR_ACCESS_DENIED", self.text)
        self.assertIn("A719_SECOND_SERVER_DENIAL_ERROR=", self.text)

    def test_no_claim_of_hard_deadline(self):
        self.assertIn("NOT proof of an absolute real-time bound", self.text)


if __name__ == "__main__":
    unittest.main()

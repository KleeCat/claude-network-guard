"""Offline regression tests; FIX8 Windows binary must NEVER execute."""
import unittest

import a710_fix8_probe_lifecycle_audit as audit


class A710FailSafeProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fix7 = audit.FIX7.read_text(encoding="utf-8")
        cls.fix8 = audit.FIX8.read_text(encoding="utf-8")
        cls.fragment = audit.compare_versions(cls.fix7, cls.fix8)

    def reject(self, changed, reason):
        with self.assertRaisesRegex(ValueError, reason):
            audit.compare_versions(self.fix7, changed)

    def test_pinned_fix7_unchanged(self):
        self.assertEqual(
            audit.sha256_upper(audit.FIX7.read_bytes()), audit.PINNED_FIX7_SHA256
        )

    def test_fix8_distinct_candidate_not_fix7_overwrite(self):
        self.assertNotEqual(self.fix7, self.fix8)
        self.assertIn("FIX8", self.fix8)
        self.assertIn("FIX7", self.fix7)
        self.assertNotEqual(audit.FIX7, audit.FIX8)

    def test_exact_delta_is_only_process_and_pipe_lifecycle(self):
        self.assertGreater(len(self.fragment), 4000)
        self.assertEqual(audit.compare_versions(self.fix7, self.fix8),
                         self.fragment)

    def test_repository_checker_accepts_authored_files(self):
        original, candidate, n = audit.audit_repository()
        self.assertEqual(original, audit.PINNED_FIX7_SHA256)
        self.assertEqual(candidate, audit.sha256_upper(audit.FIX8.read_bytes()))
        self.assertEqual(n, len(self.fragment))

    def test_unreviewed_before_delta_is_denied(self):
        self.reject(self.fix8.replace(
            "FWPM_SESSION_FLAG_DYNAMIC", "FWPM_SESSION_FLAG_DYNAMIC /* changed */", 1
        ), "UNREVIEWED_CHANGE_BEFORE")

    def test_unreviewed_after_delta_is_denied(self):
        self.reject(self.fix8.replace(
            "LAB_RULEACTIVE_TEST_COMPLETE", "LAB_RULEACTIVE_TEST_COMPLETE_UNREVIEWED", 1
        ), "UNREVIEWED_CHANGE_AFTER")

    def test_unreviewed_earlier_filters_are_denied(self):
        self.reject(self.fix8.replace(
            "FWP_ACTION_BLOCK", "FWP_ACTION_PERMIT", 1
        ), "UNREVIEWED_CHANGE_BEFORE")

    def test_unreviewed_probe_hash_replacement_is_denied(self):
        self.reject(self.fix8.replace(
            "CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E",
            "0000000000000000000000000000000000000000000000000000000000000000", 1
        ), "UNREVIEWED_CHANGE_BEFORE")

    def test_unreviewed_isolation_condition_change_denied(self):
        self.reject(self.fix8.replace(
            "LAB ONLY - NO CLAUDE", "TEST ON PRODUCTION", 1
        ), "UNREVIEWED_CHANGE_BEFORE")

    def test_version_change_only_cannot_claim_probe_fix(self):
        other = self.fix7.replace("FIX7", "FIX8")
        with self.assertRaisesRegex(ValueError, "CANDIDATE_BOUNDARIES"):
            audit.compare_versions(self.fix7, other)

    def test_old_sequential_wait_reintroduced_is_rejected(self):
        changed = self.fix8.replace(
            "PeekNamedPipe(reader.handle",
            "const DWORD wait = WaitForSingleObject(child.handle, kProbeTimeoutMs);\n"
            "            PeekNamedPipe(reader.handle", 1
        )
        self.reject(changed, "OLD_UNBOUNDED_PIPE_PATTERN_REAPPEARED")

    def test_absent_pipe_peek_is_denied(self):
        self.reject(
            self.fix8.replace("PeekNamedPipe(reader.handle", "NamedPipe(reader.handle", 1),
            "REQUIRED_PROBE_SAFETY_STEP_MISSING"
        )

    def test_absent_scoped_termination_guard_denied(self):
        self.reject(
            self.fix8.replace("ScopedPinnedProbeTerminator stopOnlyThisProbe",
                              "SomeUnknownStopper stopOnlyThisProbe", 1),
            "REQUIRED_PROBE_SAFETY_STEP_MISSING",
        )

    def test_absent_termination_confirmation_denied(self):
        self.reject(
            self.fix8.replace("LAB_PINNED_PROBE_TERMINATION_CONFIRMED",
                              "REPLACED_MARKER", 1),
            "REQUIRED_PROBE_SAFETY_STEP_MISSING",
        )

    def test_absent_termination_uncertainty_reporting_denied(self):
        self.reject(
            self.fix8.replace("LAB_PINNED_PROBE_TERMINATION_UNCONFIRMED",
                              "REPLACED_MARKER", 1),
            "REQUIRED_PROBE_SAFETY_STEP_MISSING",
        )

    def test_absent_wallclock_deadline_denied(self):
        self.reject(
            self.fix8.replace(
                "if (GetTickCount64() - started >= kProbeTimeoutMs)",
                "if (false)", 1,
            ), "REQUIRED_PROBE_SAFETY_STEP_MISSING"
        )

    def test_absent_output_size_cap_denied(self):
        self.reject(
            self.fix8.replace(
                "if (result.output.size() + count > 16384)",
                "if (false)", 1
            ), "REQUIRED_PROBE_SAFETY_STEP_MISSING",
        )

    def test_absent_nonblocking_status_poll_denied(self):
        self.reject(
            self.fix8.replace(
                "WaitForSingleObject(child.handle, 0)",
                "WaitForSingleObject(child.handle, INFINITE)", 1
            ), "REQUIRED_PROBE_SAFETY_STEP_MISSING",
        )

    def test_absent_error_on_missing_pipe_close_denied(self):
        self.reject(
            self.fix8.replace(
                "if (!childExited || !pipeClosed)", "if (!childExited)", 1
            ), "REQUIRED_PROBE_SAFETY_STEP_MISSING",
        )

    def test_backwards_process_pipe_order_is_denied(self):
        corrupted = self.fix8.replace(
            "    writer.reset();\n", "    writer.reset();\n"
            "    WaitForSingleObject(child.handle, 0);\n", 1
        )
        with self.assertRaises(ValueError):
            audit.compare_versions(self.fix7, corrupted)

    def test_new_wfp_writer_call_in_probe_is_denied(self):
        self.reject(
            self.fix8.replace(
                "    ProbeResult result;\n",
                "    FwpmFilterAdd0(nullptr, nullptr, nullptr, nullptr);\n"
                "    ProbeResult result;\n", 1,
            ), "NEW_UNRELATED_SYSTEM_OPERATION",
        )

    def test_new_service_install_in_probe_is_denied(self):
        self.reject(
            self.fix8.replace(
                "    ProbeResult result;\n",
                "    CreateServiceW(nullptr, nullptr);\n"
                "    ProbeResult result;\n", 1,
            ), "NEW_UNRELATED_SYSTEM_OPERATION",
        )

    def test_incompatible_preprocessor_guard_change_denied(self):
        self.reject(
            self.fix8.replace(
                "#if defined(CNG_ENABLE_LAB_APPLY)",
                "#if 1", 1,
            ), "UNREVIEWED_CHANGE_BEFORE",
        )

    def test_target_still_only_pinned_lab_executable(self):
        for marker in (
            "RequirePinnedProbeHash(path)",
            "CreateProcessW(path.c_str()",
            "CNG-LabProbe.exe",
            "CNG_ENABLE_LAB_APPLY",
            "APPLY_DISABLED_IN_BUILD",
            "RequireNoLiveNetworkAdapters",
        ):
            self.assertIn(marker, self.fix8)

    def test_source_never_claims_actual_protection(self):
        self.assertIn("NOT production protection", self.fix8)
        self.assertIn("NOT RUN", self.fix8)
        self.assertNotIn("Production is protected", self.fix8)

    def test_pipe_output_is_drained_before_child_wait_completes(self):
        self.assertLess(
            self.fragment.index("PeekNamedPipe(reader.handle"),
            self.fragment.index("WaitForSingleObject(child.handle, 0)")
        )
        self.assertNotIn("WaitForSingleObject(child.handle, kProbeTimeoutMs)",
                         self.fragment)

    def test_inherited_writer_can_only_make_candidate_fail_not_hang_forever(self):
        self.assertIn(
            "LAB_ONLY: probe output pipe lingered after child exit", self.fragment
        )
        self.assertIn(
            "GetTickCount64() - started >= kProbeTimeoutMs", self.fragment
        )

    def test_cleanup_failure_must_not_claim_termination_succeeded(self):
        self.assertIn("LAB_PINNED_PROBE_CLEANUP_TERMINATE_FAILED", self.fragment)
        self.assertIn("LAB_PINNED_PROBE_TERMINATION_UNCONFIRMED", self.fragment)

    def test_no_actual_wfp_network_activity_in_test_module(self):
        import inspect
        source = inspect.getsource(audit)
        for token in ("import ctypes", "import winreg", "import socket",
                      "import subprocess", "CreateProcessW("):
            self.assertNotIn(token, source)


if __name__ == "__main__":
    unittest.main()

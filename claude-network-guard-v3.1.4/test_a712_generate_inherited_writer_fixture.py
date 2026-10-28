"""A7.12 simulated fixture safety tests; all Python tests are pure text."""
import hashlib
import unittest
import a711_extract_fix8_windows_fixture as base
import a712_generate_inherited_writer_fixture as a712


class A712DescendantSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = base.SOURCE.read_bytes()
        cls.fixture = a712.TEMPLATE.read_text(encoding="utf-8")
        cls.code = a712.reviewed_source(cls.source, cls.fixture)

    def test_unchanged_fix8_hash_pin(self):
        self.assertEqual(hashlib.sha256(self.source).hexdigest().upper(),
                         base.EXPECTED_SHA256)

    def test_rendered_code_contains_verbatim_fix8_probe(self):
        self.assertIn(base.extract_exact_sections(self.source.decode("utf-8")),
                      self.code)

    def test_only_two_exact_process_launches(self):
        self.assertEqual(self.code.count("CreateProcessW("), 2)
        self.assertEqual(self.code.count(a712.ALLOWED_CHILD_START), 1)
        self.assertEqual(self.code.count(a712.ALLOWED_PRIMARY_START), 1)

    def test_both_child_modes_launch_self_only(self):
        self.assertIn("const std::wstring self = OwnExe();", self.code)
        self.assertIn("const std::wstring path = OwnExe();", self.code)

    def test_nothing_from_wfp_writer_is_included(self):
        for marker in ("Fwpm", "FWPM_", "FWP_ACTION_", "fwpmu.h", "Fwpuclnt.lib"):
            self.assertNotIn(marker, self.code)

    def test_real_system_process_names_not_embedded(self):
        for marker in ("Claude.exe", "clash.exe", "mihomo.exe", "wsl.exe"):
            self.assertNotIn(marker, self.code)

    def test_finite_descendant_lifetime(self):
        self.assertIn("Sleep(5500);", self.code)
        self.assertIn("WaitForSingleObject(grandchild, 4000)", self.code)

    def test_expected_negative_inherited_writer_evidence(self):
        for marker in (
            "probe output pipe lingered after child exit",
            "INHERITED_WRITER_MUST_NOT_REPORT_SUCCESS",
            "FIX8_CANNOT_CLEAN_A_DESCENDANT_WITH_DIRECT_CHILD_HANDLE",
            "BOUNDED_FAKE_DESCENDANT_EVENTUALLY_EXITS_NATURALLY",
        ):
            self.assertIn(marker, self.code)

    def test_fixed_direct_child_deadline(self):
        self.assertIn("constexpr DWORD kProbeTimeoutMs = 3500;", self.code)
        self.assertIn("if (GetTickCount64() - started >= kProbeTimeoutMs)", self.code)

    def test_source_mutation_is_denied(self):
        bad = bytearray(self.source)
        bad[4] ^= 1
        with self.assertRaisesRegex(ValueError, "FIX8_SOURCE_PIN_CHANGED"):
            a712.reviewed_source(bytes(bad), self.fixture)

    def test_extra_process_launcher_is_denied(self):
        bad = self.fixture + "\nvoid hidden(){ CreateProcessW(0,0,0,0,0,0,0,0,0,0); }\n"
        with self.assertRaisesRegex(ValueError, "ONLY_OWN_FIXTURE"):
            a712.reviewed_source(self.source, bad)

    def test_fixture_wfp_call_is_denied(self):
        bad = self.fixture + "\n// FwpmFilterAdd0\n"
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_OR_NETWORK"):
            a712.reviewed_source(self.source, bad)

    def test_prohibited_breakaway_flag_denied(self):
        bad = self.fixture + "\n// CREATE_BREAKAWAY_FROM_JOB\n"
        with self.assertRaisesRegex(ValueError, "UNEXPECTED_SYSTEM_API"):
            a712.reviewed_source(self.source, bad)

    def test_removed_self_path_denied(self):
        bad = self.fixture.replace("const std::wstring self = OwnExe();",
                                   "const std::wstring self = L\"unknown.exe\";")
        with self.assertRaisesRegex(ValueError, "SAFETY_CONTRACT_MISSING"):
            a712.reviewed_source(self.source, bad)

    def test_removed_short_timeout_denied(self):
        bad = self.fixture.replace("Sleep(5500);", "Sleep(600000);")
        with self.assertRaisesRegex(ValueError, "SAFETY_CONTRACT_MISSING"):
            a712.reviewed_source(self.source, bad)

    def test_no_new_window_or_external_network_behavior(self):
        self.assertIn("CREATE_NO_WINDOW", self.code)
        self.assertIn("startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE)", self.code)
        for bad in ("WinHttp", "RegSetValue", "ShellExecute", "taskkill"):
            self.assertNotIn(bad, self.code)

    def test_fixture_marker_replaced_once(self):
        self.assertEqual(self.fixture.count(base.MARKER), 1)
        self.assertNotIn(base.MARKER, self.code)


if __name__ == "__main__":
    unittest.main()

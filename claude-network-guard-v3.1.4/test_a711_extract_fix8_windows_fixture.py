"""A7.11 synthetic input mutation checks. No Windows process is run here."""
import unittest
from pathlib import Path

import a711_extract_fix8_windows_fixture as a711


class A711PinnedSourceFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = a711.SOURCE.read_bytes()
        cls.fixture = a711.HARNESS.read_text(encoding="utf-8")
        cls.assembled = a711.generate(cls.source, cls.fixture)

    def test_sha256_fix8_is_pinned(self):
        import hashlib
        self.assertEqual(
            hashlib.sha256(self.source).hexdigest().upper(), a711.EXPECTED_SHA256
        )

    def test_valid_source_generates_fixture(self):
        self.assertIn("ScopedPinnedProbeTerminator", self.assembled)
        self.assertIn("RunPinnedProbe(", self.assembled)

    def test_exact_one_child_launcher_in_generated_test(self):
        self.assertEqual(self.assembled.count("CreateProcessW(path.c_str()"), 1)

    def test_exact_one_insertion_marker(self):
        self.assertEqual(self.fixture.count(a711.MARKER), 1)
        self.assertNotIn(a711.MARKER, self.assembled)

    def test_fixture_pinned_source_mutation_rejected(self):
        tampered = bytearray(self.source)
        tampered[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "SOURCE_PIN_CHANGED"):
            a711.generate(bytes(tampered), self.fixture)

    def test_source_shortened_rejected(self):
        with self.assertRaisesRegex(ValueError, "SOURCE_PIN_CHANGED"):
            a711.generate(self.source[:100], self.fixture)

    def test_missing_fixture_marker_rejected(self):
        with self.assertRaisesRegex(ValueError, "INSERTION_MARKER_COUNT"):
            a711.generate(self.source, self.fixture.replace(a711.MARKER, ""))

    def test_double_fixture_marker_rejected(self):
        with self.assertRaisesRegex(ValueError, "INSERTION_MARKER_COUNT"):
            a711.generate(self.source, self.fixture + "\n" + a711.MARKER)

    def test_wfp_writer_import_in_fixture_rejected(self):
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_OR_NETWORK"):
            a711.generate(self.source, self.fixture + "\nvoid f(){FwpmFilterAdd0();}")

    def test_filter_action_in_fixture_rejected(self):
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_OR_NETWORK"):
            a711.generate(self.source, self.fixture + "\n// FWP_ACTION_BLOCK")

    def test_network_stack_in_fixture_rejected(self):
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_OR_NETWORK"):
            a711.generate(self.source, self.fixture + "\n// WinHttpConnect")

    def test_lab_apply_mode_in_fixture_rejected(self):
        with self.assertRaisesRegex(ValueError, "FORBIDDEN_WFP_OR_NETWORK"):
            a711.generate(self.source, self.fixture + "\n// --lab-apply")

    def test_extracts_no_firewall_or_session_management_symbols(self):
        for marker in ("Fwpm", "FWPM_", "FWP_ACTION_", "FWP_CONDITION_",
                       "RegSetValue", "WinHttp"):
            self.assertNotIn(marker, self.assembled)

    def test_fixture_no_wfp_libraries(self):
        for marker in ("fwpmu.h", "Fwpuclnt.lib", "#pragma comment(lib"):
            self.assertNotIn(marker, self.assembled)

    def test_fixture_self_launch_path_instead_of_external_app(self):
        self.assertIn("const std::wstring path = OwnExe();", self.assembled)
        self.assertIn("GetModuleFileNameW", self.assembled)
        self.assertNotIn("Claude.exe", self.assembled)

    def test_runtime_child_modes_are_fixed(self):
        for marker in ("--fixture-normal", "--fixture-burst",
                       "--fixture-nonzero", "--fixture-oversize",
                       "--fixture-hang"):
            self.assertIn(marker, self.assembled)

    def test_fixture_duration_and_output_bound_are_explicit(self):
        self.assertIn("constexpr DWORD kProbeTimeoutMs = 3500;", self.assembled)
        self.assertIn("result.output.size() + count > 16384", self.assembled)

    def test_generated_source_size_sensible(self):
        self.assertGreater(len(self.assembled), 10000)
        self.assertLess(len(self.assembled), 26000)

    def test_source_runpinnedprobe_is_verbatim(self):
        extracted = a711.extract_exact_sections(self.source.decode("utf-8"))
        self.assertIn(extracted, self.assembled)

    def test_no_external_file_or_network_dependency(self):
        self.assertEqual(a711.SOURCE.suffix, ".cpp")
        self.assertEqual(a711.HARNESS.suffix, ".cpp")
        self.assertTrue(Path(a711.ROOT).is_dir())


if __name__ == "__main__":
    unittest.main()

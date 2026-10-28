"""A7.18 no-OS source-boundary tests. Win32 runtime evidence is separate CI."""
import unittest
from unittest.mock import patch
import a716_extract_cleanup_fixture as old
import a718_verify_pipe_deadline as audit


class PostIoSourceAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fix10 = old.SOURCES["fix10"][0].read_bytes()
        cls.fix11 = audit.FIX11.read_bytes()
        cls.template = old.FIXTURE.read_bytes()

    def test_exact_original_sources(self):
        audit.verify_sources(self.fix10, self.fix11)

    def test_new_source_has_exact_delta(self):
        self.assertIn(audit.POST_GATE.encode(), self.fix11)

    def test_fix10_mutation_refused(self):
        with self.assertRaisesRegex(ValueError, "FIX10_SOURCE_HASH"):
            audit.verify_sources(self.fix10 + b"x", self.fix11)

    def test_fix11_mutation_refused(self):
        with self.assertRaisesRegex(ValueError, "FIX11_SOURCE_HASH"):
            audit.verify_sources(self.fix10, self.fix11 + b"x")

    def test_refuse_invalid_variant(self):
        with self.assertRaisesRegex(ValueError, "ONLY_FIX10_OR_FIX11"):
            audit.generate("fix9", self.fix10, self.fix11, self.template)

    def test_refuse_modified_template(self):
        with self.assertRaisesRegex(ValueError, "REVIEWED_FIXTURE_HASH"):
            audit.generate("fix10", self.fix10, self.fix11, self.template + b"x")

    def test_exact_helpers_generated_both_variants(self):
        for variant in ("fix10", "fix11"):
            with self.subTest(variant=variant):
                text = audit.generate(variant, self.fix10, self.fix11, self.template)
                source = self.fix10 if variant == "fix10" else self.fix11
                pieces = "\n\n".join(old.extract_sections(source.decode("utf-8")))
                self.assertEqual(text.count(pieces), 1)

    def test_test_hook_not_in_full_source(self):
        self.assertNotIn(b"HookPeek(", self.fix10)
        self.assertNotIn(b"HookPeek(", self.fix11)
        self.assertNotIn(b"Sleep(8250)", self.fix11)

    def test_exact_one_delayed_api_hook(self):
        for variant in ("fix10", "fix11"):
            text = audit.generate(variant, self.fix10, self.fix11, self.template)
            self.assertEqual(text.count("Sleep(8250)"), 1)
            self.assertEqual(text.count("#define PeekNamedPipe fixture::HookPeek"), 1)
            self.assertEqual(text.count("#undef PeekNamedPipe"), 1)

    def test_delay_case_original_duration_retained(self):
        for variant in ("fix10", "fix11"):
            text = audit.generate(variant, self.fix10, self.fix11, self.template)
            self.assertIn("constexpr DWORD kProbeTimeoutMs = 8000;", text)
            self.assertIn("A718_DELAY_INJECTION_NOT_OBSERVED", text)

    def test_only_own_synthetic_exe_allowed(self):
        for variant in ("fix10", "fix11"):
            text = audit.generate(variant, self.fix10, self.fix11, self.template)
            self.assertIn('Require(OwnExe().find(L"CNG-A716-")', text)
            self.assertIn('RunPinnedProbe(state.self, L"--a716-nonzero")', text)

    def test_forbidden_wfp_and_network_scope(self):
        for variant in ("fix10", "fix11"):
            text = audit.generate(variant, self.fix10, self.fix11, self.template)
            self.assertTrue(all(name not in text for name in old.FORBIDDEN))

    def test_distinct_source_variants(self):
        x = audit.generate("fix10", self.fix10, self.fix11, self.template)
        y = audit.generate("fix11", self.fix10, self.fix11, self.template)
        self.assertNotEqual(audit.digest(x.encode()), audit.digest(y.encode()))
        self.assertIn("A718_HELPER_VARIANT", x)
        self.assertIn("A718_HELPER_VARIANT", y)

    def test_unknown_extra_template_site_refused(self):
        # Tampering with the reviewed extraction template cannot pass the hash.
        with self.assertRaisesRegex(ValueError, "REVIEWED_FIXTURE_HASH"):
            audit.generate("fix11", self.fix10, self.fix11,
                           self.template.replace(b"ParentTests()", b"BadTests()", 1))


if __name__ == "__main__":
    unittest.main()

"""Regression tests for A7.8 safe extraction of the real FIX6 comparators."""
import unittest

import a78_extract_fix6_comparators as a78


class Fix6ExtractionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = a78.FIX6.read_bytes()
        cls.text = a78.verified_fix6_text(cls.data)
        cls.harness = a78.HARNESS.read_text(encoding="utf-8")

    def test_real_fix6_sha_pin_accepted(self):
        self.assertEqual(a78.verified_fix6_text(self.data), self.text)

    def test_empty_source_refused(self):
        with self.assertRaisesRegex(ValueError, "PINNED_SHA256_MISMATCH"):
            a78.verified_fix6_text(b"")

    def test_source_mutation_rejected_even_if_same_length(self):
        other = bytearray(self.data)
        other[0] ^= 1
        with self.assertRaisesRegex(ValueError, "PINNED_SHA256_MISMATCH"):
            a78.verified_fix6_text(bytes(other))

    def test_only_expected_functions_listed(self):
        self.assertEqual(a78.FUNCTIONS,
                         ("StrictConditionEqual", "StrictConditionsEqual"))

    def test_each_function_extracted_once(self):
        for name in a78.FUNCTIONS:
            with self.subTest(name=name):
                snippet = a78.extract_function(self.text, name)
                self.assertTrue(snippet.startswith("bool " + name + "("))
                self.assertTrue(snippet.rstrip().endswith("}"))

    def test_appid_blob_comparison_present_in_real_source(self):
        snippet = a78.extract_function(self.text, a78.FUNCTIONS[0])
        for marker in ("FWP_BYTE_BLOB_TYPE", "std::memcmp",
                       "a.byteBlob->size != b.byteBlob->size",
                       "IsEqualGUID(actual.fieldKey, expected.fieldKey)"):
            self.assertIn(marker, snippet)

    def test_one_to_one_and_count_limit_present(self):
        snippet = a78.extract_function(self.text, a78.FUNCTIONS[1])
        self.assertIn("count > 4", snippet)
        self.assertIn("!used[j]", snippet)
        self.assertIn("used[j] = true", snippet)

    def test_missing_comparator_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "FUNCTION_MISSING_OR_DUPLICATED"):
            a78.extract_function("", "StrictConditionEqual")

    def test_duplicate_function_signature_rejected(self):
        snippet = a78.extract_function(self.text, "StrictConditionEqual")
        with self.assertRaisesRegex(ValueError, "FUNCTION_MISSING_OR_DUPLICATED"):
            a78.extract_function(snippet + snippet, "StrictConditionEqual")

    def test_unterminated_function_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "FUNCTION_UNTERMINATED"):
            a78.extract_function("bool StrictConditionEqual() {", "StrictConditionEqual")

    def test_missing_brace_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "FUNCTION_OPEN_BRACE_INVALID"):
            a78.extract_function("bool StrictConditionEqual()", "StrictConditionEqual")

    def test_unreviewed_wfp_writer_call_in_excerpt_is_denied(self):
        mutant = "bool StrictConditionEqual() { FwpmFilterAdd0(); return true; }"
        with self.assertRaisesRegex(ValueError, "EXTRACTED_UNSAFE_SYMBOL"):
            a78.extract_function(mutant, "StrictConditionEqual")

    def test_generated_unit_is_distinct_from_wfp_writer_source(self):
        unit = a78.make_mock_translation_unit(self.text, self.harness)
        self.assertNotIn(a78.INJECTION_MARKER, unit)
        self.assertIn("bool StrictConditionEqual(", unit)
        self.assertIn("bool StrictConditionsEqual(", unit)
        for forbidden in ("FwpmFilterAdd", "FwpmEngineOpen",
                          "CreateProcessW", "wmain", "#include <windows.h>"):
            self.assertNotIn(forbidden, unit)

    def test_harness_without_insertion_marker_rejected(self):
        with self.assertRaisesRegex(ValueError, "HARNESS_INJECTION_MARKER_INVALID"):
            a78.make_mock_translation_unit(self.text, "no marker present")

    def test_double_harness_marker_rejected(self):
        with self.assertRaisesRegex(ValueError, "HARNESS_INJECTION_MARKER_INVALID"):
            a78.make_mock_translation_unit(
                self.text, a78.INJECTION_MARKER + a78.INJECTION_MARKER
            )


if __name__ == "__main__":
    unittest.main()

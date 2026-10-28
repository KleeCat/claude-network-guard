"""A7.9 offline-only provenance and guard hardening tests for NOT-RUN FIX7."""
import hashlib
import unittest

from a78_extract_fix6_comparators import (
    FIX6, HARNESS, INJECTION_MARKER,
    extract_function, make_mock_translation_unit, verified_fix6_text,
)
from a79_fix7_unique_field_proof import (
    FIX7, ANCHOR, APPROVED_DELTA, EXTRA_MOCK_CASES,
    OLD_DUPLICATE_TEST, NEW_DUPLICATE_TEST,
    approved_mock_harness, reviewed_fix7_text,
)


class A79UniqueFieldsProvenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = verified_fix6_text(FIX6.read_bytes())
        cls.candidate = FIX7.read_text(encoding="utf-8")
        cls.harness = HARNESS.read_text(encoding="utf-8")

    def test_provenance_matches_exact_approved_one_change(self):
        self.assertEqual(reviewed_fix7_text(self.original, self.candidate),
                         self.candidate)

    def test_fix6_source_is_immutable_and_still_hash_pinned(self):
        sha = hashlib.sha256(FIX6.read_bytes()).hexdigest().upper()
        self.assertEqual(
            sha,
            "D9F59A9856C441F4A0739CC210B9D01CB5319F48286236FF9440E1C3539D953E",
        )

    def test_fix7_diff_is_only_version_and_one_local_guard(self):
        expected = self.original.replace("FIX6", "FIX7").replace(
            ANCHOR, APPROVED_DELTA
        )
        self.assertEqual(expected, self.candidate)

    def test_injected_writer_call_is_not_a_reviewed_delta(self):
        tampered = self.candidate.replace(
            "    bool used[4] = {};",
            "    FwpmFilterAdd0(nullptr, nullptr, nullptr, nullptr);\n"
            "    bool used[4] = {};",
            1,
        )
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_CHANGE"):
            reviewed_fix7_text(self.original, tampered)

    def test_extraneous_new_comment_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_CHANGE"):
            reviewed_fix7_text(self.original, self.candidate + "\n// unknown\n")

    def test_new_guard_deleting_actual_side_is_rejected(self):
        tampered = self.candidate.replace(
            "actual[i].fieldKey, actual[j].fieldKey",
            "expected[i].fieldKey, actual[j].fieldKey",
            1,
        )
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_CHANGE"):
            reviewed_fix7_text(self.original, tampered)

    def test_new_guard_deleting_expected_side_is_rejected(self):
        tampered = self.candidate.replace(
            "expected[i].fieldKey, expected[j].fieldKey",
            "actual[i].fieldKey, expected[j].fieldKey",
            1,
        )
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_CHANGE"):
            reviewed_fix7_text(self.original, tampered)

    def test_wrong_original_function_boundary_fails_review(self):
        with self.assertRaisesRegex(ValueError, "ORIGINAL_COMPARATOR_ANCHOR"):
            reviewed_fix7_text("FIX6" * 3, self.candidate)

    def test_conditional_compilation_guard_preserved(self):
        for marker in (
            "#if defined(CNG_ENABLE_LAB_APPLY)",
            "#error CNG_ENABLE_LAB_APPLY requires",
            "FWPM_SESSION_FLAG_DYNAMIC",
            "APPLY_DISABLED_IN_BUILD",
            "RequireNoLiveNetworkAdapters()",
            "RequirePinnedProbeHash(path)",
        ):
            self.assertIn(marker, self.candidate)

    def test_pinned_appid_and_wfp_filter_semantics_unchanged(self):
        for marker in (
            "FWPM_CONDITION_ALE_APP_ID",
            "FWP_ACTION_BLOCK",
            "FwpmFilterGetById0",
            "StrictConditionEqual",
            "StrictConditionsEqual",
            "LAB_DIAGNOSTIC_FULL_CONDITION_READBACK_MATCHED=4",
        ):
            self.assertIn(marker, self.candidate)

    def test_new_comparator_has_both_uniqueness_guards(self):
        fragment = extract_function(self.candidate, "StrictConditionsEqual")
        self.assertIn(
            "IsEqualGUID(actual[i].fieldKey, actual[j].fieldKey)", fragment
        )
        self.assertIn(
            "IsEqualGUID(expected[i].fieldKey, expected[j].fieldKey)", fragment
        )
        self.assertIn("bool used[4] = {}", fragment)

    def test_new_comparator_field_set_still_capped_at_four(self):
        fragment = extract_function(self.candidate, "StrictConditionsEqual")
        self.assertIn("count > 4", fragment)
        self.assertIn("count != expectedCount", fragment)

    def test_only_two_pure_fix7_comparators_inserted_in_mock(self):
        harness = approved_mock_harness(self.harness)
        unit = make_mock_translation_unit(self.candidate, harness)
        self.assertEqual(unit.count("bool StrictConditionEqual("), 1)
        self.assertEqual(unit.count("bool StrictConditionsEqual("), 1)
        self.assertNotIn(INJECTION_MARKER, unit)

    def test_extracted_mock_never_contains_windows_writer_calls(self):
        unit = make_mock_translation_unit(
            self.candidate, approved_mock_harness(self.harness)
        )
        for marker in (
            "#include <windows.h>", "FwpmFilterAdd0", "FwpmEngineOpen0",
            "CreateProcessW", "wmain(", "RegGetValueW",
        ):
            self.assertNotIn(marker, unit)

    def test_prior_duplicate_positive_expectation_is_reversed(self):
        harness = approved_mock_harness(self.harness)
        self.assertNotIn(OLD_DUPLICATE_TEST, harness)
        self.assertIn(NEW_DUPLICATE_TEST.replace("FIX7", "FIX7"), harness)

    def test_a79_contains_seven_mutations_and_all_permutations(self):
        harness = approved_mock_harness(self.harness)
        for marker in (
            "DUPLICATE_FIELD_DIFFERENT_VALUES_DENIED",
            "DUPLICATE_FIELD_DIFFERENT_MATCH_DENIED",
            "DUPLICATE_FIELD_DIFFERENT_TYPE_DENIED",
            "ONLY_ACTUAL_DUPLICATED_DENIED",
            "ONLY_EXPECTED_DUPLICATED_DENIED",
            "TRIPLE_WITH_DUPLICATE_DENIED",
            "FOUR_WITH_DUPLICATE_DENIED",
            "permutations == 24",
        ):
            self.assertIn(marker, harness)
        self.assertIn(EXTRA_MOCK_CASES.strip()[:30], harness)

    def test_wrong_original_harness_duplicate_case_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "DUPLICATE_TEST_ANCHOR"):
            approved_mock_harness(self.harness.replace(
                "DUPLICATES_BOTH_SIDES_ARE_ACCEPTED_BY_FIX6",
                "DUPLICATES_BOTH_SIDES_OLD_TEST_DELETED",
            ))

    def test_harness_insertion_marker_is_still_exact_one(self):
        harness = approved_mock_harness(self.harness)
        self.assertEqual(harness.count(INJECTION_MARKER), 1)


if __name__ == "__main__":
    unittest.main()

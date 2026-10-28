"""A7.9: verify FIX7 is a reviewable exact delta from the pinned FIX6.

Only the two pure comparator functions are extracted and executed on Ubuntu.
The complete FIX7 WFP lab writer is never executed, linked, or distributed.
Two configurations are compiled separately by CI, never invoked.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

from a78_extract_fix6_comparators import (
    FIX6, HARNESS, INJECTION_MARKER, FUNCTIONS,
    extract_function, make_mock_translation_unit, verified_fix6_text,
)

ROOT = Path(__file__).resolve().parent
FIX7 = ROOT / "wfp_lab" / "CNG-WfpLab-FIX7-UniqueFieldReadback-NotRun.cpp"
ANCHOR = (
    "    bool used[4] = {};\n"
    "    for (UINT32 i = 0; i < expectedCount; ++i) {"
)
APPROVED_DELTA = (
    "    // These FOUR fixed lab schemas permit each WFP condition field only once.\n"
    "    // Reject duplicated field keys on EITHER side, even if different match\n"
    "    // types or values would otherwise match each other one-to-one.\n"
    "    for (UINT32 i = 0; i < count; ++i) {\n"
    "        for (UINT32 j = i + 1; j < count; ++j) {\n"
    "            if (IsEqualGUID(actual[i].fieldKey, actual[j].fieldKey) != 0 ||\n"
    "                IsEqualGUID(expected[i].fieldKey, expected[j].fieldKey) != 0)\n"
    "                return false;\n"
    "        }\n"
    "    }\n"
    "    bool used[4] = {};\n"
    "    for (UINT32 i = 0; i < expectedCount; ++i) {"
)
OLD_DUPLICATE_TEST = (
    "    // IMPORTANT: this is the real FIX6 behavior. It does not prove duplicate\n"
    "    // condition sets are generally rejected; FIX6's actual expected schemas\n"
    "    // are currently individually distinct, but the helper lacks that guard.\n"
    "    Check(StrictConditionsEqual(duplicatedBoth, 2, duplicatedBoth, 2),\n"
    "          \"DUPLICATES_BOTH_SIDES_ARE_ACCEPTED_BY_FIX6\");"
)
NEW_DUPLICATE_TEST = (
    "    // FIX7 must reject mirrored duplicate field keys (original FIX6 accepted).\n"
    "    Check(!StrictConditionsEqual(duplicatedBoth, 2, duplicatedBoth, 2),\n"
    "          \"DUPLICATES_BOTH_SIDES_REJECTED_FIX7\");"
)
EXTRA_MOCK_CASES = r'''
    // Duplicates are a field-key property, not merely equal-value copies.
    FWPM_FILTER_CONDITION0 sameFieldDifferentValues[2] = {
        V16(3, 7898), V16(3, 7899)
    };
    Check(!StrictConditionsEqual(sameFieldDifferentValues, 2,
                                 sameFieldDifferentValues, 2),
          "DUPLICATE_FIELD_DIFFERENT_VALUES_DENIED");
    FWPM_FILTER_CONDITION0 sameFieldDifferentMatch[2] = {
        V32(2, 0x7F000001u), V32(2, 0x7F000001u, FWP_MATCH_EQUAL)
    };
    Check(!StrictConditionsEqual(sameFieldDifferentMatch, 2,
                                 sameFieldDifferentMatch, 2),
          "DUPLICATE_FIELD_DIFFERENT_MATCH_DENIED");
    FWPM_FILTER_CONDITION0 sameFieldDifferentType[2] = {
        V16(3, 7898), V8(3, 6)
    };
    Check(!StrictConditionsEqual(sameFieldDifferentType, 2,
                                 sameFieldDifferentType, 2),
          "DUPLICATE_FIELD_DIFFERENT_TYPE_DENIED");
    FWPM_FILTER_CONDITION0 actualDup[2] = {app, app};
    FWPM_FILTER_CONDITION0 expectedUnique[2] = {app, address};
    Check(!StrictConditionsEqual(actualDup, 2, expectedUnique, 2),
          "ONLY_ACTUAL_DUPLICATED_DENIED");
    Check(!StrictConditionsEqual(expectedUnique, 2, actualDup, 2),
          "ONLY_EXPECTED_DUPLICATED_DENIED");
    FWPM_FILTER_CONDITION0 triple[3] = {app, address, address};
    Check(!StrictConditionsEqual(triple, 3, triple, 3),
          "TRIPLE_WITH_DUPLICATE_DENIED");
    FWPM_FILTER_CONDITION0 quadruple[4] = {app, address, port, port};
    Check(!StrictConditionsEqual(quadruple, 4, quadruple, 4),
          "FOUR_WITH_DUPLICATE_DENIED");
    // The fix must not reject legitimate order-independent distinct fields.
    std::vector<FWPM_FILTER_CONDITION0> shuffled(expected, expected + 4);
    std::sort(shuffled.begin(), shuffled.end(),
              [](const FWPM_FILTER_CONDITION0& l,
                 const FWPM_FILTER_CONDITION0& r) {
                  return l.fieldKey.field < r.fieldKey.field;
              });
    unsigned permutations = 0;
    do {
        Check(StrictConditionsEqual(shuffled.data(), 4, expected, 4),
              "UNIQUE_FOUR_FIELDS_ALL_PERMUTATIONS");
        ++permutations;
    } while (std::next_permutation(
        shuffled.begin(), shuffled.end(),
        [](const FWPM_FILTER_CONDITION0& l,
           const FWPM_FILTER_CONDITION0& r) {
            return l.fieldKey.field < r.fieldKey.field;
        }));
    Check(permutations == 24, "ALL_24_UNIQUE_ORDERINGS_TESTED");
'''

def reviewed_fix7_text(original: str, candidate: str) -> str:
    """Exact bytes of every unchanged statement must match pinned FIX6."""
    if original.count(ANCHOR) != 1 or original.count("FIX6") < 2:
        raise ValueError("A79_ORIGINAL_COMPARATOR_ANCHOR_NOT_UNIQUE")
    proposed = original.replace("FIX6", "FIX7").replace(ANCHOR, APPROVED_DELTA)
    if candidate != proposed:
        raise ValueError("A79_FIX7_UNREVIEWED_CHANGE_OR_MISSING_GUARD")
    for forbidden in ("CNG_ENABLE_LAB_APPLY requires", "APPLY_DISABLED_IN_BUILD",
                      "FWPM_SESSION_FLAG_DYNAMIC", "RequireNoLiveNetworkAdapters",
                      "RequirePinnedProbeHash"):
        if forbidden not in candidate:
            raise ValueError("A79_REQUIRED_LAB_SAFETY_MARKER_MISSING")
    return candidate


def approved_mock_harness(harness: str) -> str:
    if harness.count(OLD_DUPLICATE_TEST) != 1:
        raise ValueError("A79_ORIGINAL_DUPLICATE_TEST_ANCHOR_CHANGED")
    harness = harness.replace(OLD_DUPLICATE_TEST, NEW_DUPLICATE_TEST)
    insert = '    std::cout << "A78_REAL_FIX6_APPID_AND_TYPED_MUTATIONS_TESTED'
    if harness.count(insert) != 1:
        raise ValueError("A79_MOCK_EXTENSION_ANCHOR_CHANGED")
    harness = harness.replace(insert, EXTRA_MOCK_CASES + "\n" + insert)
    harness = harness.replace("A78_", "A79_").replace("FIX6", "FIX7")
    # Replace the ENTIRE line, not a substring: otherwise two leading
    # comment markers leave the first extracted C++ function commented out.
    harness = harness.replace(
        "// A79_INSERT_PINNED_FIX7_COMPARATORS_VERBATIM", INJECTION_MARKER
    )
    # Preserve accurate attribution to the original FIX6 weakness and do
    # not retain A7.8's now-inverted "duplicate accepted" status message.
    harness = harness.replace("original FIX7 accepted", "original FIX6 accepted")
    harness = harness.replace(
        "A79_LIMITATION_DUPLICATED_BOTH_SIDES_ACCEPTED",
        "A79_DUPLICATED_FIELDS_ON_BOTH_SIDES_DENIED"
    )
    harness = harness.replace("A7.8: independent", "A7.9: independent")
    return harness


def main() -> int:
    original = verified_fix6_text(FIX6.read_bytes())
    candidate = reviewed_fix7_text(original, FIX7.read_text(encoding="utf-8"))
    body = make_mock_translation_unit(candidate,
                                      approved_mock_harness(HARNESS.read_text(encoding="utf-8")))
    if "FwpmFilterAdd0" in body or "FwpmEngineOpen0" in body or "wmain(" in body:
        raise ValueError("A79_CANNOT_COMPILE_A_WINDOWS_WFP_WRITER")
    print("A79_PINNED_FIX6_SOURCE_AND_EXACT_REVIEWED_FIX7_DELTA_VERIFIED", flush=True)
    print("A79_FIX7_SHA256=" + hashlib.sha256(candidate.encode("utf-8")).hexdigest().upper(), flush=True)
    print("A79_ONLY_TWO_REAL_FIX7_COMPARATORS_EXTRACTED", flush=True)
    with tempfile.TemporaryDirectory(prefix="cng-a79-offline-mock-only-") as d:
        temp = Path(d)
        source = temp / "fix7-pure-comparators.cpp"
        binary = temp / "fix7-pure-comparators"
        source.write_text(body, encoding="utf-8")
        subprocess.run(["g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-pedantic", str(source), "-o", str(binary)],
                       check=True, timeout=45)
        print("A79_ONLY_LINUX_CPP_MOCK_COMPILED", flush=True)
        subprocess.run([str(binary)], check=True, timeout=10)
    print("A79_FIX7_DUPLICATE_FIELDS_DENIED_NO_WRITER_RAN", flush=True)
    print("A79_PRODUCTION_AUTHORIZED=False", flush=True)
    return 0

if __name__ == "__main__":
    sys.exit(main())

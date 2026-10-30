"""Verify reported O322 aggregate serialization, not raw Guest WFP state."""
import hashlib
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
FIX = HERE / "a750o322_reported_aggregate_fixture.json"
RESULT = HERE / "A750O322-CANONICAL-POLICY-STATE-DIGEST-RESULT-2026-10-29.md"
MANIFEST = HERE / "a732_wfp_guest_approval_manifest.json"

NAMES_COUNTS = (
    ("filters", 498), ("providers", 13),
    ("providercontexts", 335), ("layers", 99),
    ("callouts", 90), ("sublayers", 22),
)


def reported_aggregate(collections, option_sha256):
    rows = [
        "{}|{}|{}".format(c["name"], c["count"], c["sha256"])
        for c in collections
    ]
    rows.append("netevents|{}".format(option_sha256))
    return hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest().upper()


class O322ReportedAggregateBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = json.loads(FIX.read_text(encoding="utf-8"))
        cls.original = RESULT.read_text(encoding="utf-8")
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def test_reported_section_names_and_counts_are_ordered(self):
        self.assertEqual(
            tuple((x["name"], x["count"]) for x in self.f["collections"]),
            NAMES_COUNTS,
        )
        for item in self.f["collections"]:
            self.assertRegex(item["sha256"], r"^[0-9A-F]{64}$")
            self.assertIn(item["sha256"], self.original)

    def test_exact_documented_aggregate_recomputes(self):
        self.assertEqual(self.f["schema"], "CNG_A750O322_REPORTED_AGGREGATE_V1")
        expected = "5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473"
        self.assertEqual(self.f["reported_aggregate_sha256"], expected)
        self.assertEqual(
            reported_aggregate(self.f["collections"],
                               self.f["single_later_netevents_option_sha256"]),
            expected,
        )
        self.assertIn(expected, self.original)

    def test_serialization_changes_are_detectable(self):
        expected = self.f["reported_aggregate_sha256"]
        collections = self.f["collections"]
        option = self.f["single_later_netevents_option_sha256"]
        changes = []
        changes.append(list(reversed(collections)))
        changes.append(collections[:-1])
        changes.append([{**collections[0], "count": 499}, *collections[1:]])
        changes.append([
            {**collections[0], "sha256": "0" * 64},
            *collections[1:],
        ])
        for changed in changes:
            with self.subTest(changed):
                self.assertNotEqual(reported_aggregate(changed, option), expected)
        self.assertNotEqual(reported_aggregate(collections, "1" * 64), expected)

    def test_raw_snapshot_hashes_differ_despite_canonical_equality(self):
        f = self.f
        self.assertEqual(f["snapshot_bytes_each"], 1782883)
        self.assertNotEqual(f["snapshot_one_raw_sha256"],
                            f["snapshot_two_raw_sha256"])
        for digest in (f["snapshot_one_raw_sha256"],
                       f["snapshot_two_raw_sha256"]):
            self.assertIn(digest, self.original)

    def test_option_timing_and_full_state_boundary(self):
        f = self.f
        self.assertTrue(f["option_fingerprint_same_later_query_used_for_both_snapshots"])
        for key in ("proves_full_wfp_runtime_state",
                    "proves_post_write_six_key_absence",
                    "fresh_prewrite_baseline_for_approved_writer",
                    "approved_as_manifest_baseline_guest_wfp_state_hash"):
            self.assertFalse(f[key])

    def test_cannot_use_digest_to_populate_approval_manifest(self):
        m = self.manifest
        self.assertIsNone(m["rollback"]["baseline_guest_wfp_state_hash"])
        self.assertIsNone(m["rollback"]["recovery_guest_wfp_state_hash"])
        self.assertEqual(m["authorization"]["state"], "NOT_GRANTED")
        self.assertFalse(m["authorization"]["automatic_execution_allowed"])

    def test_source_report_exists_without_reconstructing_raw_guest_xml(self):
        self.assertIn("CanonicalPolicyObjectStateDigestsEqual=True", self.original)
        self.assertIn("not", self.original.lower())
        self.assertIn(
            self.f["single_later_netevents_option_sha256"], self.original
        )


if __name__ == "__main__":
    unittest.main()

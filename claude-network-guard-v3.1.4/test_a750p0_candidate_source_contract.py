"""Static source-contract tests for the A750 P0 not-ready candidate.

These tests only read repository text. They never compile the writer macro,
invoke WFP, start a VM, launch probes, or change network/diagnostic settings.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest

HERE = Path(__file__).parent
CANDIDATE = HERE / "wfp_lab" / "CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp"
FIX11 = HERE / "wfp_lab" / "CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp"
MANIFEST = HERE / "a732_wfp_guest_approval_manifest.json"
P0G1_RESULT = HERE / "A750P0G1-ACTUAL-HOST-GUEST-RESULT-2026-10-29.md"
P0_SPEC = HERE / "A750P0-FIX11-CORRECTION-SPEC-2026-10-29.md"

FIX11_SHA256 = "FC56C2F6D2D28B001615EAF2375ABD5C8A5395D31968D6EFE0C68789309E6596"
CANDIDATE_SHA256 = "375F6EFFF5352F1C0DC7F1307221E29A673B3184C9A955D20C896F0C30888288"
MANIFEST_SHA256 = "2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34"
TARGET_EXE_SHA256 = "9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF"
NONTARGET_EXE_SHA256 = "E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE"
TARGET_APPID_SHA256 = "B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802"
NONTARGET_APPID_SHA256 = "8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


class A750P0CandidateSourceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = CANDIDATE.read_text(encoding="utf-8")
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        cls.result = P0G1_RESULT.read_text(encoding="utf-8")
        cls.spec = P0_SPEC.read_text(encoding="utf-8")

    def test_historical_fix11_is_unchanged(self):
        self.assertEqual(sha256(FIX11), FIX11_SHA256)

    def test_corrected_candidate_source_hash_is_pinned(self):
        self.assertEqual(sha256(CANDIDATE), CANDIDATE_SHA256)

    def test_approval_manifest_is_unchanged_and_not_granted(self):
        self.assertEqual(sha256(MANIFEST), MANIFEST_SHA256)
        auth = self.manifest["authorization"]
        self.assertEqual(auth["state"], "NOT_GRANTED")
        self.assertIsNone(auth["decision_token"])
        self.assertIsNone(auth["scope_digest"])
        self.assertIsNone(auth["authorizing_human"])
        self.assertIs(auth["explicit_case_by_case_permission"], False)
        self.assertIs(auth["automatic_execution_allowed"], False)

    def test_writer_build_is_compile_blocked_until_missing_gates_are_done(self):
        guard = (
            "#if defined(CNG_ENABLE_LAB_APPLY)\n"
            "#error CNG_A750P0_WRITER_NOT_READY:"
        )
        self.assertIn(guard, self.source)
        self.assertIn("three-phase target/non-target/recovered matrix", self.source)
        self.assertIn("independent hard-deadline supervisor", self.source)
        self.assertIn("HARD_DEADLINE_UNVERIFIED", self.spec)

    def test_old_temp_path_and_old_probe_pin_are_gone(self):
        self.assertNotIn("GetTempPathW", self.source)
        self.assertNotIn("CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E", self.source)
        self.assertIn("CNG-A750-ReadOnlyBuild", self.source)
        self.assertIn("CNG-A750L-NonTarget-L1", self.source)
        self.assertIn(TARGET_EXE_SHA256, self.source)
        self.assertIn(NONTARGET_EXE_SHA256, self.source)

    def test_backslash_character_literals_are_well_formed(self):
        # A C++ wide character literal needs an escaped single backslash, not
        # a two-character backslash sequence that would be a multichar literal.
        self.assertIn("L'" + "\\\\" + "'", self.source)
        self.assertNotIn("L'" + "\\\\\\\\" + "'", self.source)

    def test_both_exact_appid_fingerprints_are_pinned(self):
        self.assertIn(TARGET_APPID_SHA256, self.source)
        self.assertIn(NONTARGET_APPID_SHA256, self.source)
        self.assertIn("kExpectedTargetAppIdBytes = 184", self.source)
        self.assertIn("kExpectedNonTargetAppIdBytes = 196", self.source)
        self.assertIn("CryptHashData(crypto.hash, appId->data, appId->size, 0)", self.source)
        self.assertIn("RequirePinnedAppId(s.appId", self.source)
        self.assertIn("RequirePinnedAppId(s.nonTargetAppId", self.source)

    def test_fixed_provider_sublayer_and_four_filter_keys_exist(self):
        for token in (
            "kProviderKey", "kSublayerKey", "kFilterV4AddressKey",
            "kFilterV4PortKey", "kFilterV4ProtocolKey", "kFilterV6Key",
            "FwpmProviderAdd0", "FwpmSubLayerAdd0",
            "filter.filterKey = filterKey",
            "filter.providerKey = const_cast<GUID*>(&providerKey)",
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.source)

    def test_collision_queries_accept_only_typed_not_found_codes(self):
        for token in (
            "FwpmProviderGetByKey0", "FWP_E_PROVIDER_NOT_FOUND",
            "FwpmSubLayerGetByKey0", "FWP_E_SUBLAYER_NOT_FOUND",
            "FwpmFilterGetByKey0", "FWP_E_FILTER_NOT_FOUND",
            "A750P0_ABORT_PROVIDER_GUID_COLLISION",
            "A750P0_ABORT_SUBLAYER_GUID_COLLISION",
            "A750P0_ABORT_FILTER_GUID_COLLISION",
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.source)

    def test_readback_checks_keys_provider_relation_and_object_absence(self):
        for token in (
            "expectedFilterKey", "expectedProviderKey", "providerDataEmpty",
            "rawContextEmpty", "RequireA750P0ProviderAndSublayerReadback",
            "RequireA750P0AllObjectsAbsentAfterClose",
            "A750P0_DYNAMIC_SESSION_CLOSED_AND_SIX_KEYS_ABSENT=True",
        ):
            with self.subTest(token=token):
                self.assertIn(token, self.source)

    def test_file_handles_remain_pinned_and_paths_reject_reparse_ancestors(self):
        self.assertIn("FILE_SHARE_READ", self.source)
        self.assertIn("ScopedHandle& targetPinned", self.source)
        self.assertIn("ScopedHandle& nonTargetPinned", self.source)
        self.assertIn("RequireNoReparseAncestors(path)", self.source)
        self.assertIn("RequireNoReparseAncestors(nonTargetPath)", self.source)

    def test_real_p0g1_evidence_is_recorded_but_not_overclaimed(self):
        self.assertIn("A750P0G1_PREFLIGHT_COMPLETED=True", self.result)
        self.assertIn("All six candidate GUIDs had zero occurrences", self.result)
        self.assertIn("WFP policy writes: `0`", self.result)
        self.assertIn("does not authorize any write", self.result)
        self.assertIn("prove collision absence in a fresh live WFP inventory", self.result)

    def test_candidate_remains_not_ready_and_not_authorized(self):
        self.assertIn("CNG_A750P0_WRITER_NOT_READY", self.source)
        self.assertIn("NOT READY", self.source)
        self.assertIn("authorization.state=NOT_GRANTED", self.spec)
        self.assertIn("PRODUCTION NO-GO", self.spec)


if __name__ == "__main__":
    unittest.main()

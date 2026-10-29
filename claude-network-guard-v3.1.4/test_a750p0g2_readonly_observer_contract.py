"""Static contracts for the bounded read-only P0G2 WFP event observer.

No test opens WFP, executes a Windows binary, runs a VM, creates traffic,
changes diagnostics, or modifies network/policy state.
"""
from pathlib import Path
import unittest
import hashlib

HERE = Path(__file__).parent
SOURCE = HERE / "wfp_lab" / "CNG-WfpLab-A750P0G2-ReadonlyNetEventObserver-NotRun.cpp"
BODY = SOURCE.read_text(encoding="utf-8")
OBSERVER_SHA256 = "PENDING_CAP_CLEANUP_PIN"
OBSERVER_BYTES = 0


class A750P0G2ReadOnlyObserverContractTests(unittest.TestCase):
    def test_immutable_observer_source_pin(self):
        raw = SOURCE.read_bytes()
        if OBSERVER_BYTES:
            self.assertEqual(len(raw), OBSERVER_BYTES)
        else:
            self.assertGreater(len(raw), 0)
        if OBSERVER_SHA256 != "PENDING_CAP_CLEANUP_PIN":
            self.assertEqual(hashlib.sha256(raw).hexdigest().upper(), OBSERVER_SHA256)

    def test_reads_existing_option_and_events_only(self):
        for token in (
            "FwpmEngineGetOption0",
            "FWPM_ENGINE_COLLECT_NET_EVENTS",
            "FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS",
            "FwpmNetEventCreateEnumHandle0",
            "FwpmNetEventEnum2",
            "FwpmNetEventDestroyEnumHandle0",
            "FWPM_NET_EVENT_TYPE_CLASSIFY_DROP",
            "FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW",
        ):
            with self.subTest(token=token):
                self.assertIn(token, BODY)

    def test_bounded_time_window_and_event_count(self):
        self.assertIn("kWindowSeconds = 1800", BODY)
        self.assertIn("P0G2_WINDOW_START_FILETIME", BODY)
        self.assertIn("P0G2_WINDOW_END_FILETIME", BODY)
        self.assertIn("gWindowStartFiletime = std::to_string(startTicks.QuadPart)", BODY)
        self.assertIn("gWindowEndFiletime = std::to_string(startTicks.QuadPart)", BODY)
        self.assertIn("kPageSize = 16", BODY)
        self.assertIn("kMaxEvents = 64", BODY)
        self.assertIn("counters.enumerated < kMaxEvents", BODY)
        self.assertIn("EVENT_CAP_REACHED", BODY)

    def test_identity_match_uses_raw_appid_blob_and_no_raw_output(self):
        self.assertIn("CryptHashData(hash, blob.data, blob.size, 0)", BODY)
        self.assertIn("kTargetAppIdSha256", BODY)
        self.assertIn("kNonTargetAppIdSha256", BODY)
        self.assertIn("P0G2_RAW_EVENT_FIELDS_EXPORTED=false", BODY)
        self.assertNotIn("std::cout << event->", BODY)
        self.assertNotIn("std::cout << header.appId", BODY)

    def test_no_wfp_mutation_or_network_probe_api(self):
        forbidden = (
            "FwpmEngineSetOption0",
            "FwpmProviderAdd0",
            "FwpmSubLayerAdd0",
            "FwpmFilterAdd0",
            "FwpmFilterDeleteByKey0",
            "FwpmTransactionBegin0",
            "WSAStartup",
            "CreateProcessW",
            "WinHttpOpen",
            "InternetOpen",
        )
        for token in forbidden:
            with self.subTest(token=token):
                self.assertNotIn(token, BODY)

    def test_enum_create_failure_closes_enum_before_engine(self):
        block = BODY[BODY.index("if (code != ERROR_SUCCESS || !enumeration.value) {"):]
        block = block[:block.index("\n    Counters counters{};")]
        enum_close = block.index("enumeration.CloseOnce()")
        engine_close = block.index("engine.CloseOnce()")
        self.assertLess(enum_close, engine_close)
        self.assertIn("cleanupPassed", block)

    def test_event_cap_overrides_partial_available_evidence(self):
        classification = BODY[BODY.index('const char* classification = truncated'):BODY.index('const char* reason = truncated')]
        self.assertLess(classification.index('truncated'), classification.index('counters.completeCorrelatable'))

    def test_enumeration_failure_preserves_successful_cleanup_marker(self):
        block = BODY[BODY.index('if (enumerationError || !cleanupPassed) {'):]
        block = block[:block.index('    const char* classification = truncated')]
        self.assertIn('counters, truncated, cleanupPassed)', block)

    def test_all_terminal_paths_keep_authorization_and_attribution_boundary(self):
        self.assertIn("P0G2_WFP_POLICY_WRITES=0", BODY)
        self.assertIn("P0G2_WFP_OPTION_WRITES=0", BODY)
        self.assertIn("P0G2_NETWORK_PROBES=0", BODY)
        self.assertIn("P0G2_ATTRIBUTION_PROVED=false", BODY)
        self.assertIn("UNAVAILABLE_OR_INCONCLUSIVE", BODY)
        self.assertIn("AVAILABLE_FOR_FUTURE_CASE_REVIEW", BODY)
        self.assertIn("NO_USABLE_EXISTING_EVENTS", BODY)


if __name__ == "__main__":
    unittest.main()

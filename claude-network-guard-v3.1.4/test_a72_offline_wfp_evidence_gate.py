"""A7.2 offline synthetic WFP evidence quality tests (NO WFP calls)."""
import unittest
from dataclasses import replace

from a72_offline_wfp_evidence_gate import (
    BLOCK, INDEXED_READBACK_FLAG, SIMULATED_APP_ID, SIMULATED_SUBLAYER,
    V4, V6, Assessment, Condition, DropEvent, Evidence,
    FilterReadback, Probe, Role, assess, fix5_reported_evidence,
    synthetic_full_evidence,
)


class A72EvidenceGateTests(unittest.TestCase):
    def setUp(self):
        self.complete = synthetic_full_evidence()

    def assertNeverHostAuthorized(self, result: Assessment):
        self.assertFalse(result.host_mutation_authorized)
        self.assertFalse(result.production_authorized)
        self.assertFalse(result.exhaustive_wfp_cleanup_proven)
        self.assertFalse(result.real_world_event_authenticity_proven)

    def filterChange(self, role, **changes):
        filters = tuple(replace(f, **changes) if f.role is role else f
                        for f in self.complete.filters)
        return replace(self.complete, filters=filters)

    def eventChange(self, case_name, **changes):
        events = tuple(replace(e, **changes) if e.case_name == case_name else e
                       for e in self.complete.drop_events)
        return replace(self.complete, drop_events=events)

    def test_reported_fix5_is_metadata_only_not_full_conditions(self):
        result = assess(fix5_reported_evidence())
        self.assertTrue(result.metadata_readback_ok)
        self.assertFalse(result.full_conditions_readback_ok)
        self.assertTrue(result.active_probe_behavior_matches)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertFalse(result.nonloopback_case_covered)
        self.assertTrue(result.name_marker_search_clean)
        self.assertIn("NONLOOPBACK_IPV4_CASE_NOT_RUN", result.gaps)
        self.assertIn("CONDITION_VALUES_UNREAD:NOT_LOOPBACK_V4", result.gaps)
        self.assertIn("DROP_FILTER_ATTRIBUTION_NOT_OBSERVED:TCP4-Block-7899",
                      result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_fixture_has_six_case_coverage_and_four_role_readback(self):
        self.assertEqual(len(self.complete.filters), 4)
        self.assertEqual(len(self.complete.probes), 6)
        self.assertEqual(len(self.complete.drop_events), 5)
        self.assertEqual(len({event.filter_id for event in self.complete.drop_events}), 4)

    def test_complete_synthetic_evidence_is_consistent_but_never_real(self):
        result = assess(self.complete)
        self.assertTrue(result.metadata_readback_ok)
        self.assertTrue(result.full_conditions_readback_ok)
        self.assertTrue(result.active_probe_behavior_matches)
        self.assertTrue(result.observed_drop_attribution_ok)
        self.assertTrue(result.nonloopback_case_covered)
        self.assertTrue(result.name_marker_search_clean)
        self.assertEqual(result.gaps, ())
        self.assertNeverHostAuthorized(result)

    def test_readback_omits_condition_values(self):
        result = assess(self.filterChange(Role.ALL_IPV6, condition_values=None))
        self.assertTrue(result.metadata_readback_ok)
        self.assertFalse(result.full_conditions_readback_ok)
        self.assertIn("CONDITION_VALUES_UNREAD:ALL_IPV6", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_condition_order_is_irrelevant(self):
        original = next(f for f in self.complete.filters if f.role is Role.NOT_TCP_V4)
        result = assess(self.filterChange(
            Role.NOT_TCP_V4, condition_values=tuple(reversed(original.condition_values))
        ))
        self.assertTrue(result.full_conditions_readback_ok)
        self.assertEqual(result.gaps, ())
        self.assertNeverHostAuthorized(result)

    def test_changed_app_id_blob_token_is_not_a_match(self):
        conditions = (
            Condition("FWPM_CONDITION_ALE_APP_ID", "FWP_MATCH_EQUAL",
                      "FWP_BYTE_BLOB_TYPE", "OTHER_APP_TOKEN"),
        )
        result = assess(self.filterChange(Role.ALL_IPV6, condition_values=conditions))
        self.assertFalse(result.full_conditions_readback_ok)
        self.assertIn("CONDITION_SEMANTICS_MISMATCH:ALL_IPV6", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_bad_condition_match_operator_fails(self):
        original = next(f for f in self.complete.filters if f.role is Role.WRONG_PORT_V4)
        conditions = (
            original.condition_values[0],
            replace(original.condition_values[1], match="FWP_MATCH_EQUAL"),
        )
        result = assess(self.filterChange(Role.WRONG_PORT_V4, condition_values=conditions))
        self.assertIn("CONDITION_SEMANTICS_MISMATCH:WRONG_PORT_V4", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_bad_condition_type_fails(self):
        original = next(f for f in self.complete.filters if f.role is Role.NOT_TCP_V4)
        conditions = (
            original.condition_values[0],
            replace(original.condition_values[1], value_type="FWP_UINT32"),
        )
        result = assess(self.filterChange(Role.NOT_TCP_V4, condition_values=conditions))
        self.assertIn("CONDITION_SEMANTICS_MISMATCH:NOT_TCP_V4", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_wrong_loopback_condition_value_fails(self):
        original = next(f for f in self.complete.filters if f.role is Role.NOT_LOOPBACK_V4)
        conditions = (
            original.condition_values[0],
            replace(original.condition_values[1], value="0x7F000002"),
        )
        result = assess(self.filterChange(Role.NOT_LOOPBACK_V4, condition_values=conditions))
        self.assertIn("CONDITION_SEMANTICS_MISMATCH:NOT_LOOPBACK_V4", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_duplicate_app_condition_cannot_replace_port_condition(self):
        original = next(f for f in self.complete.filters if f.role is Role.WRONG_PORT_V4)
        conditions = (original.condition_values[0], original.condition_values[0])
        result = assess(self.filterChange(Role.WRONG_PORT_V4, condition_values=conditions))
        self.assertIn("CONDITION_SEMANTICS_MISMATCH:WRONG_PORT_V4", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_wrong_condition_count_invalidates_meta(self):
        result = assess(self.filterChange(Role.ALL_IPV6, condition_count=2))
        self.assertFalse(result.metadata_readback_ok)
        self.assertFalse(result.full_conditions_readback_ok)
        self.assertIn("METADATA_MISMATCH:ALL_IPV6", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_wrong_action_invalidates_meta(self):
        result = assess(self.filterChange(Role.NOT_TCP_V4, action="FWP_ACTION_PERMIT"))
        self.assertFalse(result.metadata_readback_ok)
        self.assertNeverHostAuthorized(result)

    def test_wrong_sublayer_invalidates_meta(self):
        result = assess(self.filterChange(Role.WRONG_PORT_V4, sublayer="OTHER_SUBLAYER"))
        self.assertFalse(result.metadata_readback_ok)
        self.assertNeverHostAuthorized(result)

    def test_wrong_layer_invalidates_meta(self):
        result = assess(self.filterChange(Role.ALL_IPV6, layer=V4))
        self.assertFalse(result.metadata_readback_ok)
        self.assertIn("METADATA_MISMATCH:ALL_IPV6", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_indexed_flag_is_allowed(self):
        result = assess(self.complete)
        self.assertTrue(result.metadata_readback_ok)
        self.assertEqual(INDEXED_READBACK_FLAG, 0x40)

    def test_zero_flags_readback_is_allowed(self):
        result = assess(self.filterChange(Role.NOT_TCP_V4, flags=0))
        self.assertTrue(result.metadata_readback_ok)
        self.assertNeverHostAuthorized(result)

    def test_disabled_extra_flag_fails(self):
        result = assess(self.filterChange(Role.NOT_TCP_V4, flags=0x40 | 0x20))
        self.assertFalse(result.metadata_readback_ok)
        self.assertNeverHostAuthorized(result)

    def test_unknown_extra_flag_fails(self):
        result = assess(self.filterChange(Role.NOT_TCP_V4, flags=0x40 | 0x80000000))
        self.assertFalse(result.metadata_readback_ok)
        self.assertNeverHostAuthorized(result)

    def test_duplicate_filter_id_fails(self):
        changed = self.filterChange(Role.ALL_IPV6, filter_id=101)
        result = assess(changed)
        self.assertFalse(result.metadata_readback_ok)
        self.assertIn("DUPLICATE_OR_INVALID_FILTER_ID", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_invalid_filter_id_fails(self):
        result = assess(self.filterChange(Role.ALL_IPV6, filter_id=0))
        self.assertFalse(result.metadata_readback_ok)
        self.assertNeverHostAuthorized(result)

    def test_missing_filter_role_fails(self):
        changed = replace(self.complete, filters=self.complete.filters[:-1])
        result = assess(changed)
        self.assertFalse(result.metadata_readback_ok)
        self.assertFalse(result.full_conditions_readback_ok)
        self.assertIn("MISSING_OR_EXTRA_FILTER_ROLE", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_duplicate_filter_role_fails(self):
        changed = replace(self.complete,
                          filters=self.complete.filters + (self.complete.filters[0],))
        result = assess(changed)
        self.assertFalse(result.metadata_readback_ok)
        self.assertIn("DUPLICATE_FILTER_ROLE", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_duplicate_filter_id_with_consistent_events_is_not_attributed(self):
        # Without the metadata gate, this forged one-to-many mapping looked OK.
        changed = self.filterChange(Role.ALL_IPV6, filter_id=101)
        events = tuple(
            replace(e, filter_id=101)
            if e.case_name in ("TCP6-Block-7898", "UDP6-Block-7898") else e
            for e in changed.drop_events
        )
        result = assess(replace(changed, drop_events=events))
        self.assertFalse(result.metadata_readback_ok)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertIn("DROP_ATTRIBUTION_FILTER_MAP_NOT_TRUSTWORTHY", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_wrong_filter_action_cannot_be_attributed_as_block(self):
        # Matching event IDs cannot prove a declared PERMIT rule was our BLOCK.
        result = assess(self.filterChange(
            Role.WRONG_PORT_V4, action="FWP_ACTION_PERMIT"
        ))
        self.assertFalse(result.metadata_readback_ok)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertIn("DROP_ATTRIBUTION_FILTER_MAP_NOT_TRUSTWORTHY", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_duplicate_filter_role_with_matching_events_is_not_attributed(self):
        changed = replace(self.complete, filters=(
            self.complete.filters + (self.complete.filters[0],)
        ))
        result = assess(changed)
        self.assertFalse(result.metadata_readback_ok)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertIn("DROP_ATTRIBUTION_FILTER_MAP_NOT_TRUSTWORTHY", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_drop_event_without_filter_id_is_unattributed(self):
        changed = self.eventChange("TCP4-Block-7899", filter_id=None)
        result = assess(changed)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertIn("DROP_FILTER_ATTRIBUTION_MISMATCH:TCP4-Block-7899", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_drop_event_with_wrong_filter_id_is_unattributed(self):
        changed = self.eventChange("TCP4-Block-7899", filter_id=103)
        result = assess(changed)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertNeverHostAuthorized(result)

    def test_drop_event_with_wrong_layer_is_unattributed(self):
        changed = self.eventChange("TCP6-Block-7898", layer=V4)
        result = assess(changed)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertNeverHostAuthorized(result)

    def test_event_without_app_identity_is_unattributed(self):
        changed = self.eventChange("TCP4-Block-7899", app_identity=None)
        result = assess(changed)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertNeverHostAuthorized(result)

    def test_event_from_wrong_app_identity_is_unattributed(self):
        changed = self.eventChange("TCP4-Block-7899",
                                   app_identity="ANOTHER_APP")
        result = assess(changed)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertNeverHostAuthorized(result)

    def test_event_outside_case_window_is_unattributed(self):
        changed = self.eventChange("TCP4-Block-7899", within_case_window=False)
        result = assess(changed)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertNeverHostAuthorized(result)

    def test_missing_drop_event_cannot_be_replaced_by_failed_probe(self):
        changed = replace(self.complete, drop_events=self.complete.drop_events[1:])
        result = assess(changed)
        self.assertTrue(result.active_probe_behavior_matches)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertIn("DROP_FILTER_ATTRIBUTION_NOT_OBSERVED:TCP4-Block-7899",
                      result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_duplicate_drop_event_is_ambiguous(self):
        changed = replace(
            self.complete,
            drop_events=self.complete.drop_events + (self.complete.drop_events[0],),
        )
        result = assess(changed)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertIn("DROP_FILTER_ATTRIBUTION_AMBIGUOUS:TCP4-Block-7899", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_extra_allow_case_drop_event_is_rejected(self):
        changed = replace(
            self.complete,
            drop_events=self.complete.drop_events + (
                DropEvent("TCP4-Allow-7898", 102, V4, SIMULATED_APP_ID, True),
            ),
        )
        result = assess(changed)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertIn("UNEXPECTED_OR_ALLOW_CASE_DROP_EVENT:TCP4-Allow-7898",
                      result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_missing_nonloopback_does_not_erase_five_good_behavior_results(self):
        changed = replace(
            self.complete,
            probes=self.complete.probes[:-1],
            drop_events=self.complete.drop_events[:-1],
        )
        result = assess(changed)
        self.assertTrue(result.active_probe_behavior_matches)
        self.assertFalse(result.nonloopback_case_covered)
        self.assertFalse(result.observed_drop_attribution_ok)
        self.assertNeverHostAuthorized(result)

    def test_wrong_probe_exit_is_behavior_mismatch(self):
        probes = tuple(replace(p, actual_exit=0)
                       if p.case_name == "UDP4-Block-7898" else p
                       for p in self.complete.probes)
        result = assess(replace(self.complete, probes=probes))
        self.assertFalse(result.active_probe_behavior_matches)
        self.assertIn("BEHAVIOR_MISMATCH:UDP4-Block-7898", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_wrong_declared_expected_exit_is_behavior_mismatch(self):
        probes = tuple(replace(p, expected_exit=0)
                       if p.case_name == "UDP4-Block-7898" else p
                       for p in self.complete.probes)
        result = assess(replace(self.complete, probes=probes))
        self.assertFalse(result.active_probe_behavior_matches)
        self.assertNeverHostAuthorized(result)

    def test_unexpected_probe_is_never_accepted_as_coverage(self):
        changed = replace(
            self.complete,
            probes=self.complete.probes + (Probe("OTHER", 0, 0),),
        )
        result = assess(changed)
        self.assertFalse(result.active_probe_behavior_matches)
        self.assertIn("UNEXPECTED_PROBE:OTHER", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_duplicate_probe_fails(self):
        changed = replace(
            self.complete, probes=self.complete.probes + (self.complete.probes[0],)
        )
        result = assess(changed)
        self.assertFalse(result.active_probe_behavior_matches)
        self.assertIn("DUPLICATE_PROBE:TCP4-Allow-7898", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_session_close_missing_is_a_gap(self):
        result = assess(replace(self.complete, session_closed=False))
        self.assertIn("DYNAMIC_SESSION_CLOSE_NOT_OBSERVED", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_named_markers_remaining_is_a_gap(self):
        result = assess(replace(self.complete, named_marker_count=1))
        self.assertFalse(result.name_marker_search_clean)
        self.assertIn("NAMED_MARKER_SEARCH_NOT_CLEAN_OR_UNKNOWN", result.gaps)
        self.assertNeverHostAuthorized(result)

    def test_unknown_marker_count_is_not_silently_zero(self):
        result = assess(replace(self.complete, named_marker_count=None))
        self.assertFalse(result.name_marker_search_clean)
        self.assertNeverHostAuthorized(result)

    def test_cleanup_name_search_never_proves_exhaustive_object_absence(self):
        result = assess(self.complete)
        self.assertTrue(result.name_marker_search_clean)
        self.assertFalse(result.exhaustive_wfp_cleanup_proven)
        self.assertNeverHostAuthorized(result)

    def test_simulated_events_never_prove_real_authenticity(self):
        result = assess(self.complete)
        self.assertTrue(result.observed_drop_attribution_ok)
        self.assertFalse(result.real_world_event_authenticity_proven)
        self.assertNeverHostAuthorized(result)

    def test_synthetic_app_identity_cannot_be_considered_host_app_id(self):
        self.assertEqual(self.complete.app_identity, SIMULATED_APP_ID)
        self.assertEqual(self.complete.sublayer, SIMULATED_SUBLAYER)
        self.assertNeverHostAuthorized(assess(self.complete))


if __name__ == "__main__":
    unittest.main()

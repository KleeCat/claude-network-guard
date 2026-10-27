"""A7.2 pure-Python, synthetic-only WFP evidence completeness gate.

NO Windows, WFP, network, file-system, shell or process APIs.
Inputs are explicit records. They do NOT prove authenticity of actual netevents.
Even a fully satisfying simulated record NEVER authorizes HOST changes.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


INDEXED_READBACK_FLAG = 0x40
SIMULATED_APP_ID = "PINNED_LAB_PROBE_APP_ID_OPAQUE_TOKEN"
SIMULATED_SUBLAYER = "CNG_ISOLATED_SUBLAYER_TOKEN"
V4 = "FWPM_LAYER_ALE_AUTH_CONNECT_V4"
V6 = "FWPM_LAYER_ALE_AUTH_CONNECT_V6"
BLOCK = "FWP_ACTION_BLOCK"


class Role(str, Enum):
    NOT_LOOPBACK_V4 = "NOT_LOOPBACK_V4"
    WRONG_PORT_V4 = "WRONG_PORT_V4"
    NOT_TCP_V4 = "NOT_TCP_V4"
    ALL_IPV6 = "ALL_IPV6"


@dataclass(frozen=True)
class Condition:
    field: str
    match: str
    value_type: str
    value: str


@dataclass(frozen=True)
class FilterReadback:
    """Observed in a report: condition_values=None means NOT inspected."""
    role: Role
    filter_id: int
    layer: str
    sublayer: str
    action: str
    flags: int
    condition_count: int
    condition_values: tuple[Condition, ...] | None = None


@dataclass(frozen=True)
class DropEvent:
    """Hypothetical normalized, privacy-redacted classify-drop evidence."""
    case_name: str
    filter_id: int | None
    layer: str | None
    app_identity: str | None
    within_case_window: bool


@dataclass(frozen=True)
class Probe:
    case_name: str
    expected_exit: int
    actual_exit: int


@dataclass(frozen=True)
class Evidence:
    filters: tuple[FilterReadback, ...]
    probes: tuple[Probe, ...]
    drop_events: tuple[DropEvent, ...]
    sublayer: str = SIMULATED_SUBLAYER
    app_identity: str = SIMULATED_APP_ID
    session_closed: bool = False
    named_marker_count: int | None = None


@dataclass(frozen=True)
class Assessment:
    metadata_readback_ok: bool
    full_conditions_readback_ok: bool
    active_probe_behavior_matches: bool
    observed_drop_attribution_ok: bool
    nonloopback_case_covered: bool
    name_marker_search_clean: bool
    gaps: tuple[str, ...]
    production_authorized: bool = False
    host_mutation_authorized: bool = False
    exhaustive_wfp_cleanup_proven: bool = False
    real_world_event_authenticity_proven: bool = False


def _expected_conditions(role: Role, app_identity: str) -> tuple[Condition, ...]:
    app = Condition("FWPM_CONDITION_ALE_APP_ID", "FWP_MATCH_EQUAL",
                    "FWP_BYTE_BLOB_TYPE", app_identity)
    if role is Role.NOT_LOOPBACK_V4:
        return (app, Condition("FWPM_CONDITION_IP_REMOTE_ADDRESS",
                               "FWP_MATCH_NOT_EQUAL", "FWP_UINT32", "0x7F000001"))
    if role is Role.WRONG_PORT_V4:
        return (app, Condition("FWPM_CONDITION_IP_REMOTE_PORT",
                               "FWP_MATCH_NOT_EQUAL", "FWP_UINT16", "7898"))
    if role is Role.NOT_TCP_V4:
        return (app, Condition("FWPM_CONDITION_IP_PROTOCOL",
                               "FWP_MATCH_NOT_EQUAL", "FWP_UINT8", "6"))
    if role is Role.ALL_IPV6:
        return (app,)
    raise ValueError("unknown filter role")


def _expected_layer(role: Role) -> str:
    return V6 if role is Role.ALL_IPV6 else V4


def _sorted_conditions(conditions: tuple[Condition, ...]) -> tuple[Condition, ...]:
    """Condition order does not matter, duplicate conditions still do."""
    return tuple(sorted(conditions, key=lambda c: (
        c.field, c.match, c.value_type, c.value,
    )))


# The non-loopback case was NOT run in FIX5. This sixth case is synthetic only.
REQUIRED_CASES = (
    ("TCP4-Allow-7898", 0, None),
    ("TCP4-Block-7899", 1, Role.WRONG_PORT_V4),
    ("UDP4-Block-7898", 1, Role.NOT_TCP_V4),
    ("TCP6-Block-7898", 1, Role.ALL_IPV6),
    ("UDP6-Block-7898", 1, Role.ALL_IPV6),
    ("TCP4-Block-NonLoopback", 1, Role.NOT_LOOPBACK_V4),
)


def assess(evidence: Evidence) -> Assessment:
    """Audit record completeness; NEVER claim live policy enforcement."""
    gaps: list[str] = []
    by_role: dict[Role, FilterReadback] = {}
    duplicate_role = False
    for filt in evidence.filters:
        if filt.role in by_role:
            duplicate_role = True
        by_role[filt.role] = filt
    if duplicate_role:
        gaps.append("DUPLICATE_FILTER_ROLE")
    if set(by_role) != set(Role):
        gaps.append("MISSING_OR_EXTRA_FILTER_ROLE")
    ids = [f.filter_id for f in evidence.filters]
    if len(set(ids)) != len(ids) or any(i <= 0 for i in ids):
        gaps.append("DUPLICATE_OR_INVALID_FILTER_ID")

    meta_ok = not gaps
    conditions_ok = True
    for role in Role:
        filt = by_role.get(role)
        if filt is None:
            conditions_ok = False
            continue
        expected_conditions = _expected_conditions(role, evidence.app_identity)
        correct_meta = (
            filt.layer == _expected_layer(role)
            and filt.sublayer == evidence.sublayer
            and filt.action == BLOCK
            and filt.flags & ~INDEXED_READBACK_FLAG == 0
            and filt.condition_count == len(expected_conditions)
        )
        if not correct_meta:
            gaps.append("METADATA_MISMATCH:" + role.value)
            meta_ok = False
        if filt.condition_values is None:
            gaps.append("CONDITION_VALUES_UNREAD:" + role.value)
            conditions_ok = False
        elif _sorted_conditions(filt.condition_values) != (
            _sorted_conditions(expected_conditions)
        ):
            gaps.append("CONDITION_SEMANTICS_MISMATCH:" + role.value)
            conditions_ok = False
    conditions_ok = conditions_ok and meta_ok

    by_probe: dict[str, Probe] = {}
    for probe in evidence.probes:
        if probe.case_name in by_probe:
            gaps.append("DUPLICATE_PROBE:" + probe.case_name)
        by_probe[probe.case_name] = probe

    behavior_ok = True
    # A classify-drop ID match cannot validate an ambiguous filterId/role map
    # or a filter with invalid metadata (layer, action, flags, or condition count).
    # Keep full condition-value readback independent: FIX5 never collected it.
    attribution_ok = meta_ok
    if not meta_ok:
        gaps.append("DROP_ATTRIBUTION_FILTER_MAP_NOT_TRUSTWORTHY")
    expected_names = {case[0] for case in REQUIRED_CASES}
    for probe in evidence.probes:
        if probe.case_name not in expected_names:
            gaps.append("UNEXPECTED_PROBE:" + probe.case_name)
            behavior_ok = False
            attribution_ok = False
    allowed_drop_names = {
        name for name, _, role in REQUIRED_CASES if role is not None
    }
    for event in evidence.drop_events:
        if event.case_name not in allowed_drop_names:
            gaps.append("UNEXPECTED_OR_ALLOW_CASE_DROP_EVENT:" + event.case_name)
            attribution_ok = False
    missing_nonloopback = "TCP4-Block-NonLoopback" not in by_probe
    if missing_nonloopback:
        gaps.append("NONLOOPBACK_IPV4_CASE_NOT_RUN")
    for name, expected_exit, expected_role in REQUIRED_CASES:
        probe = by_probe.get(name)
        if probe is None:
            if name != "TCP4-Block-NonLoopback":
                gaps.append("CASE_NOT_RUN:" + name)
                behavior_ok = False
            # A missing sixth, non-loopback test is an explicit *coverage*
            # gap; it does not invalidate the five actually observed exits.
            attribution_ok = False
            continue
        if probe.expected_exit != expected_exit or probe.actual_exit != expected_exit:
            gaps.append("BEHAVIOR_MISMATCH:" + name)
            behavior_ok = False
        if expected_role is None:
            # This is not evidence of an explicit WFP ALLOW filter.
            continue

        filt = by_role.get(expected_role)
        matching_events = [event for event in evidence.drop_events
                           if event.case_name == name]
        if len(matching_events) == 0:
            gaps.append("DROP_FILTER_ATTRIBUTION_NOT_OBSERVED:" + name)
            attribution_ok = False
        elif len(matching_events) != 1 or filt is None:
            gaps.append("DROP_FILTER_ATTRIBUTION_AMBIGUOUS:" + name)
            attribution_ok = False
        else:
            event = matching_events[0]
            if not (
                event.within_case_window
                and event.filter_id == filt.filter_id
                and event.layer == filt.layer
                and event.app_identity == evidence.app_identity
            ):
                gaps.append("DROP_FILTER_ATTRIBUTION_MISMATCH:" + name)
                attribution_ok = False

    if any(gap.startswith("DUPLICATE_PROBE:") for gap in gaps):
        behavior_ok = False
        attribution_ok = False

    if not evidence.session_closed:
        gaps.append("DYNAMIC_SESSION_CLOSE_NOT_OBSERVED")
    marker_search_clean = evidence.named_marker_count == 0
    if not marker_search_clean:
        gaps.append("NAMED_MARKER_SEARCH_NOT_CLEAN_OR_UNKNOWN")
    # A name search is NEVER a complete enumeration of all possible WFP objects.
    return Assessment(
        metadata_readback_ok=meta_ok,
        full_conditions_readback_ok=conditions_ok,
        active_probe_behavior_matches=behavior_ok,
        observed_drop_attribution_ok=attribution_ok,
        nonloopback_case_covered=not missing_nonloopback,
        name_marker_search_clean=marker_search_clean,
        gaps=tuple(gaps),
    )


def synthetic_full_evidence() -> Evidence:
    """A positive fixture. All data are invented; no real WFP action took place."""
    filter_ids = {Role.NOT_LOOPBACK_V4: 101,
                  Role.WRONG_PORT_V4: 102,
                  Role.NOT_TCP_V4: 103,
                  Role.ALL_IPV6: 104}
    filters = tuple(
        FilterReadback(role=role, filter_id=filter_ids[role],
                       layer=_expected_layer(role), sublayer=SIMULATED_SUBLAYER,
                       action=BLOCK, flags=INDEXED_READBACK_FLAG,
                       condition_count=len(_expected_conditions(role, SIMULATED_APP_ID)),
                       condition_values=_expected_conditions(role, SIMULATED_APP_ID))
        for role in Role
    )
    probes = tuple(
        Probe(case_name=name, expected_exit=expected_exit,
              actual_exit=expected_exit)
        for name, expected_exit, _ in REQUIRED_CASES
    )
    drops = tuple(
        DropEvent(case_name=name, filter_id=filter_ids[role],
                  layer=_expected_layer(role), app_identity=SIMULATED_APP_ID,
                  within_case_window=True)
        for name, _, role in REQUIRED_CASES if role is not None
    )
    return Evidence(filters=filters, probes=probes, drop_events=drops,
                    session_closed=True, named_marker_count=0)


def fix5_reported_evidence() -> Evidence:
    """2026-10-27 FIX5 console facts; unknown fields remain UNKNOWN.

    IMPORTANT: Original readback did not display semantic filter conditions;
    original rule-active console did not record classify-drop filter IDs;
    no non-loopback IPv4 probe was executed.
    """
    filter_ids = {Role.NOT_LOOPBACK_V4: 67928,
                  Role.WRONG_PORT_V4: 67929,
                  Role.NOT_TCP_V4: 67930,
                  Role.ALL_IPV6: 67931}
    filters = tuple(
        FilterReadback(role=role, filter_id=filter_ids[role],
                       layer=_expected_layer(role), sublayer=SIMULATED_SUBLAYER,
                       action=BLOCK, flags=INDEXED_READBACK_FLAG,
                       condition_count=len(_expected_conditions(role, SIMULATED_APP_ID)),
                       condition_values=None)
        for role in Role
    )
    probes = tuple(
        Probe(case_name=name, expected_exit=expected_exit,
              actual_exit=expected_exit)
        for name, expected_exit, _ in REQUIRED_CASES[:5]
    )
    return Evidence(filters=filters, probes=probes, drop_events=(),
                    session_closed=True, named_marker_count=0)


if __name__ == "__main__":
    from_fix5 = assess(fix5_reported_evidence())
    print("A72_FIX5_METADATA_READBACK_OK:", from_fix5.metadata_readback_ok)
    print("A72_FIX5_FULL_CONDITION_READBACK_OK:", from_fix5.full_conditions_readback_ok)
    print("A72_FIX5_BLOCK_FILTER_ATTRIBUTION_OK:", from_fix5.observed_drop_attribution_ok)
    print("A72_FIX5_NONLOOPBACK_CASE_COVERED:", from_fix5.nonloopback_case_covered)
    print("A72_FIX5_REPORTED_GAPS:", ",".join(from_fix5.gaps))
    synthetic = assess(synthetic_full_evidence())
    print("A72_SYNTHETIC_COMPLETE:", synthetic.full_conditions_readback_ok
          and synthetic.observed_drop_attribution_ok)
    print("A72_PRODUCTION_AUTHORIZED:", synthetic.production_authorized)
    print("A72_HOST_WRITES_AUTHORIZED:", synthetic.host_mutation_authorized)
    print("A72_EVIDENCE_GATE_COMPLETE_NO_WFP_EXECUTION")

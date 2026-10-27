"""A7.5: Pure-offline, synthetic evidence chain for process-to-egress paths.

Never reads Windows/WSL/Mihomo state, executes WFP, opens sockets or writes files.
Reported results are only consistency checks for a single hypothetical case.
No combination of inputs proves actual HOST protection or absence of leaks.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Workload(str, Enum):
    CLAUDE_DESKTOP = "CLAUDE_DESKTOP"
    CLAUDE_CODE = "CLAUDE_CODE"
    COWORK = "COWORK"
    WINDOWS_HELPER = "WINDOWS_HELPER"
    SHARED_WSL = "SHARED_WSL"
    NON_TARGET = "NON_TARGET"


class PeerBucket(str, Enum):
    IPV6_OTHER_OR_GLOBAL = "IPV6_OTHER_OR_GLOBAL"
    V4_FAKEIP_CANDIDATE = "V4_FAKEIP_CANDIDATE"
    V4_LOOPBACK = "V4_LOOPBACK"
    OTHER = "OTHER"


class Rule(str, Enum):
    PROXY_NODE = "PROXY_NODE"
    DIRECT = "DIRECT"
    REJECT = "REJECT"
    UNKNOWN = "UNKNOWN"


class Egress(str, Enum):
    PROXY_UPSTREAM = "PROXY_UPSTREAM"
    CLIENT_DIRECT = "CLIENT_DIRECT"
    DENIED_WITH_FILTER_EVENT = "DENIED_WITH_FILTER_EVENT"
    UNKNOWN = "UNKNOWN"


class Verdict(str, Enum):
    NOT_OBSERVED = "NOT_OBSERVED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    INCONCLUSIVE = "INCONCLUSIVE"
    ROUTE_EGRESS_CONFLICT = "ROUTE_EGRESS_CONFLICT"
    SYNTHETIC_PROXY_PATH_CONSISTENT = "SYNTHETIC_PROXY_PATH_CONSISTENT"
    SYNTHETIC_DIRECT_PATH_CONSISTENT = "SYNTHETIC_DIRECT_PATH_CONSISTENT"
    SYNTHETIC_REJECT_PATH_CONSISTENT = "SYNTHETIC_REJECT_PATH_CONSISTENT"


@dataclass(frozen=True)
class Case:
    workload: Workload
    peer: PeerBucket
    socket_count: int
    app_identity_attributed: bool = False

    # A GUI connection list or a Windows socket snapshot alone cannot
    # establish any of these separate, independently witnessed boundaries.
    captured_peer_to_boundary: bool = False
    fakeip_mapping_correlated: bool = False
    proxy_ingress_owner_verified: bool = False
    route_selected: Rule = Rule.UNKNOWN
    egress_observed: Egress = Egress.UNKNOWN
    independent_egress_witness: bool = False
    same_flow_correlated: bool = False
    synchronized_time_window: bool = False

    # WSL Linux and Cowork helper network identities are separate subjects.
    linux_actor_attributed: bool = False
    cowork_network_actor_attributed: bool = False

    # A pre-connect WFP rejection can happen without an ESTABLISHED socket,
    # and never needs an observed proxy upstream egress. These must be
    # independently witnessed and case-correlated; all are synthetic fields.
    connection_attempt_observed: bool = False
    independent_drop_event_witness: bool = False
    wfp_drop_event_filter_attributed: bool = False


@dataclass(frozen=True)
class Assessment:
    verdict: Verdict
    reasons: tuple[str, ...]
    # These are deliberately impossible to set via this simulator.
    host_mutation_authorized: bool = False
    real_world_protection_verified: bool = False
    global_no_leak_proven: bool = False
    real_world_direct_leak_proven: bool = False


def assess(c: Case) -> Assessment:
    """Require connected evidence for each hypothetical, single-flow verdict."""
    notes: list[str] = ["A75_SYNTHETIC_EVIDENCE_ONLY"]

    def hold(reason: str) -> Assessment:
        return Assessment(Verdict.INCONCLUSIVE, tuple(notes + [reason]))

    if c.workload == Workload.NON_TARGET:
        return Assessment(Verdict.OUT_OF_SCOPE,
                          tuple(notes + ["NON_TARGET_APPLICATION_UNCHANGED"]))
    if c.socket_count < 0:
        return hold("INVALID_NEGATIVE_SOCKET_COUNT")
    is_filter_drop = c.egress_observed == Egress.DENIED_WITH_FILTER_EVENT
    if c.socket_count == 0 and not (is_filter_drop and c.connection_attempt_observed):
        return Assessment(Verdict.NOT_OBSERVED,
                          tuple(notes + ["SOCKET_NOT_OBSERVED_IS_NOT_BLOCKED"]))
    # A WSL Linux network actor must be attributed *inside Linux*.
    # Requiring a Windows wsl.exe AppID here would be a category error.
    if c.workload == Workload.SHARED_WSL:
        if not c.linux_actor_attributed:
            return Assessment(Verdict.OUT_OF_SCOPE,
                              tuple(notes + ["WSL_WRAPPER_NOT_LINUX_FLOW_IDENTITY"]))
    else:
        if c.workload == Workload.COWORK and not c.cowork_network_actor_attributed:
            return Assessment(Verdict.OUT_OF_SCOPE,
                              tuple(notes + ["COWORK_SERVICE_NOT_CHILD_FLOW_IDENTITY"]))
        if not c.app_identity_attributed:
            return hold("WINDOWS_EXE_APPID_NOT_ATTRIBUTED")
    # Never turn an aggregate socket bucket into a one-flow positive verdict.
    if c.socket_count > 1:
        return hold("AGGREGATE_SOCKETS_NOT_INDIVIDUAL_FLOW_EVIDENCE")

    if is_filter_drop:
        # WFP can deny a connect before an ESTABLISHED socket, DNS/TUN
        # redirection, Mihomo route selection or remote egress exists.
        if not c.connection_attempt_observed:
            return hold("WFP_DENIED_ATTEMPT_NOT_OBSERVED")
        if not c.independent_drop_event_witness:
            return hold("INDEPENDENT_WFP_DROP_EVENT_MISSING")
        if not c.same_flow_correlated:
            return hold("DROP_EVENT_NOT_SAME_CONNECTION_ATTEMPT")
        if not c.synchronized_time_window:
            return hold("DROP_EVENT_AND_ATTEMPT_TIME_WINDOW_NOT_ALIGNED")
        if not c.wfp_drop_event_filter_attributed:
            return hold("REJECT_FILTER_ID_EVENT_UNATTRIBUTED")
        if c.route_selected in (Rule.PROXY_NODE, Rule.DIRECT):
            return Assessment(Verdict.ROUTE_EGRESS_CONFLICT,
                              tuple(notes + ["ROUTE_SELECTED_BUT_FILTER_DENIED_SAME_ATTEMPT"]))
        return Assessment(Verdict.SYNTHETIC_REJECT_PATH_CONSISTENT,
                          tuple(notes + ["ONE_SIMULATED_WFP_DENIAL_ONLY"]))

    # Outbound proxy/direct path: require separately correlated upstream
    # witness and boundary mapping. A WFP deny has NO upstream egress.
    if c.peer == PeerBucket.V4_FAKEIP_CANDIDATE and not c.fakeip_mapping_correlated:
        return hold("FAKEIP_CANDIDATE_MAPPING_NOT_CORRELATED")
    if not c.captured_peer_to_boundary:
        return hold("SOCKET_TO_TUN_OR_PROXY_BOUNDARY_NOT_EVIDENCED")
    if not c.independent_egress_witness:
        return hold("INDEPENDENT_NETWORK_EGRESS_WITNESS_MISSING")
    if not c.same_flow_correlated:
        return hold("EGRESS_AND_SOCKET_NOT_SAME_FLOW")
    if not c.synchronized_time_window:
        return hold("EGRESS_AND_SOCKET_TIME_WINDOW_NOT_ALIGNED")

    if c.egress_observed == Egress.PROXY_UPSTREAM:
        if c.route_selected in (Rule.DIRECT, Rule.REJECT):
            reason = ("RULE_DIRECT_BUT_EGRESS_PROXY" if c.route_selected == Rule.DIRECT
                      else "RULE_REJECT_BUT_EGRESS_PROXY")
            return Assessment(Verdict.ROUTE_EGRESS_CONFLICT,
                              tuple(notes + [reason]))
        if c.route_selected != Rule.PROXY_NODE:
            return hold("PROXY_RULE_CHAIN_NOT_OBSERVED")
        if not c.proxy_ingress_owner_verified:
            return hold("PROXY_INGRESS_OWNER_NOT_VERIFIED")
        return Assessment(Verdict.SYNTHETIC_PROXY_PATH_CONSISTENT,
                          tuple(notes + ["ONE_SIMULATED_FLOW_ONLY"]))

    if c.egress_observed == Egress.CLIENT_DIRECT:
        if c.route_selected == Rule.PROXY_NODE or c.route_selected == Rule.REJECT:
            return Assessment(Verdict.ROUTE_EGRESS_CONFLICT,
                              tuple(notes + ["EXPECTED_PROXY_OR_REJECT_BUT_WITNESSED_DIRECT"]))
        return Assessment(Verdict.SYNTHETIC_DIRECT_PATH_CONSISTENT,
                          tuple(notes + ["ONE_SIMULATED_DIRECT_FLOW_ONLY"]))

    if c.route_selected == Rule.DIRECT:
        return hold("DIRECT_RULE_ONLY_NOT_EGRESS_PROOF")
    if c.route_selected == Rule.PROXY_NODE:
        return hold("PROXY_RULE_ONLY_NOT_EGRESS_PROOF")
    if c.route_selected == Rule.REJECT:
        return hold("REJECT_RULE_ONLY_NOT_FILTER_DROP_PROOF")
    return hold("ROUTING_AND_EGRESS_UNKNOWN")


def a61_observed_categories() -> tuple[tuple[str, Assessment], ...]:
    """Anonymized, aggregate HOST snapshots; no actual flow IDs or egress.

    A61 had 2 Claude Desktop IPv6-other and 3 Claude Code 198.18/15
    sockets.  Neither is a direct leak proof or a proxy egress proof.
    """
    categories = (
        ("A61_CLAUDE_DESKTOP_V6_2", Case(
            Workload.CLAUDE_DESKTOP, PeerBucket.IPV6_OTHER_OR_GLOBAL, 2,
        )),
        ("A61_CLAUDE_CODE_FAKEIP_3", Case(
            Workload.CLAUDE_CODE, PeerBucket.V4_FAKEIP_CANDIDATE, 3,
        )),
        ("A61_COWORK_TCP_0", Case(
            Workload.COWORK, PeerBucket.OTHER, 0,
        )),
    )
    return tuple((name, assess(case)) for name, case in categories)


def synthetic_proxy_example() -> Case:
    """Fictional positive fixture; does not retrieve private data."""
    return Case(
        workload=Workload.CLAUDE_DESKTOP,
        peer=PeerBucket.IPV6_OTHER_OR_GLOBAL,
        socket_count=1,
        app_identity_attributed=True,
        captured_peer_to_boundary=True,
        proxy_ingress_owner_verified=True,
        route_selected=Rule.PROXY_NODE,
        egress_observed=Egress.PROXY_UPSTREAM,
        independent_egress_witness=True,
        same_flow_correlated=True,
        synchronized_time_window=True,
    )


if __name__ == "__main__":
    print("A75_OFFLINE_PATH_ATTRIBUTION_ONLY")
    for name, result in a61_observed_categories():
        print(name, result.verdict.value, ",".join(result.reasons))
    positive = assess(synthetic_proxy_example())
    print("A75_SYNTHETIC_PROXY_EXAMPLE=", positive.verdict.value)
    print("A75_HOST_MUTATION_AUTHORIZED=", positive.host_mutation_authorized)
    print("A75_REAL_WORLD_PROTECTION_VERIFIED=", positive.real_world_protection_verified)
    print("A75_OFFLINE_MODEL_COMPLETE_NO_HOST_NETWORK_OPERATIONS")

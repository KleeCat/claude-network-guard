"""CNG A7.6: synthetic lifecycle and proxy-fallback reporting gate.

Pure deterministic logic. No WFP, OS, socket, subprocess, file or clock APIs.
"Fail-closed" refers to what this MODEL is willing to *report*, NOT to an
actually installed firewall's ability to block traffic. No real protection
can be proved or authorized by an input to this module.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Actor(str, Enum):
    CLAUDE_DESKTOP = "CLAUDE_DESKTOP"
    CLAUDE_CODE = "CLAUDE_CODE"
    COWORK = "COWORK"
    WINDOWS_HELPER = "WINDOWS_HELPER"
    SHARED_WSL = "SHARED_WSL"
    NON_TARGET = "NON_TARGET"


class Phase(str, Enum):
    STARTUP = "STARTUP"
    ACTIVE = "ACTIVE"
    SHUTDOWN = "SHUTDOWN"
    CRASHED = "CRASHED"
    RECOVERY = "RECOVERY"


class Route(str, Enum):
    PROXY = "PROXY"
    DIRECT = "DIRECT"
    REJECT = "REJECT"
    UNKNOWN = "UNKNOWN"


class Upstream(str, Enum):
    VERIFIED_PROXY = "VERIFIED_PROXY"
    DIRECT = "DIRECT"
    UNAVAILABLE = "UNAVAILABLE"
    UNKNOWN = "UNKNOWN"


class Status(str, Enum):
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNVERIFIED = "UNVERIFIED"
    DEGRADED = "DEGRADED"
    RECOVERY_REQUIRED = "RECOVERY_REQUIRED"
    SYNTHETIC_PATH_CONSISTENT = "SYNTHETIC_PATH_CONSISTENT"


@dataclass(frozen=True)
class Observation:
    """Entirely hypothetical signals for ONE actor and ONE sample epoch.

    Full positive flags are still not independent proof of actual HOST state.
    Tick, generation and recovery_serial are mock sequence labels, not time.
    """
    actor: Actor
    tick: int
    policy_generation: int
    phase: Phase = Phase.STARTUP
    enrolled: bool = False
    windows_exe_identity_current: bool = False
    appid_isolation_validated: bool = False
    cowork_network_actor_identified: bool = False
    linux_network_actor_identified: bool = False
    shared_wsl_impact_consent: bool = False
    scope_and_protocol_coverage: bool = False
    existing_flows_reauthorization_evidenced: bool = False
    policy_session_alive: bool = False
    filter_conditions_readback: bool = False
    proxy_owner_verified: bool = False
    local_proxy_ingress_healthy: bool = False
    route: Route = Route.UNKNOWN
    upstream: Upstream = Upstream.UNKNOWN
    upstream_witness_independent: bool = False
    single_flow_correlation: bool = False
    evidence_fresh: bool = False
    recovery_witness_independent: bool = False
    recovery_serial: int = 0


@dataclass(frozen=True)
class Monitor:
    actor: Actor | None = None
    last_tick: int = -1
    last_generation: int = -1
    last_recovery_serial: int = 0
    latched_faults: tuple[str, ...] = ()
    minimum_recovery_generation: int = -1


@dataclass(frozen=True)
class Assessment:
    status: Status
    gaps: tuple[str, ...]
    state: Monitor
    # These cannot be enabled by a synthetic "all green" snapshot.
    host_mutation_authorized: bool = False
    actual_fail_closed_enforced: bool = False
    global_no_leak_proven: bool = False
    real_world_protection_verified: bool = False


def _problems(o: Observation) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (all gaps, critical faults). Never hide concurrent faults."""
    gaps: list[str] = []
    critical: list[str] = []

    def miss(healthy: bool, code: str, severe: bool = False) -> None:
        if not healthy:
            gaps.append(code)
            if severe:
                critical.append(code)

    miss(o.phase == Phase.ACTIVE, "RUNTIME_NOT_ACTIVE", severe=True)
    miss(o.enrolled, "EXPLICIT_APP_ENROLLMENT_MISSING")
    miss(o.windows_exe_identity_current, "EXE_IDENTITY_STALE", severe=True)
    miss(o.appid_isolation_validated, "WFP_APPID_UNVERIFIED")
    miss(o.scope_and_protocol_coverage, "HELPER_IPV4_IPV6_UDP_DNS_SCOPE_UNVERIFIED")
    miss(o.existing_flows_reauthorization_evidenced,
         "PRE_EXISTING_CONNECTION_REAUTH_UNVERIFIED")
    miss(o.policy_session_alive, "DYNAMIC_WFP_SESSION_NOT_ALIVE", severe=True)
    miss(o.filter_conditions_readback, "WFP_FILTER_CONDITIONS_NOT_READ_BACK")
    miss(o.proxy_owner_verified, "PROXY_INGRESS_OWNER_UNTRUSTED", severe=True)
    miss(o.local_proxy_ingress_healthy, "PROXY_INGRESS_UNAVAILABLE", severe=True)
    if o.route == Route.DIRECT:
        gaps.append("UPSTREAM_DIRECT_SELECTOR_RISK")
        critical.append("UPSTREAM_DIRECT_SELECTOR_RISK")
    elif o.route != Route.PROXY:
        gaps.append("PROXY_ROUTE_NOT_VERIFIED")
    if o.upstream == Upstream.DIRECT:
        gaps.append("UPSTREAM_DIRECT_EGRESS_RISK")
        critical.append("UPSTREAM_DIRECT_EGRESS_RISK")
    elif o.upstream == Upstream.UNAVAILABLE:
        gaps.append("UPSTREAM_NODE_UNAVAILABLE")
        critical.append("UPSTREAM_NODE_UNAVAILABLE")
    elif o.upstream != Upstream.VERIFIED_PROXY:
        gaps.append("INDEPENDENT_PROXY_UPSTREAM_UNKNOWN")
    miss(o.upstream_witness_independent, "UPSTREAM_INDEPENDENT_WITNESS_MISSING")
    miss(o.single_flow_correlation, "ROUTE_AND_EGRESS_NOT_SAME_FLOW")
    miss(o.evidence_fresh, "OBSERVATION_NOT_FRESH")
    if o.actor == Actor.COWORK:
        miss(o.cowork_network_actor_identified, "COWORK_ACTOR_NOT_ATTRIBUTED")
    return tuple(gaps), tuple(critical)


def assess_step(previous: Monitor, o: Observation) -> Assessment:
    """One state transition. Stale data and faults can never clear a latch."""
    if previous.actor is not None and previous.actor != o.actor:
        return Assessment(
            Status.UNVERIFIED, ("ACTOR_SCOPE_CHANGED_MONITOR_REUSE_DENIED",),
            previous,
        )
    if o.tick < 0 or o.policy_generation < 0 or o.recovery_serial < 0:
        return Assessment(Status.UNVERIFIED, ("INVALID_SEQUENCE_OR_GENERATION",),
                          previous)
    if previous.last_tick >= 0 and o.tick <= previous.last_tick:
        return Assessment(Status.UNVERIFIED, ("STALE_OR_REPLAYED_OBSERVATION",),
                          previous)
    if previous.last_generation >= 0 and o.policy_generation < previous.last_generation:
        return Assessment(Status.UNVERIFIED, ("POLICY_GENERATION_ROLLBACK",),
                          previous)

    new_serial = max(previous.last_recovery_serial, o.recovery_serial)
    if o.actor == Actor.NON_TARGET:
        return Assessment(Status.OUT_OF_SCOPE, ("DO_NOT_CHANGE_NON_TARGET",),
                          Monitor(actor=o.actor, last_tick=o.tick,
                                  last_generation=o.policy_generation,
                                  last_recovery_serial=new_serial))
    if o.actor == Actor.SHARED_WSL:
        # Windows app-scoped WFP rules do not cover a Linux network process.
        # This model NEVER silently expands to shared ChatGPT/Codex WSL.
        gaps = ["SHARED_WSL_SEPARATE_ENFORCEMENT_REQUIRED"]
        if not o.linux_network_actor_identified:
            gaps.append("WSL_LINUX_ACTOR_NOT_ATTRIBUTED")
        if not o.shared_wsl_impact_consent:
            gaps.append("SHARED_WSL_IMPACT_CONSENT_MISSING")
        return Assessment(Status.OUT_OF_SCOPE, tuple(gaps),
                          Monitor(actor=o.actor, last_tick=o.tick,
                                  last_generation=o.policy_generation,
                                  last_recovery_serial=new_serial))

    gaps, critical = _problems(o)
    # Even a nominally green snapshot from a replacement WFP session
    # cannot inherit a clean verdict from the previous generation.
    if previous.last_generation >= 0 and o.policy_generation != previous.last_generation:
        gaps += ("WFP_GENERATION_CHANGED_REVALIDATION_REQUIRED",)
        critical += ("WFP_GENERATION_CHANGED_REVALIDATION_REQUIRED",)

    latched = set(previous.latched_faults) | set(critical)
    # A dead dynamic WFP session cannot reappear with the same generation
    # merely because the next snapshot toggles policy_session_alive=True.
    min_generation = previous.minimum_recovery_generation
    if "DYNAMIC_WFP_SESSION_NOT_ALIVE" in critical:
        min_generation = max(min_generation, o.policy_generation)
    new_generation_evidenced = (
        min_generation < 0 or o.policy_generation > min_generation
    )
    recovered = (
        bool(previous.latched_faults) and not gaps
        and new_generation_evidenced and o.recovery_witness_independent
        and o.recovery_serial > previous.last_recovery_serial
    )
    if recovered:
        latched.clear()
        min_generation = -1
    state = Monitor(
        actor=o.actor, last_tick=o.tick, last_generation=o.policy_generation,
        last_recovery_serial=new_serial, latched_faults=tuple(sorted(latched)),
        minimum_recovery_generation=min_generation,
    )

    if critical:
        status = Status.DEGRADED
    elif latched:
        status = Status.RECOVERY_REQUIRED
        if not new_generation_evidenced:
            gaps += ("WFP_SESSION_RESTART_GENERATION_NOT_PROVEN",)
        gaps += ("LATCHED_FAULTS_AWAIT_INDEPENDENT_RECOVERY",)
    elif gaps:
        status = Status.UNVERIFIED
    else:
        status = Status.SYNTHETIC_PATH_CONSISTENT
    return Assessment(status, tuple(gaps), state)


def synthetic_healthy(actor: Actor = Actor.CLAUDE_DESKTOP,
                      tick: int = 1, generation: int = 1) -> Observation:
    """Invented all-green ONE-actor data; not a test of the actual machine."""
    return Observation(
        actor=actor, tick=tick, policy_generation=generation, phase=Phase.ACTIVE,
        enrolled=True, windows_exe_identity_current=True,
        appid_isolation_validated=True, cowork_network_actor_identified=True,
        scope_and_protocol_coverage=True,
        existing_flows_reauthorization_evidenced=True,
        policy_session_alive=True, filter_conditions_readback=True,
        proxy_owner_verified=True, local_proxy_ingress_healthy=True,
        route=Route.PROXY, upstream=Upstream.VERIFIED_PROXY,
        upstream_witness_independent=True, single_flow_correlation=True,
        evidence_fresh=True,
    )


if __name__ == "__main__":
    from dataclasses import replace
    before = assess_step(Monitor(), synthetic_healthy())
    failure = assess_step(before.state, replace(
        synthetic_healthy(tick=2), route=Route.DIRECT
    ))
    after = assess_step(failure.state, synthetic_healthy(tick=3))
    print("A76_SYNTHETIC_BASELINE:", before.status.value)
    print("A76_SYNTHETIC_DIRECT_SELECTOR:", failure.status.value)
    print("A76_HEALTHY_SNAPSHOT_WITHOUT_RECOVERY:", after.status.value)
    print("A76_ACTUAL_FAIL_CLOSED_ENFORCED:", after.actual_fail_closed_enforced)
    print("A76_REAL_WORLD_PROTECTION_VERIFIED:", after.real_world_protection_verified)
    print("A76_PURE_OFFLINE_MODEL_DONE_NO_NETWORK_OR_WFP")

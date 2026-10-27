"""CNG A.5: offline production-readiness contract (NEVER an enforcement tool).

Input booleans model *hypothetical* evidence; they are not read from the HOST.
This file has no WFP, Windows, network, subprocess, filesystem or registry calls.
Even if every field is True, it CANNOT authorize installation or HOST writes.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Component(str, Enum):
    CLAUDE_DESKTOP = "CLAUDE_DESKTOP"
    CLAUDE_CODE = "CLAUDE_CODE"
    COWORK_SERVICE = "COWORK_SERVICE"
    WINDOWS_HELPER = "WINDOWS_HELPER"
    SHARED_WSL = "SHARED_WSL"
    NON_TARGET = "NON_TARGET"


class ReviewState(str, Enum):
    NOT_TARGETED = "NOT_TARGETED"
    HOLD_FOR_EVIDENCE = "HOLD_FOR_EVIDENCE"
    ELIGIBLE_FOR_ISOLATED_DESIGN_REVIEW = "ELIGIBLE_FOR_ISOLATED_DESIGN_REVIEW"


class ProposedChange(str, Enum):
    READ_ONLY_REVIEW = "READ_ONLY_REVIEW"
    MODIFY_CLAUDE = "MODIFY_CLAUDE"
    MODIFY_HOST_WFP = "MODIFY_HOST_WFP"
    MODIFY_SHARED_WSL = "MODIFY_SHARED_WSL"
    MODIFY_CLASH = "MODIFY_CLASH"


@dataclass(frozen=True)
class Evidence:
    """Design checklist: True is an *assumption*, never real HOST proof."""
    component: Component
    intent_explicitly_registered: bool = False
    executable_signature_valid: bool = False
    exact_executable_path_current: bool = False
    path_change_detected: bool = False
    ale_app_id_validated_in_isolation: bool = False
    helper_process_coverage_mapped: bool = False
    local_proxy_owner_verified: bool = False
    proxy_upstream_non_direct_verified: bool = False
    route_complete_for_all_protected_flows: bool = False
    direct_candidate_exists: bool = False
    direct_candidate_escape_guard_tested: bool = False
    ipv4_ipv6_udp_dns_coverage_tested: bool = False
    existing_flow_behavior_tested: bool = False
    boot_and_crash_behavior_tested: bool = False
    object_ownership_and_rollback_tested: bool = False
    emergency_recovery_independent_tested: bool = False
    shared_wsl_user_informed_and_consented: bool = False
    shared_wsl_workload_attribution_tested: bool = False
    shared_wsl_enforcement_tested_in_isolation: bool = False


@dataclass(frozen=True)
class Review:
    state: ReviewState
    gaps: tuple[str, ...]
    production_allowed: bool = False
    host_mutation_authorized: bool = False
    real_network_protection_proven: bool = False


@dataclass(frozen=True)
class ChangeAdvice:
    change: ProposedChange
    review_only: bool
    must_close_claude_and_confirm: bool
    explicit_shared_impact_consent_required: bool
    host_mutation_authorized: bool = False
    action_executed: bool = False


def evaluate(e: Evidence) -> Review:
    """Return missing design-review evidence, never a WFP verdict."""
    if e.component == Component.NON_TARGET:
        return Review(ReviewState.NOT_TARGETED, ("DO_NOT_EXPAND_SCOPE",))

    gaps: list[str] = []

    def require(condition: bool, code: str) -> None:
        if not condition:
            gaps.append(code)

    if e.component == Component.SHARED_WSL:
        require(e.shared_wsl_user_informed_and_consented,
                "SHARED_WSL_EXPLICIT_IMPACT_CONSENT_REQUIRED")
        require(e.shared_wsl_workload_attribution_tested,
                "WSL_LINUX_FLOW_ATTRIBUTION_UNKNOWN")
        require(e.shared_wsl_enforcement_tested_in_isolation,
                "WSL_ENFORCEMENT_UNTESTED")
        require(e.emergency_recovery_independent_tested,
                "WSL_INDEPENDENT_RECOVERY_UNTESTED")
        require(e.object_ownership_and_rollback_tested,
                "WSL_ROLLBACK_UNTESTED")
    else:
        require(e.intent_explicitly_registered, "EXPLICIT_APP_ENROLLMENT_MISSING")
        require(e.executable_signature_valid, "EXE_SIGNER_NOT_VERIFIED")
        require(e.exact_executable_path_current, "EXE_PATH_NOT_VERIFIED")
        if e.path_change_detected:
            gaps.append("APP_UPDATE_PATH_STALE")
        require(e.ale_app_id_validated_in_isolation,
                "ALE_APP_ID_NOT_VALIDATED_FOR_TARGET")
        require(e.helper_process_coverage_mapped,
                "HELPER_AND_CHILD_NETWORK_SCOPE_UNKNOWN")
        require(e.local_proxy_owner_verified,
                "PROXY_OWNER_NOT_VERIFIED")
        require(e.proxy_upstream_non_direct_verified,
                "UPSTREAM_NON_DIRECT_NOT_PROVEN")
        require(e.route_complete_for_all_protected_flows,
                "PROXY_ROUTE_COVERAGE_INCOMPLETE")
        if e.direct_candidate_exists:
            require(e.direct_candidate_escape_guard_tested,
                    "DIRECT_CANDIDATE_ESCAPE_NOT_EXCLUDED")
        require(e.ipv4_ipv6_udp_dns_coverage_tested,
                "ADDRESS_FAMILY_OR_PROTOCOL_COVERAGE_UNKNOWN")
        require(e.existing_flow_behavior_tested,
                "EXISTING_FLOW_REAUTH_UNKNOWN")
        require(e.boot_and_crash_behavior_tested,
                "STARTUP_AND_CRASH_BEHAVIOR_UNKNOWN")
        require(e.object_ownership_and_rollback_tested,
                "OWNED_OBJECT_ROLLBACK_UNVERIFIED")
        require(e.emergency_recovery_independent_tested,
                "INDEPENDENT_RECOVERY_UNVERIFIED")

    return Review(
        ReviewState.HOLD_FOR_EVIDENCE if gaps else
        ReviewState.ELIGIBLE_FOR_ISOLATED_DESIGN_REVIEW,
        tuple(gaps),
    )


def advise_change(change: ProposedChange) -> ChangeAdvice:
    """Any suggested change is advisory; this module can never execute it."""
    return ChangeAdvice(
        change=change,
        review_only=True,
        must_close_claude_and_confirm=(change == ProposedChange.MODIFY_CLAUDE),
        explicit_shared_impact_consent_required=(
            change in (ProposedChange.MODIFY_SHARED_WSL, ProposedChange.MODIFY_CLASH)
        ),
    )


def sample_from_2026_10_27_observations() -> dict[Component, Review]:
    """A redacted, conservative representation of observed evidence.

    These are static examples; NOT a current machine state inquiry.
    """
    windows = Evidence(
        Component.CLAUDE_DESKTOP,
        executable_signature_valid=True,
        exact_executable_path_current=True,
        local_proxy_owner_verified=False,  # listener name is insufficient
        direct_candidate_exists=True,  # seen in general selector / earlier rules
    )
    code = Evidence(
        Component.CLAUDE_CODE,
        executable_signature_valid=True,
        exact_executable_path_current=True,
        direct_candidate_exists=True,
    )
    cowork = Evidence(
        Component.COWORK_SERVICE,
        executable_signature_valid=True,
        exact_executable_path_current=True,
    )
    wsl = Evidence(Component.SHARED_WSL)
    other = Evidence(Component.NON_TARGET)
    return {
        e.component: evaluate(e)
        for e in (windows, code, cowork, wsl, other)
    }


if __name__ == "__main__":
    print("A5_OFFLINE_READINESS_CONTRACT_NO_HOST_CHANGES")
    for component, result in sample_from_2026_10_27_observations().items():
        print(component.value, result.state.value, len(result.gaps),
              "PRODUCTION_ALLOWED", result.production_allowed)
    print("NO_PRODUCTION_WRITER_AUTHORIZATION")

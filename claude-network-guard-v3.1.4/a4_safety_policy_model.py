"""CNG A.4: PURE-OFFLINE safety-intent simulator (not a firewall).

This module intentionally has no OS, WFP, network, subprocess, filesystem,
registry or service APIs. It cannot install or validate real protection.
Inputs describe hypothetical design conditions, not an authenticated HOST state.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Subject(str, Enum):
    WINDOWS_CLAUDE = "WINDOWS_CLAUDE"
    WINDOWS_HELPER = "WINDOWS_HELPER"
    SHARED_WSL = "SHARED_WSL"
    UNRELATED = "UNRELATED"


class Transport(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    OTHER = "OTHER"


class ProxyUpstream(str, Enum):
    VERIFIED_NON_DIRECT = "VERIFIED_NON_DIRECT"
    DIRECT = "DIRECT"
    UNKNOWN = "UNKNOWN"
    UNAVAILABLE = "UNAVAILABLE"


class DesignIntent(str, Enum):
    PROPOSE_ALLOW_PROXY = "PROPOSE_ALLOW_PROXY"
    PROPOSE_DENY_NON_PROXY = "PROPOSE_DENY_NON_PROXY"
    HOLD_UNVERIFIED_PROXY = "HOLD_UNVERIFIED_PROXY"
    HOLD_UNREGISTERED_IDENTITY = "HOLD_UNREGISTERED_IDENTITY"
    HOLD_SHARED_WSL_IMPACT = "HOLD_SHARED_WSL_IMPACT"
    REVIEW_SHARED_WSL_IN_ISOLATION = "REVIEW_SHARED_WSL_IN_ISOLATION"
    LEAVE_OTHER_APPLICATIONS_UNCHANGED = "LEAVE_OTHER_APPLICATIONS_UNCHANGED"


@dataclass(frozen=True)
class Scenario:
    subject: Subject
    destination: str = "127.0.0.1"
    port: int = 7898
    transport: Transport = Transport.TCP

    # These are hypothetical inputs, NEVER taken to mean HOST is protected.
    explicitly_registered: bool = False
    executable_identity_verified: bool = False
    trusted_proxy_owner_verified: bool = False
    proxy_upstream: ProxyUpstream = ProxyUpstream.UNKNOWN

    # Snapshot of A.3.1 shows False / Allow. None means unknown.
    wsl_hv_firewall_enabled: bool | None = None
    wsl_default_outbound: str = "UNKNOWN"
    shared_wsl_impact_consent: bool = False
    shared_wsl_recovery_validated: bool = False


@dataclass(frozen=True)
class Assessment:
    intent: DesignIntent
    reasons: tuple[str, ...]
    # These NEVER change: pure logic is not evidence of an installed policy.
    host_mutation_authorized: bool = False
    real_protection_verified: bool = False


def assess(s: Scenario) -> Assessment:
    """Return a proposed *design intent*, never a real WFP decision."""
    observations: list[str] = ["A4_SIMULATION_ONLY"]

    if s.wsl_hv_firewall_enabled is False:
        observations.append("WSL_HV_FIREWALL_ENABLED_FALSE")
    if s.wsl_default_outbound.upper() == "ALLOW":
        observations.append("WSL_DEFAULT_OUTBOUND_ALLOW")
    if s.proxy_upstream != ProxyUpstream.VERIFIED_NON_DIRECT:
        observations.append("PROXY_UPSTREAM_NOT_VERIFIED_NON_DIRECT")

    if s.subject == Subject.UNRELATED:
        return Assessment(DesignIntent.LEAVE_OTHER_APPLICATIONS_UNCHANGED,
                          tuple(observations + ["NON_TARGET_APP"]))

    if s.subject == Subject.SHARED_WSL:
        if not s.shared_wsl_impact_consent or not s.shared_wsl_recovery_validated:
            return Assessment(DesignIntent.HOLD_SHARED_WSL_IMPACT,
                              tuple(observations + [
                                  "SHARED_WSL_CONSENT_AND_RECOVERY_REQUIRED"
                              ]))
        # Consent and a test plan do not make broad HOST WSL rules safe or live.
        return Assessment(DesignIntent.REVIEW_SHARED_WSL_IN_ISOLATION,
                          tuple(observations + ["NO_HOST_WSL_RULES_FROM_SIMULATION"]))

    if not s.explicitly_registered or not s.executable_identity_verified:
        return Assessment(DesignIntent.HOLD_UNREGISTERED_IDENTITY,
                          tuple(observations + [
                              "EXE_IDENTITY_OR_ENROLLMENT_UNVERIFIED",
                              "CHILDREN_DO_NOT_INHERIT_APP_ID"
                          ]))

    # A candidate scope must reject every target except exactly local TCP/7898.
    exact_proxy = (
        s.transport == Transport.TCP
        and s.destination == "127.0.0.1"
        and s.port == 7898
    )
    if not exact_proxy:
        return Assessment(DesignIntent.PROPOSE_DENY_NON_PROXY,
                          tuple(observations + ["NON_PROXY_TARGET"]))

    # A listener alone never proves the proxy will not use DIRECT upstream.
    if not s.trusted_proxy_owner_verified or (
        s.proxy_upstream != ProxyUpstream.VERIFIED_NON_DIRECT
    ):
        return Assessment(DesignIntent.HOLD_UNVERIFIED_PROXY,
                          tuple(observations + ["PROXY_TRUST_OR_EGRESS_UNKNOWN"]))

    return Assessment(DesignIntent.PROPOSE_ALLOW_PROXY,
                      tuple(observations + [
                          "ALLOW_ONLY_A_HYPOTHETICAL_PROXY_PATH",
                          "NEEDS_ACTUAL_END_TO_END_PROOF"
                      ]))


def production_gate(s: Scenario) -> Assessment:
    """A design simulation can NEVER authorize a production writer."""
    assessed = assess(s)
    return Assessment(
        DesignIntent.HOLD_UNVERIFIED_PROXY,
        assessed.reasons + (
            "PRODUCTION_NO_GO",
            "NO_WFP_FILTER_ATTRIBUTION_FOR_REAL_CLAUDE",
            "NO_PRODUCTION_RECOVERY_CERTIFICATION",
            "NO_HOST_CHANGE_AUTHORIZATION",
        ),
    )


if __name__ == "__main__":
    sample = Scenario(
        subject=Subject.SHARED_WSL,
        wsl_hv_firewall_enabled=False,
        wsl_default_outbound="Allow",
    )
    result = assess(sample)
    print("A4_OFFLINE_DESIGN_ONLY")
    print("INTENT:", result.intent.value)
    print("RISK_CODES:", ",".join(result.reasons))
    print("HOST_MUTATION_AUTHORIZED:", result.host_mutation_authorized)
    print("REAL_PROTECTION_VERIFIED:", result.real_protection_verified)

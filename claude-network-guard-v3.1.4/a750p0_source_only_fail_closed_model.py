"""Pure source-only safety oracle for unexecuted A750 P0 failure scenarios.

NEVER opens WFP/VM interfaces, starts processes, probes networks, changes audit
policy, or claims a real recovery. Inputs represent fabricated review outcomes.
"""
from dataclasses import dataclass
from typing import Mapping, Optional

SIX_ROLES = (
    "PROVIDER", "SUBLAYER", "FILTER_V4_ADDRESS",
    "FILTER_V4_PORT", "FILTER_V4_PROTOCOL", "FILTER_V6",
)
KEY_STATES = frozenset({"ABSENT", "PRESENT", "QUERY_FAILED", "UNKNOWN"})
CLOSE_STATES = frozenset({"SUCCESS", "FAILED", "UNKNOWN", "NOT_ATTEMPTED"})
POSSIBLE_OBJECT_STAGES = frozenset({
    "TRANSACTION", "ACTIVE_READBACK", "ACTIVE_PROBES", "CLOSE", "ABSENCE"
})
PREWRITE_STAGES = frozenset({"PREFLIGHT", "BASELINE", "PRECOMMIT"})
OTHER_STAGES = frozenset({"RECOVERED", "EVIDENCE"})
TERMINAL_CLAIMS = frozenset({
    "ABORT_BEFORE_WRITE", "RECOVERY_UNVERIFIED",
    "RECOVERED_BEHAVIOR_UNVERIFIED", "ATTRIBUTION_UNPROVEN",
})


@dataclass(frozen=True)
class SyntheticSafetyResult:
    scenario_id: str
    primary_error_id: str
    cleanup_error_codes: tuple
    terminal_claim: str
    stop_new_probes: bool
    simulated_six_keys_absent: bool
    simulated_budget_exceeded: Optional[bool]
    is_source_only_simulation: bool = True
    actual_guest_executed: bool = False
    independent_absence_proved: bool = False
    hard_wallclock_proved: bool = False
    independent_event_attribution_proved: bool = False
    production_authorized: bool = False


def evaluate_synthetic_failure(
    scenario: Mapping,
    *,
    simulated_close: str = "UNKNOWN",
    simulated_key_states: Optional[Mapping[str, str]] = None,
    simulated_elapsed_ms: Optional[int] = None,
) -> SyntheticSafetyResult:
    """Fail closed for simulated conditions; does not model actual OS behavior.

    A synthetic all-ABSENT answer is never accepted as physical proof.
    The first observed issue always halts further proposed probes.
    """
    stage = scenario["stage"]
    sid = scenario["id"]
    claim = scenario["terminal_claim"]
    if not isinstance(sid, str) or not sid or len(sid) > 128:
        raise ValueError("invalid synthetic scenario ID")
    if stage not in (POSSIBLE_OBJECT_STAGES | PREWRITE_STAGES | OTHER_STAGES):
        raise ValueError("unknown stage")
    if claim not in TERMINAL_CLAIMS:
        raise ValueError("unsafe terminal claim")
    possible = stage in POSSIBLE_OBJECT_STAGES
    if scenario["possible_wfp_objects"] is not possible:
        raise ValueError("stage/object expectation mismatch")
    expected_claim = (
        "RECOVERY_UNVERIFIED" if possible
        else "ABORT_BEFORE_WRITE" if stage in PREWRITE_STAGES
        else "RECOVERED_BEHAVIOR_UNVERIFIED" if stage == "RECOVERED"
        else "ATTRIBUTION_UNPROVEN"
    )
    if claim != expected_claim:
        raise ValueError("claim not compatible with stage")
    if simulated_close not in CLOSE_STATES:
        raise ValueError("invalid simulated close status")
    if simulated_elapsed_ms is not None and (
        type(simulated_elapsed_ms) is not int or simulated_elapsed_ms < 0
    ):
        raise ValueError("invalid synthetic elapsed time")
    if simulated_key_states is None:
        key_states = {key: "UNKNOWN" for key in SIX_ROLES}
    else:
        key_states = dict(simulated_key_states)
        if set(key_states) != set(SIX_ROLES):
            raise ValueError("the six exact owned roles are required")
        if any(v not in KEY_STATES for v in key_states.values()):
            raise ValueError("invalid synthetic role state")

    cleanup = []
    synthetic_absence = False
    if possible:
        if simulated_close != "SUCCESS":
            cleanup.append("SIMULATED_SESSION_CLOSE_" + simulated_close)
        if "PRESENT" in key_states.values():
            cleanup.append("SIMULATED_RESIDUAL_OWNED_KEY")
        if "QUERY_FAILED" in key_states.values():
            cleanup.append("SIMULATED_SIX_KEY_QUERY_FAILED")
        if "UNKNOWN" in key_states.values():
            cleanup.append("SIMULATED_SIX_KEY_STATE_UNKNOWN")
        synthetic_absence = (
            simulated_close == "SUCCESS"
            and all(value == "ABSENT" for value in key_states.values())
        )
    return SyntheticSafetyResult(
        scenario_id=sid,
        primary_error_id=sid,
        cleanup_error_codes=tuple(cleanup),
        terminal_claim=claim,
        stop_new_probes=True,
        simulated_six_keys_absent=synthetic_absence,
        simulated_budget_exceeded=(
            None if simulated_elapsed_ms is None
            else simulated_elapsed_ms >= 60000
        ),
    )

"""Pure arithmetic lower-bound check for A750 P0's proposed active phase.

This module models only sequential per-probe timeout arithmetic. It does not
model OS scheduling, synchronous API stalls, BFE/RPC latency, process cleanup,
WFP object disappearance, or an independent supervisor. A fitting sum is
therefore never proof of a hard wall-clock bound.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class SequentialBudgetAssessment:
    active_invocation_count: int
    per_probe_timeout_ms: int
    requested_active_budget_ms: int
    probe_only_worst_case_ms: int
    probe_only_slack_ms: int
    probe_only_shortfall_ms: int
    max_per_probe_ms_if_zero_overhead: int
    probe_only_fits: bool
    actual_active_calls_executed: bool = False
    independent_supervisor_implemented: bool = False
    hard_wallclock_proved: bool = False
    production_authorized: bool = False


def evaluate_sequential_budget(
    active_invocation_count: int,
    per_probe_timeout_ms: int,
    requested_active_budget_ms: int,
) -> SequentialBudgetAssessment:
    """Return a lower-bound arithmetic assessment; never claims runtime proof."""
    values = (
        active_invocation_count,
        per_probe_timeout_ms,
        requested_active_budget_ms,
    )
    if any(type(value) is not int or value <= 0 for value in values):
        raise ValueError("all budget inputs must be positive integers")
    worst_case = active_invocation_count * per_probe_timeout_ms
    slack = requested_active_budget_ms - worst_case
    return SequentialBudgetAssessment(
        active_invocation_count=active_invocation_count,
        per_probe_timeout_ms=per_probe_timeout_ms,
        requested_active_budget_ms=requested_active_budget_ms,
        probe_only_worst_case_ms=worst_case,
        probe_only_slack_ms=slack,
        probe_only_shortfall_ms=max(0, -slack),
        max_per_probe_ms_if_zero_overhead=(
            requested_active_budget_ms // active_invocation_count
        ),
        probe_only_fits=(worst_case <= requested_active_budget_ms),
    )

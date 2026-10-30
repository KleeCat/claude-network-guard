"""Pure simulated two-GUID audit setting restoration model.

NO auditpol, subprocess, sockets, registry, WFP, VM, filesystem or network IO.
Even simulated success never authorizes or proves an actual Guest setting change.
"""
from dataclasses import dataclass

CONNECTION = "{0CCE9226-69AE-11D9-BED3-505054503030}"
DROP = "{0CCE9225-69AE-11D9-BED3-505054503030}"
EXACT_GUIDS = (CONNECTION, DROP)
MODES = {"NONE", "SUCCESS", "FAILURE", "SUCCESS_AND_FAILURE"}
FAILURES = {
    "NONE", "FIRST_SET_FAILED", "SECOND_SET_FAILED",
    "READBACK_MISMATCH", "RESTORE_CONNECTION_FAILED",
    "RESTORE_PACKET_DROP_FAILED", "SIM_SUPERVISOR_LOST",
}


@dataclass(frozen=True)
class SyntheticAuditRestoration:
    code: str
    simulated_current: dict
    simulated_change_count: int
    simulated_restore_attempted: bool
    simulated_exact_prestate_restored: bool
    primary_error: str
    cleanup_error: str
    actual_audit_policy_changed: bool = False
    actual_audit_policy_restored: bool = False
    actual_independent_supervisor_ready: bool = False
    actual_guest_executed: bool = False
    actual_wfp_attribution: bool = False
    production_authorized: bool = False


def simulate_two_guid_review_trial(proposal, fresh_before, *,
                                   simulated_approval=False, fail_at="NONE"):
    """Use exact two synthetic values, fail closed with original-state restoration.

    No real approval can be obtained through this function: even if
    simulated_approval=True, the proposal must remain NOT_GRANTED.
    """
    if not isinstance(proposal, dict) or proposal["authorization_state"] != "NOT_GRANTED" or proposal["active_change_allowed"] is not False:
        raise ValueError("only an unapproved proposal may be modeled")
    if proposal["safety"]["rollback_ready"] is not False or proposal["safety"]["auditpol_set_allowed_now"] is not False:
        raise ValueError("real rollback or audit writes must not be claimed")
    subcategories = proposal["proposed_subcategories"]
    if len(subcategories) != 2 or tuple(x["guid"] for x in subcategories) != EXACT_GUIDS:
        raise ValueError("unexpected GUID scope")
    if (subcategories[0]["proposed_temp_mode"],
        subcategories[1]["proposed_temp_mode"]) != (
        "SUCCESS_AND_FAILURE", "FAILURE",
    ):
        raise ValueError("unexpected temporary audit modes")
    if type(simulated_approval) is not bool or fail_at not in FAILURES:
        raise ValueError("invalid synthetic control")
    if not isinstance(fresh_before, dict) or set(fresh_before) != set(EXACT_GUIDS) or any(
        value not in MODES for value in fresh_before.values()
    ):
        raise ValueError("invalid exactly-two-GUID fresh prestate")
    before = dict(fresh_before)
    current = dict(before)
    if not simulated_approval:
        return SyntheticAuditRestoration(
            "SIM_NO_APPROVAL_NO_WRITE", current, 0, False, False,
            "SIM_APPROVAL_ABSENT", "NONE")
    # Historical P0G3 NONE/NONE is not permission to overwrite newer policy.
    if any(before[key] != "NONE" for key in EXACT_GUIDS):
        return SyntheticAuditRestoration(
            "SIM_FRESH_STATE_CHANGED_ABORT", current, 0, False, False,
            "SIM_FRESH_SETTING_MISMATCH", "NONE")

    change_count = 0
    primary_error = "NONE"
    if fail_at == "FIRST_SET_FAILED":
        primary_error = "SIM_FIRST_SET_FAILED"
    else:
        current[CONNECTION] = "SUCCESS_AND_FAILURE"
        change_count += 1
        if fail_at == "SECOND_SET_FAILED":
            primary_error = "SIM_SECOND_SET_FAILED"
        else:
            current[DROP] = "FAILURE"
            change_count += 1
            if fail_at == "READBACK_MISMATCH":
                primary_error = "SIM_NEW_SETTING_READBACK_MISMATCH"
    # Simulate a main worker losing its companion supervisor; a real, separate
    # process test covers this case, and this model MUST NOT claim recovery.
    if fail_at == "SIM_SUPERVISOR_LOST":
        return SyntheticAuditRestoration(
            "SIM_RECOVERY_UNVERIFIED", current, change_count, False, False,
            "SIM_WATCHDOG_LOST", "SIM_NO_INDEPENDENT_RESTORE")
    cleanup_error = "NONE"
    # Reverse order and exact captured prior values, never a hardcoded reset.
    if current[DROP] != before[DROP]:
        if fail_at == "RESTORE_PACKET_DROP_FAILED":
            cleanup_error = "SIM_PACKET_DROP_RESTORE_FAILED"
        else:
            current[DROP] = before[DROP]
    if current[CONNECTION] != before[CONNECTION]:
        if fail_at == "RESTORE_CONNECTION_FAILED":
            cleanup_error = "SIM_CONNECTION_RESTORE_FAILED"
        else:
            current[CONNECTION] = before[CONNECTION]
    restored = current == before
    status = ("SIMULATED_STATE_RESTORED_UNVERIFIED_IN_GUEST"
              if restored and cleanup_error == "NONE"
              else "SIM_RECOVERY_UNVERIFIED")
    return SyntheticAuditRestoration(
        status, current, change_count, True, restored,
        primary_error, cleanup_error)

"""Strict, pure-text oracle for *fabricated* A750 P0 probe outputs.

This is not a probe runner; it imports no WFP, socket, subprocess or VM tools.
A synthetically matching failure is NEVER independently attributed to WFP.
"""
from dataclasses import dataclass
import re

CASE_ENDPOINTS = {
    "TCP4_PROXY_7898": ("TCP", "127.0.0.1", 7898),
    "TCP4_OTHERPORT_7899": ("TCP", "127.0.0.1", 7899),
    "UDP4_7898": ("UDP", "127.0.0.1", 7898),
    "TCP6_7898": ("TCP", "::1", 7898),
    "UDP6_7898": ("UDP", "::1", 7898),
}
IDENTITIES = {"TARGET", "NONTARGET"}
EXPECTED = {"PASS_EXPECTED", "BLOCK_EXPECTED"}
FIRST = re.compile(r"TRANSPORT=(TCP|UDP) TARGET=([0-9.:]+):([0-9]{1,5})\Z")
SECOND_TARGET = re.compile(r"CNG_LAB_RESULT=(SUCCESS|FAILED) WSA_ERROR=([0-9]{1,5})\Z")
SECOND_NONTARGET = re.compile(
    r"CNG_NON_TARGET_RESULT=(SUCCESS|FAILED) WSA_ERROR=([0-9]{1,5})\Z"
)


@dataclass(frozen=True)
class SyntheticProbeDecision:
    invocation_id: str
    expected_outcome: str
    simulated_output_schema_valid: bool
    simulated_expected_behavior_consistent: bool
    simulated_listener_healthy: bool
    result_code: str
    actual_probe_executed: bool = False
    independent_wfp_attribution_proved: bool = False
    case_runtime_evidence_proved: bool = False
    production_authorized: bool = False


def inspect_synthetic_probe(row, raw_text, exit_code, *,
                            simulated_listener_healthy: bool):
    """Validate strict simulated output only; return redacted enum flags.

    No WFP evidence is accepted as an argument. No raw text is ever returned.
    """
    if type(simulated_listener_healthy) is not bool:
        raise ValueError("listener health must be an explicit synthetic boolean")
    invocation = row["invocation_id"]
    case_id = row["case_id"]
    identity = row["identity"]
    expected = row["expected_outcome"]
    if (
        case_id not in CASE_ENDPOINTS
        or identity not in IDENTITIES
        or expected not in EXPECTED
        or row["run_state"] != "NOT_RUN"
        or row["evidence_state"] != "NOT_OBSERVED"
        or row["phase"] not in {"BASELINE", "ACTIVE", "RECOVERED"}
        or invocation != "{}_{}_{}".format(row["phase"], identity, case_id)
    ):
        raise ValueError("invalid source-only planned invocation")
    if type(exit_code) is not int or exit_code not in (0, 1):
        raise ValueError("invalid synthetic exit code")
    if not isinstance(raw_text, str) or len(raw_text) > 1024 or not raw_text:
        raise ValueError("invalid synthetic text size")
    if any(ch not in "\r\n" and not (32 <= ord(ch) <= 126)
           for ch in raw_text):
        raise ValueError("non-ASCII/control data not allowed")
    lines = raw_text.replace("\r\n", "\n").rstrip("\n").split("\n")
    if identity == "NONTARGET":
        if len(lines) != 4 or lines[0] != "CNG_NON_TARGET_PROGRAM=V1":
            return SyntheticProbeDecision(
                invocation, expected, False, False,
                simulated_listener_healthy, "IDENTITY_MARKER_MISMATCH"
            )
        lines = lines[1:]
    elif len(lines) != 3:
        return SyntheticProbeDecision(
            invocation, expected, False, False,
            simulated_listener_healthy, "LINE_COUNT_MISMATCH"
        )
    match = FIRST.fullmatch(lines[0])
    if not match:
        return SyntheticProbeDecision(
            invocation, expected, False, False,
            simulated_listener_healthy, "DESTINATION_SCHEMA_INVALID"
        )
    transport, address, port = match.groups()
    if (transport, address, int(port)) != CASE_ENDPOINTS[case_id]:
        return SyntheticProbeDecision(
            invocation, expected, False, False,
            simulated_listener_healthy, "DESTINATION_SCOPE_MISMATCH"
        )
    match = (SECOND_TARGET if identity == "TARGET"
             else SECOND_NONTARGET).fullmatch(lines[1])
    if not match:
        return SyntheticProbeDecision(
            invocation, expected, False, False,
            simulated_listener_healthy, "RESULT_SCHEMA_INVALID"
        )
    reported, wsa_text = match.groups()
    wsa_error = int(wsa_text)
    if (reported == "SUCCESS" and (wsa_error != 0 or exit_code != 0)) or (
        reported == "FAILED" and (wsa_error == 0 or exit_code != 1)
    ):
        return SyntheticProbeDecision(
            invocation, expected, False, False,
            simulated_listener_healthy, "EXIT_OR_WSA_INCONSISTENT"
        )
    expected_marker = (
        ("TCP_CONNECT_RESULT: CONNECTED" if reported == "SUCCESS"
         else "TCP_CONNECT_RESULT: FAILED") if transport == "TCP"
        else ("UDP_ACK_RESULT: RECEIVED" if reported == "SUCCESS"
              else "UDP_ACK_RESULT: FAILED")
    )
    if lines[2] != expected_marker:
        return SyntheticProbeDecision(
            invocation, expected, False, False,
            simulated_listener_healthy, "TRANSPORT_RESULT_MISMATCH"
        )
    observed_pass = reported == "SUCCESS"
    expected_pass = expected == "PASS_EXPECTED"
    if not simulated_listener_healthy:
        code = "LISTENER_HEALTH_NOT_VERIFIED"
    elif observed_pass != expected_pass:
        code = "EXPECTED_BEHAVIOR_MISMATCH"
    elif not observed_pass:
        code = "SIMULATED_FAILURE_CONSISTENT_BUT_UNATTRIBUTED"
    else:
        code = "SIMULATED_SUCCESS_CONSISTENT_NOT_OBSERVED"
    return SyntheticProbeDecision(
        invocation, expected, True,
        simulated_listener_healthy and observed_pass == expected_pass,
        simulated_listener_healthy, code,
    )

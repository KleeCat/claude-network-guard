"""Offline, bounded review of V3 stdout. Never executes or authorizes a Writer.

The transcript is untrusted evidence, not proof of its origin or VM isolation.
Recompute the fixed behavioral matrix from raw probe bytes instead of accepting
the candidate's summary booleans. Missing or contradictory cleanup stays failed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

MAX_TRANSCRIPT_BYTES = 2 * 1024 * 1024
ENDPOINTS = (("TCP", "127.0.0.1", 7898), ("TCP", "127.0.0.1", 7899),
             ("UDP", "127.0.0.1", 7898), ("TCP", "::1", 7898), ("UDP", "::1", 7898))
ABSENCE_ERRORS = (0x80320005, 0x80320007, *([0x80320003] * 4))
PROCESS_FIELDS = {"attempted", "payload_stable", "completed", "stopped", "job_empty",
                  "expected_exit", "outcome", "worker_exit", "supervisor_exit", "error",
                  "worker_error", "supervisor_error", "cleanup_error"}
PROBE_FIELDS = {"phase", "invocation", "pid", "creation_filetime", "started_filetime",
                "finished_filetime", "exit", "output_bytes", "output_complete", "output_hex"}
LISTENER_FIELDS = {"attempted", "no_child_created", "stopped", "job_empty", "endpoints_released",
                   "forced", "exit", "signal_error", "terminate_error", "wait_error", "job_error",
                   "close_error", "service_error", "socket_close_error", "winsock_cleanup_error",
                   "endpoint_query_error"}
FALSE_CLAIMS = ("ATTRIBUTION_PROVED", "LISTENER_IDENTITY_PROVED", "HARD_DEADLINE_PROVED",
                "PRODUCTION_AUTHORIZED", "EVENT_PROCESS_IDENTITY_PROVED", "COMPLETE_FILTER_COVERAGE")


def fields(text: str, expected: set[str]) -> dict[str, str]:
    result = {}
    for cell in text.split(" "):
        key, separator, value = cell.partition("=")
        if not separator or key in result:
            raise ValueError("DUPLICATE_OR_MALFORMED_FIELD")
        result[key] = value
    if set(result) != expected:
        raise ValueError("EVIDENCE_FIELD_SET_CHANGED")
    return result


def number(value: str) -> int:
    if not re.fullmatch(r"0|[1-9][0-9]{0,19}", value):
        raise ValueError("NON_CANONICAL_UNSIGNED_INTEGER")
    result = int(value)
    if result > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("INTEGER_OUT_OF_RANGE")
    return result


def numeric(row: dict[str, str]) -> dict[str, int]:
    return {key: number(value) for key, value in row.items()}


def probe_bytes(row: dict[str, str]) -> bytes:
    size = number(row["output_bytes"])
    text = row["output_hex"]
    if not 0 < size <= 1024 or row["output_complete"] != "1" or len(text) != size * 2:
        raise ValueError("PROBE_OUTPUT_INCOMPLETE_OR_WRONG_LENGTH")
    if not re.fullmatch(r"[0-9A-F]+", text):
        raise ValueError("PROBE_OUTPUT_NOT_CANONICAL_HEX")
    return bytes.fromhex(text)


def expected_probe(invocation: int) -> tuple[bytes, int]:
    phase, cell = divmod(invocation, 10)
    endpoint, non_target = divmod(cell, 2)
    transport, address, port = ENDPOINTS[endpoint]
    blocked = phase == 1 and not non_target and endpoint != 0
    prefix = "CNG_NON_TARGET" if non_target else "CNG_LAB"
    lines = [f"TRANSPORT={transport} TARGET={address}:{port}",
             f"{prefix}_RESULT={'FAILED' if blocked else 'SUCCESS'} WSA_ERROR={10013 if blocked else 0}",
             ("TCP_CONNECT_RESULT: " + ("FAILED" if blocked else "CONNECTED")) if transport == "TCP"
             else ("UDP_ACK_RESULT: " + ("FAILED" if blocked else "RECEIVED"))]
    if non_target:
        lines.insert(0, "CNG_NON_TARGET_PROGRAM=V1")
    return "\n".join(lines).encode("ascii"), int(blocked)


def review_transcript(content: bytes, exit_code: int) -> dict:
    result = {"schema": "CNG_A750P0_V3_TRANSCRIPT_REVIEW_V1",
              "classification": "INCOMPLETE_OR_FAILED", "transcript_sha256": hashlib.sha256(content).hexdigest().upper(),
              "observed_probe_rows": 0, "validated_probe_rows": 0, "findings": [],
              "source_authenticity_verified": False, "host_guest_isolation_verified": False,
              "pid_attribution_proved": False, "complete_filter_coverage_proved": False,
              "hard_deadline_proved": False, "production_authorized": False}
    findings = result["findings"]
    if type(exit_code) is not int or exit_code != 3:
        findings.append("EXPECTED_EXIT_3_INCONCLUSIVE")
    if len(content) > MAX_TRANSCRIPT_BYTES:
        findings.append("TRANSCRIPT_SIZE_EXCEEDED")
        return result
    probes, phases, processes, recovery, summaries, filters, scalars = [], {}, {}, {}, {}, {}, {}
    listener = None
    try:
        for raw in content.splitlines():
            if len(raw) > 8192:
                raise ValueError("TRANSCRIPT_LINE_SIZE_EXCEEDED")
            if not raw.startswith(b"A750P0_V3_"):
                continue
            line = raw.decode("ascii")
            if line.startswith("A750P0_V3_PROBE "):
                probes.append(fields(line.split(" ", 1)[1], PROBE_FIELDS))
            elif line.startswith("A750P0_V3_PHASE="):
                head, _, tail = line.partition(" ")
                phase = number(head.split("=", 1)[1])
                if phase in phases:
                    raise ValueError("DUPLICATE_PHASE")
                phases[phase] = fields(tail, {"count", "worker_error", "supervisor_error", "cleanup_error",
                                             "close_attempted", "close_completed", "close_error",
                                             "transaction_abort_error", "primary"})
            elif line.startswith("A750P0_V3_PROCESS="):
                head, _, tail = line.partition(" ")
                name = head.split("=", 1)[1]
                if name in processes:
                    raise ValueError("DUPLICATE_PROCESS_EVIDENCE")
                processes[name] = numeric(fields(tail, PROCESS_FIELDS))
            elif line.startswith("A750P0_V3_RECOVERY_SUMMARY="):
                head, _, tail = line.partition(" ")
                name = head.split("=", 1)[1]
                if name in summaries:
                    raise ValueError("DUPLICATE_RECOVERY_SUMMARY")
                summaries[name] = numeric(fields(tail, {"engine_returned"}))
            elif line.startswith("A750P0_V3_RECOVERY="):
                head, _, tail = line.partition(" ")
                name = head.split("=", 1)[1]
                spec = {"key", "attempted", "state", "error", "result_returned"} if tail.startswith("key=") else {"api", "attempted", "error"}
                row = fields(tail, spec)
                key = (name, row.get("key", row.get("api")))
                if key in recovery:
                    raise ValueError("DUPLICATE_RECOVERY_EVIDENCE")
                recovery[key] = row
            elif line.startswith("A750P0_V3_FILTER_ID "):
                row = numeric(fields(line.split(" ", 1)[1], {"phase", "index", "id"}))
                key = (row["phase"], row["index"])
                if key in filters:
                    raise ValueError("DUPLICATE_FILTER_ID")
                filters[key] = row["id"]
            elif line.startswith("A750P0_V3_LISTENER_CLEANUP "):
                if listener is not None:
                    raise ValueError("DUPLICATE_LISTENER_CLEANUP")
                listener = numeric(fields(line.split(" ", 1)[1], LISTENER_FIELDS))
            elif line.startswith("A750P0_V3_PRIMARY="):
                row = fields(line, {"A750P0_V3_PRIMARY", "CLEANUP_FLAGS", "active_attempted", "final_observer_attempted"})
                if "PRIMARY" in scalars:
                    raise ValueError("DUPLICATE_PRIMARY")
                scalars["PRIMARY"] = numeric(row)
            elif re.match(r"A750P0_V3_(?:EVENT_|DROP_METADATA_)", line):
                # Retained separately as metadata; never used to promote PID
                # attribution or to rescue a failed behavioral/cleanup result.
                if line.startswith("A750P0_V3_EVENT_PROCESS_IDENTITY_PROVED="):
                    key, value = line.split("=", 1)
                    if key in scalars:
                        raise ValueError("DUPLICATE_CLAIM")
                    scalars[key] = value
            else:
                key, separator, value = line.partition("=")
                if not separator or key in scalars or " " in value:
                    raise ValueError("UNKNOWN_OR_DUPLICATE_TRANSCRIPT_ROW")
                scalars[key] = value

        result["observed_probe_rows"] = len(probes)
        if len(probes) != 30:
            findings.append("THIRTY_ORDERED_PROBE_ROWS_REQUIRED")
        identities = set()
        # At most the fixed 30 rows can independently validate. Extra rows
        # already invalidate the transcript and must not amplify diagnostics.
        if len(probes) > 30:
            findings.append("PROBE_ORDER_OR_SCOPE_CHANGED")
        for index, row in enumerate(probes[:30]):
            try:
                data = numeric({key: value for key, value in row.items() if key != "output_hex"})
                invocation = data["invocation"]
                if invocation != index or invocation >= 30 or data["phase"] != index // 10:
                    raise ValueError("PROBE_ORDER_OR_SCOPE_CHANGED")
                identity = (data["pid"], data["creation_filetime"])
                if not 0 < data["pid"] <= 0xFFFFFFFF or not identity[1] or identity in identities or data["started_filetime"] < identity[1] or data["finished_filetime"] < data["started_filetime"]:
                    raise ValueError("PROBE_PROCESS_IDENTITY_OR_INTERVAL_INVALID")
                identities.add(identity)
                output = probe_bytes(row)
                if re.search(rb"\r(?!\n)", output):
                    raise ValueError("PROBE_INVALID_CONTROL_DATA")
                normalized = output.replace(b"\r\n", b"\n")
                if normalized.endswith(b"\n"):
                    normalized = normalized[:-1]
                expected, expected_exit = expected_probe(invocation)
                if normalized != expected or data["exit"] != expected_exit:
                    raise ValueError("RAW_PROBE_BEHAVIOR_MISMATCH:" + str(invocation))
                result["validated_probe_rows"] += 1
            except (ValueError, KeyError) as error:
                # A bad call cannot certify this row, but it must not hide
                # independently returned process, recovery or listener errors.
                findings.append(str(error))
        if set(phases) != {0, 1, 2}:
            findings.append("ALL_THREE_PHASES_REQUIRED")
        for phase, row in phases.items():
            if phase not in {0, 1, 2}:
                continue  # The exact phase-set check already rejects this row.
            try:
                primary = row["primary"]
                data = numeric({key: value for key, value in row.items() if key != "primary"})
                if primary or data != {"count": 10, "worker_error": 0, "supervisor_error": 0,
                                       "cleanup_error": 0, "close_attempted": int(phase == 1),
                                       "close_completed": int(phase == 1), "close_error": 0, "transaction_abort_error": 0}:
                    findings.append("PHASE_FAILURE_OR_CLOSE_UNVERIFIED:" + str(phase))
            except (ValueError, KeyError) as error:
                findings.append(str(error))
        required_processes = {"initial", "final", "baseline", "active", "recovered"}
        if not required_processes.issubset(processes) or set(processes) - required_processes - {"existing_events"}:
            findings.append("PROCESS_EVIDENCE_MISSING_OR_UNKNOWN")
        for name in required_processes & processes.keys():
            expected = {key: int(key in {"attempted", "payload_stable", "completed", "stopped", "job_empty", "expected_exit", "outcome"}) for key in PROCESS_FIELDS}
            if processes[name] != expected:
                findings.append("PROCESS_DELIVERY_UNVERIFIED:" + name)
        event_process = processes.get("existing_events")
        if event_process is None:
            findings.append("EVENT_OBSERVER_PROCESS_EVIDENCE_MISSING")
        else:
            # Event availability may fail without invalidating the behavioral
            # calls. An observer that started must still have stopped cleanly.
            control = (event_process["outcome"], event_process["worker_exit"], event_process["supervisor_exit"])
            safe = (event_process["attempted"] == 1 and event_process["stopped"] == 1
                    and event_process["job_empty"] == 1 and event_process["expected_exit"] == 1
                    and not any(event_process[key] for key in ("error", "worker_error", "supervisor_error", "cleanup_error"))
                    and control in {(1, 0, 0), (2, 43, 33)})
            if not safe:
                findings.append("EVENT_OBSERVER_CLEANUP_UNVERIFIED")
        expected_recovery_keys = {(name, str(i)) for name in ("initial", "final") for i in range(6)} | {
            (name, api) for name in ("initial", "final") for api in ("engine_open", "snapshot_begin", "snapshot_end", "engine_close")}
        if set(recovery) != expected_recovery_keys or summaries != {"initial": {"engine_returned": 1}, "final": {"engine_returned": 1}}:
            findings.append("BOTH_FRESH_SIX_KEY_OBSERVATIONS_REQUIRED")
        for (name, key), row in recovery.items():
            if (name, key) not in expected_recovery_keys:
                continue  # Unknown rows cannot multiply per-key diagnostics.
            try:
                if "key" in row:
                    data = numeric(row)
                    index = data["key"]
                    if index >= 6 or data != {"key": index, "attempted": 1, "state": 2, "error": ABSENCE_ERRORS[index], "result_returned": 0}:
                        findings.append("KEY_ABSENCE_UNVERIFIED:" + name + ":" + key)
                elif row["attempted"] != "1" or row["error"] != "0":
                    findings.append("RECOVERY_API_FAILURE:" + name + ":" + key)
            except (ValueError, KeyError) as error:
                findings.append(str(error))
        if set(filters) != {(p, i) for p in range(3) for i in range(4)}:
            findings.append("FILTER_ID_ROWS_INCOMPLETE")
        else:
            active_ids = [filters[1, i] for i in range(4)]
            if 0 in active_ids or len(set(active_ids)) != 4 or any(filters[p, i] for p in (0, 2) for i in range(4)):
                findings.append("FILTER_IDS_INVALID_OR_UNEXPECTED")
        expected_listener = {key: int(key in {"attempted", "stopped", "job_empty", "endpoints_released"}) for key in LISTENER_FIELDS}
        if listener != expected_listener:
            findings.append("LISTENER_CLEANUP_UNVERIFIED")
        if scalars.get("PRIMARY") != {"A750P0_V3_PRIMARY": 0, "CLEANUP_FLAGS": 0, "active_attempted": 1, "final_observer_attempted": 1}:
            findings.append("PRIMARY_OR_CLEANUP_FAILED")
        for claim in FALSE_CLAIMS:
            if scalars.get("A750P0_V3_" + claim) != "False":
                findings.append("CLAIM_MISSING_OR_OVERSTATED:" + claim)
        if scalars.get("A750P0_V3_BEHAVIOR_MATRIX_MATCHED") != "1" or scalars.get("A750P0_V3_LISTENER_CHECKS_PASSED") != "3":
            findings.append("CANDIDATE_SUMMARY_INCONSISTENT")
        duration = number(scalars.get("A750P0_V3_ACTIVE_TO_ABSENCE_MS", "INVALID"))
        if not 0 < duration < 60000:
            findings.append("ACTIVE_TO_ABSENCE_BOUND_UNVERIFIED")
    except (ValueError, UnicodeError, KeyError) as error:
        findings.append(str(error))
    if not findings:
        result["classification"] = "BEHAVIOR_AND_LOCAL_RECOVERY_CONSISTENT_INCONCLUSIVE"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("transcript", type=Path)
    parser.add_argument("--exit-code", type=int, required=True)
    args = parser.parse_args()
    with args.transcript.open("rb") as stream:
        content = stream.read(MAX_TRANSCRIPT_BYTES + 1)
    result = review_transcript(content, args.exit_code)
    if len(content) > MAX_TRANSCRIPT_BYTES:
        # The bounded prefix is not the identity of the complete input file.
        result["transcript_sha256"] = None
        result["input_truncated_for_review"] = True
    print(json.dumps(result, indent=2))
    return int(bool(result["findings"]))


if __name__ == "__main__":
    raise SystemExit(main())

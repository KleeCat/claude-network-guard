"""Fabricated transcripts: no Windows, WFP, sockets, or process invocation."""
import unittest
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

import a750p0_v3_runtime_evidence as review


def fixture():
    lines = ["A750P0_V3_PRIMARY=0 CLEANUP_FLAGS=0 active_attempted=1 final_observer_attempted=1"]
    endpoints = [("TCP", "127.0.0.1:7898"), ("TCP", "127.0.0.1:7899"),
                 ("UDP", "127.0.0.1:7898"), ("TCP", "::1:7898"), ("UDP", "::1:7898")]
    for phase in range(3):
        active = int(phase == 1)
        lines.append(f"A750P0_V3_PHASE={phase} count=10 worker_error=0 supervisor_error=0 cleanup_error=0 "
                     f"close_attempted={active} close_completed={active} close_error=0 transaction_abort_error=0 primary=")
        for index in range(4):
            lines.append(f"A750P0_V3_FILTER_ID phase={phase} index={index} id={101+index if active else 0}")
        for cell in range(10):
            invocation = phase * 10 + cell
            transport, address = endpoints[cell // 2]
            non_target = cell % 2 == 1
            blocked = active and not non_target and cell > 0
            raw = "CNG_NON_TARGET_PROGRAM=V1\r\n" if non_target else ""
            raw += f"TRANSPORT={transport} TARGET={address}\r\n"
            raw += ("CNG_NON_TARGET_RESULT=" if non_target else "CNG_LAB_RESULT=")
            raw += "FAILED WSA_ERROR=10013\r\n" if blocked else "SUCCESS WSA_ERROR=0\r\n"
            raw += ("TCP_CONNECT_RESULT: " + ("FAILED" if blocked else "CONNECTED")) if transport == "TCP" else ("UDP_ACK_RESULT: " + ("FAILED" if blocked else "RECEIVED"))
            raw += "\r\n"
            encoded = raw.encode("ascii")
            lines.append(f"A750P0_V3_PROBE phase={phase} invocation={invocation} pid={2000+invocation} "
                         f"creation_filetime={10000+invocation*10} started_filetime={10001+invocation*10} "
                         f"finished_filetime={10002+invocation*10} exit={int(bool(blocked))} "
                         f"output_bytes={len(encoded)} output_complete=1 output_hex={encoded.hex().upper()}")
    for name in ("initial", "final"):
        lines.append(f"A750P0_V3_RECOVERY_SUMMARY={name} engine_returned=1")
        for index, error in enumerate((0x80320005, 0x80320007, *([0x80320003]*4))):
            lines.append(f"A750P0_V3_RECOVERY={name} key={index} attempted=1 state=2 error={error} result_returned=0")
        for api in ("engine_open", "snapshot_begin", "snapshot_end", "engine_close"):
            lines.append(f"A750P0_V3_RECOVERY={name} api={api} attempted=1 error=0")
    for name in ("initial", "final", "baseline", "active", "recovered", "existing_events"):
        lines.append(f"A750P0_V3_PROCESS={name} attempted=1 payload_stable=1 completed=1 stopped=1 job_empty=1 expected_exit=1 "
                     "outcome=1 worker_exit=0 supervisor_exit=0 error=0 worker_error=0 supervisor_error=0 cleanup_error=0")
    lines += ["A750P0_V3_BEHAVIOR_MATRIX_MATCHED=1", "A750P0_V3_LISTENER_CHECKS_PASSED=3", "A750P0_V3_ACTIVE_TO_ABSENCE_MS=456"]
    lines += ["A750P0_V3_" + claim + "=False" for claim in (
        "ATTRIBUTION_PROVED", "LISTENER_IDENTITY_PROVED", "HARD_DEADLINE_PROVED", "PRODUCTION_AUTHORIZED",
        "EVENT_PROCESS_IDENTITY_PROVED", "COMPLETE_FILTER_COVERAGE")]
    # No usable events must not silently become PID attribution.
    lines += ["A750P0_V3_EVENT_OBSERVATION count=0 complete=1 truncated=0 timed_out=0 malformed=0 collection_enabled=1 keyword_mask=0 options_typed=1 options_unchanged=1 window_start=100 window_end=200",
              "A750P0_V3_DROP_METADATA_MATCHED=0",
              "A750P0_V3_LISTENER_CLEANUP attempted=1 no_child_created=0 stopped=1 job_empty=1 endpoints_released=1 forced=0 exit=0 signal_error=0 terminate_error=0 wait_error=0 job_error=0 close_error=0 service_error=0 socket_close_error=0 winsock_cleanup_error=0 endpoint_query_error=0"]
    return ("\n".join(lines) + "\n").encode("ascii")


class RuntimeEvidenceTests(unittest.TestCase):
    def assert_rejected(self, content, exit_code=3):
        result = review.review_transcript(content, exit_code)
        self.assertEqual(result["classification"], "INCOMPLETE_OR_FAILED")
        self.assertTrue(result["findings"])
        self.assertFalse(result["production_authorized"])
        return result

    def test_complete_fabricated_trace_is_only_inconclusive(self):
        result = review.review_transcript(fixture(), 3)
        self.assertEqual(result["classification"], "BEHAVIOR_AND_LOCAL_RECOVERY_CONSISTENT_INCONCLUSIVE")
        self.assertEqual(result["validated_probe_rows"], 30)
        self.assertEqual(result["findings"], [])
        for key in ("source_authenticity_verified", "host_guest_isolation_verified", "pid_attribution_proved", "production_authorized", "hard_deadline_proved"):
            self.assertIs(result[key], False)

    def test_summary_bools_without_raw_calls_are_rejected(self):
        self.assert_rejected(b"\n".join(line for line in fixture().splitlines() if not line.startswith(b"A750P0_V3_PROBE ")))

    def test_altered_wsa_error_is_not_expected_block(self):
        content = fixture().replace(b"10013".hex().upper().encode(), b"10061".hex().upper().encode())
        self.assertNotEqual(content, fixture())
        self.assert_rejected(content)

    def test_partial_udp_timeout_retains_independent_listener_failure(self):
        lines = fixture().splitlines()
        partial = []
        for line in lines:
            if line.startswith(b"A750P0_V3_PROBE "):
                invocation = int(line.split(b"invocation=", 1)[1].split(b" ", 1)[0])
                if invocation >= 15:
                    continue
                if invocation == 14:
                    line = line.replace(b"10013".hex().upper().encode(), b"10060".hex().upper().encode())
            partial.append(line)
        content = b"\n".join(partial).replace(b"endpoints_released=1", b"endpoints_released=0")
        result = self.assert_rejected(content, 2)
        self.assertEqual(result["observed_probe_rows"], 15)
        self.assertEqual(result["validated_probe_rows"], 14)
        self.assertTrue({"EXPECTED_EXIT_3_INCONCLUSIVE", "THIRTY_ORDERED_PROBE_ROWS_REQUIRED",
                         "RAW_PROBE_BEHAVIOR_MISMATCH:14", "LISTENER_CLEANUP_UNVERIFIED"}
                        .issubset(result["findings"]))

    def test_invalid_individual_values_do_not_hide_other_cleanup_checks(self):
        content = fixture().replace(b"creation_filetime=10000", b"creation_filetime=invalid", 1)
        content = content.replace(b"PHASE=0 count=10", b"PHASE=0 count=invalid", 1)
        content = content.replace(b"key=0 attempted=1 state=2 error=", b"key=0 attempted=1 state=invalid error=", 1)
        content = content.replace(b"endpoints_released=1", b"endpoints_released=0")
        result = self.assert_rejected(content)
        self.assertEqual(result["observed_probe_rows"], 30)
        self.assertEqual(result["validated_probe_rows"], 29)
        self.assertEqual(result["findings"].count("NON_CANONICAL_UNSIGNED_INTEGER"), 3)
        self.assertIn("LISTENER_CLEANUP_UNVERIFIED", result["findings"])

    def test_extra_rows_do_not_amplify_probe_diagnostics(self):
        original = fixture()
        row = next(line for line in original.splitlines() if line.startswith(b"A750P0_V3_PROBE "))
        result = self.assert_rejected(original + (row + b"\n") * 100)
        self.assertEqual(result["observed_probe_rows"], 130)
        self.assertEqual(result["validated_probe_rows"], 30)
        self.assertEqual(result["findings"].count("PROBE_ORDER_OR_SCOPE_CHANGED"), 1)

    def test_nontarget_block_or_endpoint_expansion_is_rejected(self):
        for old, new in ((b"CNG_NON_TARGET_RESULT=SUCCESS", b"CNG_NON_TARGET_RESULT=FAILED "),
                         (b"127.0.0.1:7898", b"127.0.0.2:7898")):
            with self.subTest(old=old):
                self.assert_rejected(fixture().replace(old.hex().upper().encode(), new.hex().upper().encode()))

    def test_duplicate_probe_and_order_changed_are_rejected(self):
        raw = fixture()
        rows = [line for line in raw.splitlines() if line.startswith(b"A750P0_V3_PROBE ")]
        self.assert_rejected(raw + rows[0] + b"\n")
        self.assert_rejected(raw.replace(b"invocation=1 pid=", b"invocation=0 pid=", 1))

    def test_wrong_length_missing_hex_and_truncated_output_are_rejected(self):
        for old, new in ((b"output_complete=1", b"output_complete=0"), (b"output_bytes=", b"output_bytes=999"),
                         (b"output_hex=", b"missing_hex="), (b"output_hex=54", b"output_hex=GG")):
            with self.subTest(old=old):
                self.assert_rejected(fixture().replace(old, new, 1))

    def test_exit_0_dry_run_and_exit_2_failure_are_rejected(self):
        for exit_code in (0, 1, 2, True, "3"):
            self.assert_rejected(fixture(), exit_code)

    def test_process_failure_or_unstable_delivery_is_not_recovery(self):
        for old, new in ((b"payload_stable=1", b"payload_stable=0"), (b"job_empty=1", b"job_empty=0"),
                         (b"outcome=1", b"outcome=2"), (b"worker_exit=0", b"worker_exit=29")):
            self.assert_rejected(fixture().replace(old, new, 1))

    def test_query_error_missing_snapshot_or_returned_object_is_not_absence(self):
        for old, new in ((b"engine_returned=1", b"engine_returned=0"), (b"state=2", b"state=0"),
                         (b"result_returned=0", b"result_returned=1"), (b"api=snapshot_end attempted=1 error=0", b"api=snapshot_end attempted=1 error=5")):
            self.assert_rejected(fixture().replace(old, new, 1))

    def test_not_found_error_is_object_type_specific(self):
        self.assert_rejected(fixture().replace(str(0x80320005).encode(), str(0x80320003).encode(), 1))

    def test_close_attempt_is_not_close_completion(self):
        self.assert_rejected(fixture().replace(b"close_attempted=1 close_completed=1", b"close_attempted=1 close_completed=0"))

    def test_cleanup_latch_or_timed_out_absence_is_not_consistent(self):
        for old, new in ((b"CLEANUP_FLAGS=0", b"CLEANUP_FLAGS=4"), (b"ACTIVE_TO_ABSENCE_MS=456", b"ACTIVE_TO_ABSENCE_MS=60000"),
                         (b"PRIMARY=0", b"PRIMARY=7"), (b"final_observer_attempted=1", b"final_observer_attempted=0")):
            self.assert_rejected(fixture().replace(old, new))

    def test_timewait_or_forced_listener_cleanup_is_not_released(self):
        for old, new in ((b"endpoints_released=1", b"endpoints_released=0"), (b"forced=0", b"forced=1"),
                         (b"endpoint_query_error=0", b"endpoint_query_error=5")):
            self.assert_rejected(fixture().replace(old, new))

    def test_filter_numeric_ids_must_exist_and_be_distinct(self):
        self.assert_rejected(fixture().replace(b"index=0 id=101", b"index=0 id=102"))
        self.assert_rejected(fixture().replace(b"index=0 id=101", b"index=0 id=0"))

    def test_claim_escalation_or_duplicate_summary_is_rejected(self):
        self.assert_rejected(fixture().replace(b"PRODUCTION_AUTHORIZED=False", b"PRODUCTION_AUTHORIZED=True"))
        self.assert_rejected(fixture() + b"A750P0_V3_BEHAVIOR_MATRIX_MATCHED=1\n")

    def test_process_identity_and_time_interval_are_checked(self):
        self.assert_rejected(fixture().replace(b"pid=2001 creation_filetime=10010", b"pid=2000 creation_filetime=10000"))
        self.assert_rejected(fixture().replace(b"finished_filetime=10002", b"finished_filetime=9999"))
        self.assert_rejected(fixture().replace(b"pid=2000 ", b"pid=4294967296 "))

    def test_event_unavailability_does_not_hide_observer_cleanup_failure(self):
        content = fixture()
        original = next(line for line in content.splitlines() if line.startswith(b"A750P0_V3_PROCESS=existing_events "))
        unavailable = original.replace(b"outcome=1 worker_exit=0 supervisor_exit=0", b"outcome=2 worker_exit=43 supervisor_exit=33")
        unavailable = unavailable.replace(b"completed=1", b"completed=0")
        self.assertEqual(review.review_transcript(content.replace(original, unavailable), 3)["findings"], [])
        for before, after in ((b"stopped=1", b"stopped=0"), (b"job_empty=1", b"job_empty=0"),
                              (b"cleanup_error=0", b"cleanup_error=5")):
            self.assert_rejected(content.replace(original, unavailable.replace(before, after)))

    def test_oversized_file_prefix_is_not_labeled_as_whole_file_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oversized.stdout.txt"
            path.write_bytes(b"x" * (review.MAX_TRANSCRIPT_BYTES + 100))
            out = io.StringIO()
            with patch("sys.argv", ["review", str(path), "--exit-code", "3"]), redirect_stdout(out):
                self.assertEqual(review.main(), 1)
            result = json.loads(out.getvalue())
            self.assertIsNone(result["transcript_sha256"])
            self.assertIs(result["input_truncated_for_review"], True)

    def test_transcript_bounds_and_duplicate_fields_are_rejected(self):
        self.assert_rejected(b"x" * (review.MAX_TRANSCRIPT_BYTES + 1))
        self.assert_rejected(b"x" * 8193 + b"\n" + fixture())
        self.assert_rejected(fixture().replace(b"pid=2000 ", b"pid=2000 pid=2000 "))


if __name__ == "__main__":
    unittest.main()

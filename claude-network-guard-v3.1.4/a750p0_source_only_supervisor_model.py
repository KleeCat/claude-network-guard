"""Pure transition model for the proposed A750 P0 independent supervisor.

All inputs are fabricated review evidence. This is NOT an OS supervisor: it
does not authenticate IPC, own process handles, read a clock, call BFE, start a
probe, or grant authorization. A caller's claimed identity/absence is not proof.
The unchanged 30-call plan and 60,000 ms bound are modeled, never certified.
"""
from dataclasses import dataclass
from typing import Optional

from a750p0_source_only_fail_closed_model import SIX_ROLES

ACTIVE_BUDGET_MS = 60000
PROBE_TIMEOUT_MS = 8000
CASES = (
    "TCP4_PROXY_7898", "TCP4_OTHERPORT_7899", "UDP4_7898",
    "TCP6_7898", "UDP6_7898",
)
PHASES = ("BASELINE", "ACTIVE", "RECOVERED")
OWNED_KEYS = tuple(zip(SIX_ROLES, (
    "A7503220-7A32-4D00-8000-000000000001",
    "A7503220-7A32-4D00-8000-000000000002",
    "A7503220-7A32-4D00-8000-000000000011",
    "A7503220-7A32-4D00-8000-000000000012",
    "A7503220-7A32-4D00-8000-000000000013",
    "A7503220-7A32-4D00-8000-000000000014",
)))


def planned_calls(phase):
    if phase not in PHASES:
        raise ValueError("unknown phase")
    return tuple(
        (f"{phase}_{identity}_{case}",
         "BLOCK" if phase == "ACTIVE" and identity == "TARGET"
         and case != "TCP4_PROXY_7898" else "PASS")
        for case in CASES for identity in ("TARGET", "NONTARGET")
    )


def _token(value):
    return type(value) is str and 0 < len(value) <= 128 and value.isprintable()


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    creation_id: str

    def __post_init__(self):
        if type(self.pid) is not int or self.pid <= 0 or not _token(self.creation_id):
            raise ValueError("invalid synthetic process identity")


@dataclass(frozen=True)
class Ownership:
    run_id: str
    worker: ProcessIdentity
    supervisor: ProcessIdentity
    job_id: str
    writer_engine_id: str
    readonly_engine_id: str

    def __post_init__(self):
        if (type(self.worker) is not ProcessIdentity
                or type(self.supervisor) is not ProcessIdentity
                or self.worker.pid == self.supervisor.pid):
            raise ValueError("supervisor must be a distinct process")
        tokens = (self.run_id, self.job_id, self.writer_engine_id,
                  self.readonly_engine_id)
        if not all(_token(value) for value in tokens):
            raise ValueError("invalid synthetic ownership token")
        if self.writer_engine_id == self.readonly_engine_id:
            raise ValueError("independent read-only engine required")


@dataclass(frozen=True)
class SupervisorSnapshot:
    state: str
    primary_error: Optional[str]
    cleanup_errors: tuple
    completed_per_phase: tuple
    stop_new_probes: bool
    simulated_six_keys_absent: bool
    terminal_claim: str
    active_probe_only_worst_case_ms: int = 80000
    active_probe_only_worst_case_fits_budget: bool = False
    source_only: bool = True
    actual_guest_executed: bool = False
    independent_supervisor_implemented: bool = False
    independent_absence_proved: bool = False
    hard_wallclock_proved: bool = False
    independent_event_attribution_proved: bool = False
    production_authorized: bool = False


class SyntheticSupervisor:
    """Fail-closed event ordering over immutable synthetic ownership.

    ``cleanup_reserve_ms`` is a positive review assumption, not an approved
    runtime allocation. Every active probe reserves its full existing 8 s
    timeout plus this margin; fitting a call does not make ten worst-case calls
    fit the 60 s budget. Time is supplied by the test, never measured here.
    """

    _FIELDS = {
        "begin_probe": {"invocation_id"},
        "probe_result": {"invocation_id", "outcome"},
        "begin_write": set(),
        "readback_ok": set(),
        "failure": {"error"},
        "tick": set(),
        "close_result": {"status"},
        "worker_stopped": {"worker_exited", "job_empty"},
        "absence_result": {"observer", "engine_id", "readonly", "rows"},
    }

    def __init__(self, ownership, *, cleanup_reserve_ms):
        if type(ownership) is not Ownership:
            raise ValueError("frozen ownership required")
        if (type(cleanup_reserve_ms) is not int
                or not 0 < cleanup_reserve_ms < ACTIVE_BUDGET_MS):
            raise ValueError("positive synthetic cleanup reserve required")
        self._ownership = ownership
        self._reserve = cleanup_reserve_ms
        self._state = "BASELINE"
        self._last_ms = None
        self._deadline_ms = None
        self._counts = {phase: 0 for phase in PHASES}
        self._inflight = None
        self._primary = None
        self._cleanup = []
        self._close = None
        self._worker_stopped = False
        self._stop_reported = False
        self._absence_reported = False
        self._absence = False

    @property
    def ownership(self):
        return self._ownership

    def snapshot(self):
        if self._state == "COMPLETE" and not self._primary and not self._cleanup:
            claim = "SIMULATED_MATRIX_COMPLETE_ATTRIBUTION_UNPROVEN"
        elif self._deadline_ms is None:
            claim = "ABORT_BEFORE_WRITE" if self._primary else "MODEL_IN_PROGRESS"
        elif (self._absence and self._close == "SUCCESS"
              and self._worker_stopped and not self._cleanup):
            claim = "RECOVERED_BEHAVIOR_UNVERIFIED"
        else:
            claim = "RECOVERY_UNVERIFIED"
        return SupervisorSnapshot(
            self._state, self._primary, tuple(self._cleanup),
            tuple((phase, self._counts[phase]) for phase in PHASES),
            bool(self._primary or self._cleanup or self._inflight
                 or self._state not in PHASES), self._absence, claim,
        )

    def _fail(self, error):
        if self._primary is None:
            self._primary = error
        self._state = "HALTED"

    def _cleanup_fail(self, error):
        if error not in self._cleanup:
            self._cleanup.append(error)
        self._state = "HALTED"

    def step(self, kind, now_ms, ownership, **data):
        """Accept one fabricated event; malformed input irreversibly halts probes.

        Cleanup evidence may still be collected after failure/deadline expiry,
        but it cannot clear the first error or restart the matrix.
        """
        if type(now_ms) is not int or now_ms < 0:
            self._fail("INVALID_CLOCK")
            return self.snapshot()
        if self._last_ms is not None and now_ms < self._last_ms:
            self._fail("CLOCK_REVERSED")
            return self.snapshot()
        self._last_ms = now_ms
        if type(ownership) is not Ownership or ownership != self._ownership:
            self._fail("OWNERSHIP_MISMATCH")
            return self.snapshot()
        if (type(kind) is not str or kind not in self._FIELDS
                or set(data) != self._FIELDS[kind]):
            self._fail("INVALID_MESSAGE")
            return self.snapshot()
        # Include close and independent absence observation in the same budget.
        if (self._deadline_ms is not None and not self._absence_reported
                and now_ms >= self._deadline_ms):
            self._fail("ACTIVE_DEADLINE_EXCEEDED")
        if self._state == "COMPLETE":
            self._fail("MESSAGE_AFTER_COMPLETION")
            return self.snapshot()
        if kind == "failure":
            self._fail(data["error"] if _token(data["error"]) else "INVALID_ERROR")
        elif kind == "tick":
            if self._inflight and now_ms - self._inflight[1] >= PROBE_TIMEOUT_MS:
                self._fail("PROBE_TIMEOUT")
        elif kind in ("begin_probe", "probe_result", "begin_write", "readback_ok"):
            if self._primary or self._cleanup:
                return self.snapshot()
            self._progress(kind, now_ms, data)
        else:
            self._record_cleanup(kind, data)
        return self.snapshot()

    def _progress(self, kind, now_ms, data):
        if kind == "begin_write":
            if self._state != "READY" or self._inflight:
                self._fail("WRITE_BEFORE_COMPLETE_BASELINE")
                return
            # Timer is armed before the modeled session/filter write begins.
            self._deadline_ms = now_ms + ACTIVE_BUDGET_MS
            self._state = "ACTIVE_READBACK"
            return
        if kind == "readback_ok":
            if self._state != "ACTIVE_READBACK":
                self._fail("READBACK_OUT_OF_ORDER")
            else:
                self._state = "ACTIVE"
            return
        if self._state not in PHASES:
            self._fail("PROBE_OUT_OF_ORDER")
            return
        invocation, expected = planned_calls(self._state)[self._counts[self._state]]
        if type(data["invocation_id"]) is not str or data["invocation_id"] != invocation:
            self._fail("PROBE_ID_MISMATCH")
            return
        if kind == "begin_probe":
            if self._inflight:
                self._fail("OVERLAPPING_PROBE")
            elif (self._state == "ACTIVE" and now_ms + PROBE_TIMEOUT_MS
                  + self._reserve >= self._deadline_ms):
                self._fail("INSUFFICIENT_ACTIVE_BUDGET")
            else:
                self._inflight = (invocation, now_ms)
            return
        if not self._inflight or self._inflight[0] != invocation:
            self._fail("PROBE_RESULT_WITHOUT_START")
        elif now_ms - self._inflight[1] >= PROBE_TIMEOUT_MS:
            self._fail("PROBE_TIMEOUT")
        elif type(data["outcome"]) is not str or data["outcome"] != expected:
            self._fail("PROBE_OUTCOME_MISMATCH")
        else:
            self._inflight = None
            self._counts[self._state] += 1
            if self._counts[self._state] == 10:
                self._state = {"BASELINE": "READY", "ACTIVE": "CLOSE_REQUIRED",
                               "RECOVERED": "COMPLETE"}[self._state]

    def _record_cleanup(self, kind, data):
        if self._deadline_ms is None:
            self._fail("CLEANUP_BEFORE_WRITE")
            return
        if kind == "close_result":
            if self._close is not None:
                self._cleanup_fail("DUPLICATE_CLOSE_RESULT")
                return
            if data["status"] not in ("SUCCESS", "FAILED", "UNKNOWN"):
                self._cleanup_fail("INVALID_CLOSE_RESULT")
                return
            if not self._primary and self._counts["ACTIVE"] != 10:
                self._fail("ACTIVE_MATRIX_INCOMPLETE")
            self._close = data["status"]
            self._state = "CLOSING"
            if self._close != "SUCCESS":
                self._cleanup_fail("SESSION_CLOSE_" + self._close)
        elif kind == "worker_stopped":
            if self._stop_reported:
                self._cleanup_fail("DUPLICATE_WORKER_STOP")
                return
            self._stop_reported = True
            self._worker_stopped = (data["worker_exited"] is True
                                    and data["job_empty"] is True)
            if not self._primary and self._counts["ACTIVE"] != 10:
                self._fail("WORKER_STOP_BEFORE_ACTIVE_COMPLETION")
            if not self._worker_stopped:
                self._cleanup_fail("WORKER_OR_JOB_NOT_STOPPED")
        elif kind == "absence_result":
            if self._absence_reported:
                self._cleanup_fail("DUPLICATE_ABSENCE_RESULT")
                return
            self._absence_reported = True
            rows = data["rows"]
            if self._close is None or not self._worker_stopped:
                self._cleanup_fail("ABSENCE_BEFORE_WORKER_AND_SESSION_CLOSURE")
            elif (type(data["observer"]) is not ProcessIdentity
                  or data["observer"] != self._ownership.supervisor
                  or type(data["engine_id"]) is not str
                  or data["engine_id"] != self._ownership.readonly_engine_id
                  or data["readonly"] is not True):
                self._cleanup_fail("ABSENCE_OBSERVER_NOT_INDEPENDENT")
            elif (type(rows) not in (tuple, list) or len(rows) != 6
                  or any(type(row) not in (tuple, list) or len(row) != 3
                         for row in rows)
                  or any(type(value) is not str for row in rows for value in row)
                  or sorted((row[0], row[1]) for row in rows) != sorted(OWNED_KEYS)):
                self._cleanup_fail("ABSENCE_SCOPE_MISMATCH")
            elif any(row[2] != "ABSENT" for row in rows):
                self._cleanup_fail("OWNED_KEY_PRESENT_OR_UNREADABLE")
            else:
                self._absence = True
            if (self._absence and self._close == "SUCCESS"
                    and not self._primary and not self._cleanup):
                self._state = "RECOVERED"
            else:
                self._state = "HALTED"

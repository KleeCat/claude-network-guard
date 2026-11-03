"""P0G4 independent-process watchdog rehearsal on temp *fake JSON only*.

THIS IS NOT A REAL AUDIT POLICY ROLLBACK SUPERVISOR.
No auditpol, PowerShell, Guest, WFP, sockets, privileged writes or network I/O.
Only a uniquely marked tempfile directory and fixed synthetic JSON fixtures
are accepted. The watchdog survives its synthetic producer's abrupt exit.
The normal protocol makes the watchdog the only fake-state writer: producers
request a change, never apply it themselves. A stale ready file consequently
cannot let a late producer undo an already completed restoration. This is a
cooperative tempfile protocol, not an adversarial filesystem security boundary.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

PREFIX = "cng-p0g4-sim-"
MARKER = b"CNG_P0G4_SYNTHETIC_TEMPFILE_ONLY_V1\n"
PRE = {"schema": "CNG_P0G4_SYNTHETIC_ONLY", "connection": "NONE",
       "packet_drop": "NONE"}
POST = {"schema": "CNG_P0G4_SYNTHETIC_ONLY", "connection": "SUCCESS_AND_FAILURE",
        "packet_drop": "FAILURE"}
FILES = ("marker.txt", "pre.json", "current.json", "ready.json", "result.json",
         "request.claim", "request.json", "applied.json")
SUCCESS_VALUES = {"SIM_RESTORED", "SIM_ALREADY_PRE"}


def encode(o):
    return (json.dumps(o, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def validate(root, token):
    if not isinstance(token, str) or len(token) != 32 or any(
        ch not in "0123456789abcdef" for ch in token
    ):
        raise ValueError("synthetic token invalid")
    p = Path(root)
    if not p.is_absolute() or p.is_symlink() or not p.is_dir():
        raise ValueError("root is not an absolute real directory")
    if not p.name.startswith(PREFIX) or p.parent.resolve() != Path(tempfile.gettempdir()).resolve():
        raise ValueError("root must be a direct synthetic tempfile directory")
    if (p / "marker.txt").is_symlink() or (p / "marker.txt").read_bytes() != MARKER + token.encode("ascii") + b"\n":
        raise ValueError("synthetic marker mismatch")
    for name in FILES:
        if (p / name).is_symlink():
            raise ValueError("symlink prohibited")
    return p


def initialize(root, token):
    p = Path(root)
    if not p.is_absolute() or p.is_symlink() or p.parent.resolve() != Path(tempfile.gettempdir()).resolve() or not p.name.startswith(PREFIX):
        raise ValueError("not a synthetic tempfile")
    if any((p / name).exists() or (p / name).is_symlink() for name in FILES):
        raise ValueError("synthetic directory not empty")
    (p / "marker.txt").write_bytes(MARKER + token.encode("ascii") + b"\n")
    (p / "pre.json").write_bytes(encode(PRE))
    (p / "current.json").write_bytes(encode(PRE))
    validate(str(p), token)


def fixed_write(p, value):
    """Atomic replace of a *synthetic temp file*, never an OS policy file."""
    if p.name not in ("current.json", "ready.json", "result.json",
                      "request.json", "applied.json"):
        raise ValueError("not a synthetic mutable field")
    if p.is_symlink():
        raise ValueError("symlink prohibited")
    tmp = p.with_name("." + p.name + ".safe-new")
    if tmp.exists() or tmp.is_symlink():
        raise ValueError("unexpected temporary entry")
    try:
        with open(tmp, "xb") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        if p.is_symlink():
            raise ValueError("symlink appeared")
        os.replace(str(tmp), str(p))
    finally:
        if tmp.exists():
            tmp.unlink()


def request_value(token):
    return {"request": "APPLY_FIXED_SYNTHETIC_POST", "token": token}


def ready_value(token):
    return {"ready": True, "simulated": True, "token": token,
            "state_writer": "WATCHDOG_ONLY"}


def watch(root, token, delay_ms):
    p = validate(root, token)
    if type(delay_ms) is not int or not 250 <= delay_ms <= 2500:
        raise ValueError("synthetic delay outside safety bounds")
    if any((p / name).exists() for name in
           ("ready.json", "result.json", "request.claim", "request.json", "applied.json")):
        raise ValueError("replayed watchdog not permitted")
    if (p / "pre.json").read_bytes() != encode(PRE) or (p / "current.json").read_bytes() != encode(PRE):
        raise ValueError("initial synthetic prestate mismatch")
    deadline = time.monotonic() + delay_ms / 1000.0
    accepted = False
    request_error = None
    fixed_write(p / "ready.json", encode(ready_value(token)))
    while time.monotonic() < deadline:
        if not accepted and (p / "request.json").exists():
            try:
                validate(root, token)
                if ((p / "request.claim").read_bytes() != token.encode("ascii") or
                        (p / "request.json").read_bytes() != encode(request_value(token)) or
                        (p / "pre.json").read_bytes() != encode(PRE) or
                        (p / "current.json").read_bytes() != encode(PRE)):
                    raise ValueError("synthetic request or fresh prestate mismatch")
                # Only this process can apply a normal-protocol change, and it
                # never accepts another request once restoration starts.
                if time.monotonic() >= deadline:
                    break
                fixed_write(p / "current.json", encode(POST))
                accepted = True
                fixed_write(p / "applied.json", encode({"applied": True, "token": token}))
            except (OSError, ValueError):
                request_error = "SIM_REQUEST_REJECTED"
                break
        time.sleep(0.025)
    try:
        validate(root, token)
        if (p / "pre.json").read_bytes() != encode(PRE):
            code = "SIM_PRE_SNAPSHOT_CHANGED_UNVERIFIED"
        else:
            current = (p / "current.json").read_bytes()
            if current == encode(POST):
                fixed_write(p / "current.json", encode(PRE))
                code = ("SIM_RESTORED" if (p / "current.json").read_bytes()
                        == encode(PRE) else "SIM_CONFLICT_UNVERIFIED")
            elif current == encode(PRE):
                code = "SIM_ALREADY_PRE"
            else:
                code = "SIM_CONFLICT_UNVERIFIED"
    except (OSError, ValueError):
        code = "SIM_CONFLICT_UNVERIFIED"
    result = {
        "code": code,
        "request_accepted": accepted,
        "primary_error": request_error,
        "simulated": True,
        "synthetic_file_restore_observed": code == "SIM_RESTORED",
        "actual_guest_audit_policy_changed": False,
        "actual_guest_audit_policy_restored": False,
        "real_independent_supervisor_ready": False,
        "hard_deadline_proved": False,
        "wfp_writer_or_network_executed": False,
    }
    fixed_write(p / "result.json", encode(result))
    return 0 if code in SUCCESS_VALUES and request_error is None else 15


def request_change(root, token, timeout_ms=2500):
    """Request one fake change; a producer never writes current.json."""
    p = validate(root, token)
    if type(timeout_ms) is not int or not 250 <= timeout_ms <= 2500:
        raise ValueError("synthetic request timeout outside safety bounds")
    if ((p / "ready.json").read_bytes() != encode(ready_value(token)) or
            (p / "result.json").exists()):
        raise RuntimeError("synthetic watchdog not accepting requests")
    # Exclusive creation prevents two producers from replacing each other's
    # request. A crash between claim and publication cannot change fake state.
    with open(p / "request.claim", "xb") as claim:
        claim.write(token.encode("ascii"))
        claim.flush()
        os.fsync(claim.fileno())
    fixed_write(p / "request.json", encode(request_value(token)))
    until = time.monotonic() + timeout_ms / 1000.0
    while time.monotonic() < until:
        validate(root, token)
        if (p / "result.json").exists():
            raise RuntimeError("synthetic request expired before acknowledgement")
        if (p / "applied.json").exists():
            if (p / "applied.json").read_bytes() != encode({"applied": True, "token": token}):
                raise ValueError("synthetic acknowledgement mismatch")
            return
        time.sleep(0.02)
    raise RuntimeError("synthetic change acknowledgement timeout")


def reap(watcher):
    """Reap only the process handle created by this caller, even on failure."""
    try:
        # Let a live watchdog finish its bounded fake restoration first.
        watcher.wait(timeout=4.0)
    except subprocess.TimeoutExpired:
        watcher.kill()
        watcher.wait(timeout=4.0)


def crash_producer(root, token, delay_ms):
    p = validate(root, token)
    script = str(Path(__file__).resolve())
    command = [sys.executable, "-I", script, "watch", str(p), token, str(delay_ms)]
    watcher = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               close_fds=True)
    try:
        until = time.monotonic() + 4.0
        while time.monotonic() < until:
            if watcher.poll() is not None:
                raise RuntimeError("synthetic watchdog did not start")
            if (p / "ready.json").exists():
                break
            time.sleep(0.02)
        else:
            raise RuntimeError("synthetic watchdog readiness timeout")
        request_change(root, token)
        # Abrupt producer exit deliberately skips finally. The independent
        # watchdog owns the pending fake-state restoration and survives.
        os._exit(29)
    finally:
        # A startup/protocol failure must not abandon the child process.
        reap(watcher)


def main(argv):
    if len(argv) != 5 or argv[1] not in ("watch", "crash-producer", "request"):
        return 12
    try:
        delay = int(argv[4])
        if argv[1] == "watch":
            return watch(argv[2], argv[3], delay)
        if argv[1] == "request":
            request_change(argv[2], argv[3], delay)
            return 0
        crash_producer(argv[2], argv[3], delay)
    except (OSError, ValueError, RuntimeError):
        return 12
    return 12


if __name__ == "__main__":
    sys.exit(main(sys.argv))

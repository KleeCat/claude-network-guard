"""P0G4 independent-process watchdog rehearsal on temp *fake JSON only*.

THIS IS NOT A REAL AUDIT POLICY ROLLBACK SUPERVISOR.
No auditpol, PowerShell, Guest, WFP, sockets, privileged writes or network I/O.
Only a uniquely marked tempfile directory and fixed synthetic JSON fixtures
are accepted. The watchdog survives its synthetic producer's abrupt exit.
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
FILES = ("marker.txt", "pre.json", "current.json", "ready.json", "result.json")
COMPLETE_VALUES = {"SIM_RESTORED", "SIM_ALREADY_PRE", "SIM_CONFLICT_UNVERIFIED",
                   "SIM_PRE_SNAPSHOT_CHANGED_UNVERIFIED"}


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
    if p.name not in ("current.json", "ready.json", "result.json"):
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


def watch(root, token, delay_ms):
    p = validate(root, token)
    if type(delay_ms) is not int or not 250 <= delay_ms <= 2500:
        raise ValueError("synthetic delay outside safety bounds")
    if (p / "ready.json").exists() or (p / "result.json").exists():
        raise ValueError("replayed watchdog not permitted")
    if (p / "pre.json").read_bytes() != encode(PRE) or (p / "current.json").read_bytes() != encode(PRE):
        raise ValueError("initial synthetic prestate mismatch")
    started = time.monotonic()
    # The independent process is ready BEFORE the fake producer may change state.
    fixed_write(p / "ready.json", encode({"ready": True, "simulated": True}))
    while (time.monotonic() - started) * 1000 < delay_ms:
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
        "simulated": True,
        "synthetic_file_restore_observed": code == "SIM_RESTORED",
        "actual_guest_audit_policy_changed": False,
        "actual_guest_audit_policy_restored": False,
        "real_independent_supervisor_ready": False,
        "hard_deadline_proved": False,
        "wfp_writer_or_network_executed": False,
    }
    fixed_write(p / "result.json", encode(result))
    return 0 if code in COMPLETE_VALUES else 15


def crash_producer(root, token, delay_ms):
    p = validate(root, token)
    script = str(Path(__file__).resolve())
    command = [sys.executable, "-I", script, "watch", str(p), token, str(delay_ms)]
    watcher = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               close_fds=True)
    until = time.monotonic() + 4.0
    while time.monotonic() < until:
        if (p / "ready.json").exists():
            break
        if watcher.poll() is not None:
            raise RuntimeError("synthetic watchdog did not start")
        time.sleep(0.02)
    else:
        watcher.terminate()
        raise RuntimeError("synthetic watchdog readiness timeout")
    # Only a fake JSON value, followed by the producer abruptly exiting
    # without running any cleanup or restoring the fake state.
    fixed_write(p / "current.json", encode(POST))
    os._exit(29)


def main(argv):
    if len(argv) != 5 or argv[1] not in ("watch", "crash-producer"):
        return 12
    try:
        delay = int(argv[4])
        if argv[1] == "watch":
            return watch(argv[2], argv[3], delay)
        crash_producer(argv[2], argv[3], delay)
    except (OSError, ValueError, RuntimeError):
        return 12
    return 12


if __name__ == "__main__":
    sys.exit(main(sys.argv))

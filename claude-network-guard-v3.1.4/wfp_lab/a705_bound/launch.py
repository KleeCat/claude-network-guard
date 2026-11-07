"""Unprivileged launcher for the closed A7-05 bound-source follow-up."""

from pathlib import Path
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "a705_fakeip"
if not BASE.exists():
    BASE = (
        HERE.parent
        / "claude-network-guard/claude-network-guard-v3.1.4/wfp_lab/a705_fakeip"
    )
BASE = BASE.resolve()
PIN = "19cbe7ba1523a92ed2d0a30716ea093de57db05b7844db23de2b9c21fd7a1afa"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot():
    return {
        "addresses": json.loads(subprocess.check_output(["ip", "-j", "addr"])),
        **{
            f"{kind}{family}": json.loads(
                subprocess.check_output(["ip", f"-{family}", "-j", *args])
            )
            for family in (4, 6)
            for kind, args in {
                "routes": ["route", "show", "table", "all"],
                "rules": ["rule", "show"],
            }.items()
        },
    }


def sources():
    return {
        "launch.py": digest(HERE / "launch.py"),
        "run_bound.py": digest(HERE / "run_bound.py"),
        "base_run_lab.py": digest(BASE / "run_lab.py"),
        "peer.py": digest(BASE / "peer.py"),
    }


binary = HERE / "mihomo-v1.19.33"
if digest(binary) != PIN or binary.stat().st_size != 62079102:
    raise RuntimeError("pinned binary mismatch before namespace execution")
nonce = uuid.uuid4().hex
out = HERE / ("run-" + nonce)
out.mkdir()
meta = {
    "schema": "CNG_A705_BOUND_OUTER_V1",
    "nonce": nonce,
    "host_namespaces": {
        k: os.readlink(f"/proc/self/ns/{k}") for k in ("net", "user", "mnt", "pid")
    },
    "host_pid": os.getpid(),
    "binary_sha256": PIN,
    "sources_before": sources(),
    "network_before": snapshot(),
    "files_before": {p: digest(Path(p)) for p in ("/etc/resolv.conf", "/etc/hosts")},
    "started_ns": time.time_ns(),
}
(out / "outer-before.json").write_text(json.dumps(meta, indent=2) + "\n")
cmd = [
    "unshare",
    "--user",
    "--map-root-user",
    "--net",
    "--mount",
    "--pid",
    "--fork",
    "--kill-child=SIGKILL",
    "--mount-proc",
    sys.executable,
    "-B",
    str(HERE / "run_bound.py"),
    "--evidence",
    str(out),
    "--nonce",
    nonce,
    "--host-context",
    json.dumps(meta["host_namespaces"]),
    "--base-fixture",
    str(BASE),
]
with (out / "runner.stdout").open("xb") as stdout, (out / "runner.stderr").open(
    "xb"
) as stderr:
    child = subprocess.Popen(cmd, stdout=stdout, stderr=stderr, start_new_session=True)
    print(json.dumps({"run": str(out), "launcher_pid": child.pid}), flush=True)
    try:
        code = child.wait(timeout=180)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        code = child.wait()
        meta["timeout"] = True
meta.update(
    exit=code,
    finished_ns=time.time_ns(),
    network_after=snapshot(),
    files_after={p: digest(Path(p)) for p in meta["files_before"]},
    sources_after=sources(),
)
meta["host_network_unchanged"] = meta["network_before"] == meta["network_after"]
meta["host_files_unchanged"] = meta["files_before"] == meta["files_after"]
meta["sources_unchanged"] = meta["sources_before"] == meta["sources_after"]
(out / "outer-after.json").write_text(json.dumps(meta, indent=2) + "\n")
print(
    json.dumps(
        {
            k: meta[k]
            for k in (
                "exit",
                "host_network_unchanged",
                "host_files_unchanged",
                "sources_unchanged",
            )
        }
    ),
    flush=True,
)
if code or not all(
    meta[k]
    for k in ("host_network_unchanged", "host_files_unchanged", "sources_unchanged")
):
    sys.exit(1)

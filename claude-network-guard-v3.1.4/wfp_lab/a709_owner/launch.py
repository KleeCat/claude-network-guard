"""Read-only host snapshots and disposable namespace launch for A7-09."""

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
                "rules": ["rule"],
            }.items()
        },
    }


def sources():
    return {
        name: digest(HERE / name)
        for name in ("launch.py", "run_owner.py", "port_owner.py", "peer.py")
    }


nonce = uuid.uuid4().hex
out = HERE / ("run-" + nonce)
out.mkdir()
meta = {
    "schema": "CNG_A709_OUTER_V1",
    "nonce": nonce,
    "host_namespaces": {
        k: os.readlink(f"/proc/self/ns/{k}") for k in ("net", "user", "mnt", "pid")
    },
    "host_pid": os.getpid(),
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
    str(HERE / "run_owner.py"),
    "--evidence",
    str(out),
    "--nonce",
    nonce,
    "--host-context",
    json.dumps(meta["host_namespaces"]),
]
with (out / "runner.stdout").open("xb") as stdout, (out / "runner.stderr").open(
    "xb"
) as stderr:
    child = subprocess.Popen(cmd, stdout=stdout, stderr=stderr, start_new_session=True)
    print(json.dumps({"run": str(out), "launcher_pid": child.pid}), flush=True)
    try:
        code = child.wait(timeout=120)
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

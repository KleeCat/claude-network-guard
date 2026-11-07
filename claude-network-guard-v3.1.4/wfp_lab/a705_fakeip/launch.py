from pathlib import Path
import hashlib, json, os, signal, subprocess, sys, time, uuid

root = Path(__file__).resolve().parent
nonce = uuid.uuid4().hex
out = root / ("run-" + nonce)
out.mkdir()
checks = {
    "addresses": ["address", "show"],
    "routes": ["route", "show", "table", "all"],
    "rules": ["rule", "show"],
}


def snapshot():
    return {
        k: json.loads(subprocess.check_output(["ip", "-j", *v]))
        for k, v in checks.items()
    }


before = snapshot()
files = {
    p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
    for p in ("/etc/resolv.conf", "/etc/hosts")
}
meta = {
    "schema": "CNG_A705_OUTER_V1",
    "nonce": nonce,
    "host_netns": os.readlink("/proc/self/ns/net"),
    "host_namespaces": {
        kind: os.readlink(f"/proc/self/ns/{kind}")
        for kind in ("net", "user", "mnt", "pid")
    },
    "host_pid": os.getpid(),
    "before": before,
    "host_files_before": files,
    "started_ns": time.time_ns(),
    "sources": {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in [root / "run_lab.py", root / "peer.py", root / "launch.py"]
    },
    "binary": json.loads((root / "binary-review.json").read_text()),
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
    str(root / "run_lab.py"),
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
    p = subprocess.Popen(cmd, stdout=stdout, stderr=stderr, start_new_session=True)
    print(
        json.dumps({"run": str(out), "nonce": nonce, "launcher_pid": p.pid}), flush=True
    )
    try:
        code = p.wait(timeout=240)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        code = p.wait()
        meta["timeout"] = True
meta.update(
    exit=code,
    finished_ns=time.time_ns(),
    after=snapshot(),
    host_files_after={
        p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in files
    },
)
meta["host_network_unchanged"] = meta["before"] == meta["after"]
meta["host_files_unchanged"] = meta["host_files_before"] == meta["host_files_after"]
(out / "outer-after.json").write_text(json.dumps(meta, indent=2) + "\n")
print(
    json.dumps(
        {
            "exit": code,
            "host_network_unchanged": meta["host_network_unchanged"],
            "host_files_unchanged": meta["host_files_unchanged"],
        }
    ),
    flush=True,
)
if code or not meta["host_network_unchanged"] or not meta["host_files_unchanged"]:
    sys.exit(1)

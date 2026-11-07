"""Closed A7-09 owner replacement and ingress/upstream fault experiment."""

from pathlib import Path
import argparse
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_json(path):
    return json.loads(path.read_text())


class Lab:
    def __init__(self, args, host):
        self.args, self.host = args, host
        self.out, self.nonce = args.evidence.resolve(), args.nonce
        self.core = os.readlink("/proc/self/ns/net")
        self.peer = None
        self.owner = None
        self.instance = None
        self.captures = []
        self.trusted = None
        self.phase = "setup"
        self.requests = 0
        self.events = (self.out / "core-events.jsonl").open("x", buffering=1)

    def log(self, typ, **fields):
        row = dict(
            type=typ,
            wall_ns=time.time_ns(),
            mono_ns=time.monotonic_ns(),
            pid=os.getpid(),
            netns=self.core,
            phase=self.phase,
            **fields,
        )
        self.events.write(json.dumps(row, sort_keys=True) + "\n")

    def save(self, name, value):
        with (self.out / name).open("x") as stream:
            json.dump(value, stream, indent=2)
            stream.write("\n")

    def state(self, name, prefix=()):
        state = {
            "netns": command(*prefix, "readlink", "/proc/self/ns/net"),
            "links": json.loads(command(*prefix, "ip", "-j", "link")),
            "addresses": json.loads(command(*prefix, "ip", "-j", "addr")),
        }
        for family in (4, 6):
            for key, args in {
                "routes": ["route", "show", "table", "all"],
                "rules": ["rule"],
            }.items():
                state[key + str(family)] = json.loads(
                    command(*prefix, "ip", f"-{family}", "-j", *args)
                )
        self.save(name + ".json", state)
        return state

    def control(self, who, verb):
        path = (
            "/run/a709/peer-control.sock"
            if who == "peer"
            else f"/run/a709/owner-{self.instance}.sock"
        )
        request = (json.dumps({"nonce": self.nonce, "command": verb}) + "\n").encode()
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(5)
            sock.connect(path)
            sock.sendall(request)
            raw = b""
            while not raw.endswith(b"\n"):
                part = sock.recv(65536)
                require(bool(part), "short control response")
                raw += part
                require(len(raw) <= 1048576, "control response length")
        value = json.loads(raw)
        self.log(
            "control",
            who=who,
            command=verb,
            instance=self.instance if who != "peer" else None,
            request_hex=request.hex(),
            response_hex=raw.hex(),
        )
        require(value.get("ok") is True, "control rejected " + who + " " + verb)
        return value

    def wait_file(self, filename, child):
        deadline = time.monotonic() + 8
        while not (self.out / filename).exists():
            require(
                child.poll() is None and time.monotonic() < deadline,
                "child readiness " + filename,
            )
            time.sleep(0.02)
        return read_json(self.out / filename)

    def capture(self, label, interface, peer=False):
        prefix = ["nsenter", "-t", str(self.peer.pid), "-n"] if peer else []
        err = (self.out / (label + ".capture.stderr")).open("xb")
        child = subprocess.Popen(
            prefix
            + [
                "tcpdump",
                "--immediate-mode",
                "-Z",
                "root",
                "-n",
                "-i",
                interface,
                "-s",
                "0",
                "-U",
                "-w",
                str(self.out / (label + ".pcap")),
            ],
            stderr=err,
            stdout=subprocess.DEVNULL,
        )
        self.captures.append((child, err, label))
        time.sleep(0.15)
        require(child.poll() is None, "capture ready " + label)

    def setup(self):
        require(
            len(json.loads(command("ip", "-j", "link"))) == 1, "fresh lo-only network"
        )
        command("mount", "--make-rprivate", "/")
        for name, contents in [
            ("resolv.conf", "nameserver 127.0.0.1\n"),
            ("hosts", "127.0.0.1 localhost\n"),
        ]:
            p = self.out / ("private-" + name)
            p.write_text(contents)
            command("mount", "--bind", str(p), "/etc/" + name)
        command(
            "mount",
            "-t",
            "tmpfs",
            "-o",
            "nosuid,nodev,noexec,size=1m",
            "a709-private-run",
            "/run",
        )
        Path("/run/a709").mkdir()
        command("mount", "--bind", str(self.out), "/run/a709")
        command("ip", "link", "set", "lo", "up")
        self.state("core-initial")
        self.peer = subprocess.Popen(
            [
                "unshare",
                "--net",
                sys.executable,
                "-B",
                str(HERE / "peer.py"),
                "--evidence",
                "/run/a709",
                "--nonce",
                self.nonce,
                "--host-netns",
                self.host["net"],
                "--core-netns",
                self.core,
            ],
            stdout=(self.out / "peer.stdout").open("xb"),
            stderr=(self.out / "peer.stderr").open("xb"),
        )
        waiting = self.wait_file("peer-waiting.json", self.peer)
        require(
            waiting["pid"] == self.peer.pid
            and waiting["netns"] not in (self.core, self.host["net"]),
            "peer actor",
        )
        command("ip", "link", "add", "egress0", "type", "veth", "peer", "name", "peer0")
        command("ip", "link", "set", "peer0", "netns", str(self.peer.pid))
        command("ip", "addr", "add", "192.0.2.1/30", "dev", "egress0")
        command("ip", "link", "set", "egress0", "up")
        prefix = ["nsenter", "-t", str(self.peer.pid), "-n"]
        command(*prefix, "ip", "link", "set", "lo", "up")
        command(*prefix, "ip", "addr", "add", "192.0.2.2/30", "dev", "peer0")
        command(*prefix, "ip", "link", "set", "peer0", "up")
        self.save(
            "network-ready.json",
            {
                "peer_pid": self.peer.pid,
                "peer_netns": waiting["netns"],
                "core_netns": self.core,
                "host_netns": self.host["net"],
            },
        )
        peer = self.wait_file("peer-ready.json", self.peer)
        self.state("peer-network-before", prefix)
        self.state("core-physical")
        self.capture("peer", "any", True)
        self.capture("core-physical", "egress0")
        self.capture("core-loopback", "lo")
        self.log(
            "setup",
            namespaces={k: os.readlink(f"/proc/self/ns/{k}") for k in self.host},
            uid_map=Path("/proc/self/uid_map").read_text(),
            peer=peer,
        )

    def owner_readback(self, label):
        require(
            self.owner is not None and self.owner.poll() is None,
            "owner alive for readback",
        )
        proc = Path("/proc") / str(self.owner.pid)
        raw_stat = (proc / "stat").read_text()
        right = raw_stat.rfind(")")
        start_ticks = int(raw_stat[right + 1 :].split()[19])
        raw_tcp = (proc / "net/tcp").read_text()
        fd_links = {}
        for fd in (proc / "fd").iterdir():
            try:
                fd_links[fd.name] = os.readlink(fd)
            except FileNotFoundError:
                continue
        listeners = []
        for line in raw_tcp.splitlines()[1:]:
            fields = line.split()
            if fields[1] == "0100007F:1EDA" and fields[3] == "0A":
                inode = int(fields[9])
                matches = [
                    fd for fd, link in fd_links.items() if link == f"socket:[{inode}]"
                ]
                require(len(matches) == 1, "owner must own exact listening inode")
                listeners.append({"inode": inode, "fd": int(matches[0]), "raw": line})
        require(len(listeners) == 1, "one owned listener")
        value = {
            "pid": self.owner.pid,
            "start_ticks": start_ticks,
            "stat_raw": raw_stat,
            "exe": os.readlink(proc / "exe"),
            "exe_sha256": digest(proc / "exe"),
            "script_sha256": digest(HERE / "port_owner.py"),
            "cmdline_hex": (proc / "cmdline").read_bytes().hex(),
            "namespaces": {k: os.readlink(proc / "ns" / k) for k in self.host},
            "uid_map": (proc / "uid_map").read_text(),
            "fd_links": fd_links,
            "tcp_table_raw": raw_tcp,
            "listener": listeners[0],
        }
        self.log("owner_readback", label=label, instance=self.instance, identity=value)
        return value

    @staticmethod
    def token(identity):
        return {
            key: identity[key]
            for key in ("pid", "start_ticks", "exe_sha256", "script_sha256")
        } | {
            "listener_inode": identity["listener"]["inode"],
            "netns": identity["namespaces"]["net"],
        }

    def start_owner(self, role, instance):
        require(self.owner is None, "old owner must be reaped")
        self.instance = instance
        self.owner = subprocess.Popen(
            [
                sys.executable,
                "-B",
                str(HERE / "port_owner.py"),
                "--evidence",
                "/run/a709",
                "--nonce",
                self.nonce,
                "--role",
                role,
                "--instance",
                instance,
                "--host-context",
                json.dumps(self.host),
                "--core-netns",
                self.core,
            ],
            stdout=(self.out / (instance + ".stdout")).open("xb"),
            stderr=(self.out / (instance + ".stderr")).open("xb"),
        )
        ready = self.wait_file(f"owner-{instance}-ready.json", self.owner)
        readback = self.owner_readback("started")
        require(
            ready["identity"]["pid"] == self.owner.pid
            and ready["identity"]["start_ticks"] == readback["start_ticks"]
            and ready["listener"]["inode"] == readback["listener"]["inode"],
            "service/parent owner binding",
        )
        self.log(
            "owner_started",
            role=role,
            instance=instance,
            ready=ready,
            identity_token=self.token(readback),
        )
        return readback

    def stop_owner(self):
        require(self.owner is not None, "owner stop requires owner")
        identity = self.owner_readback("before-stop")
        self.control("owner", "stop")
        code = self.owner.wait(timeout=6)
        stopped = read_json(self.out / f"owner-{self.instance}-stopped.json")
        raw_tcp = Path("/proc/net/tcp").read_text()
        require(
            not any(
                row.split()[1] == "0100007F:1EDA" and row.split()[3] == "0A"
                for row in raw_tcp.splitlines()[1:]
            ),
            "listener remains",
        )
        self.log(
            "owner_stopped",
            instance=self.instance,
            code=code,
            identity_token=self.token(identity),
            process_exists=Path(f"/proc/{self.owner.pid}").exists(),
            stopped=stopped,
            tcp_table_raw=raw_tcp,
        )
        require(
            code == 0 and not Path(f"/proc/{self.owner.pid}").exists(),
            "owner exit proof",
        )
        self.owner = None

    def trust(self, identity, reason):
        self.trusted = self.token(identity)
        self.log(
            "trust_enrolled",
            instance=self.instance,
            trusted=self.trusted,
            reason=reason,
        )

    def probe(self, case, destination, expected_ack, wrong_nonce=False, status=None):
        self.requests += 1
        identity = (
            self.owner_readback("request-" + case)
            if destination[0] == "127.0.0.1" and self.owner
            else None
        )
        token = self.token(identity) if identity else None
        request = (
            json.dumps(
                {"nonce": "0" * 32 if wrong_nonce else self.nonce, "case": case},
                separators=(",", ":"),
            )
            + "\n"
        ).encode()
        raw = b""
        error = None
        error_number = None
        start = time.time_ns()
        with socket.socket() as sock:
            sock.settimeout(7)
            sock.bind(("0.0.0.0", 0))
            local = sock.getsockname()
            try:
                sock.connect(destination)
                local = sock.getsockname()
                sock.sendall(request)
                while not raw.endswith(b"\n"):
                    part = sock.recv(4096)
                    if not part:
                        break
                    raw += part
                    require(len(raw) <= 4096, "ACK bounds")
            except OSError as e:
                error, error_number = repr(e), e.errno
            finally:
                local = sock.getsockname()
        end = time.time_ns()
        self.log(
            "tcp",
            id=case,
            destination=list(destination),
            local=list(local),
            start_ns=start,
            end_ns=end,
            request_hex=request.hex(),
            response_hex=raw.hex(),
            error=error,
            errno=error_number,
            owner_token=token,
            trusted_token=self.trusted,
            declared_status=status,
        )
        require(bool(raw) == expected_ack, "ACK behavior " + case)
        if raw:
            parsed = json.loads(raw)
            require(
                parsed["nonce"] == self.nonce
                and parsed["case"] == case
                and parsed["source"] == "192.0.2.1",
                "exact peer ACK " + case,
            )

    def pending_stop(self):
        case = "P17"
        self.requests += 1
        identity = self.owner_readback("pending-" + case)
        raw = ('{"nonce":"' + self.nonce + '"').encode()
        start = time.time_ns()
        with socket.socket() as sock:
            sock.settimeout(3)
            sock.connect(("127.0.0.1", 7898))
            local = sock.getsockname()
            sock.sendall(raw)
            deadline = time.monotonic() + 2
            while True:
                snapshot = self.control("owner", "snapshot")
                if snapshot["active_clients"] >= 1:
                    break
                require(time.monotonic() < deadline, "pending client not observed")
                time.sleep(0.02)
            self.stop_owner()
            response = sock.recv(4096)
        self.log(
            "pending_stop",
            id=case,
            local=list(local),
            destination=["127.0.0.1", 7898],
            request_hex=raw.hex(),
            response_hex=response.hex(),
            start_ns=start,
            end_ns=time.time_ns(),
            owner_token=self.token(identity),
            active_snapshot=snapshot,
        )
        require(response == b"", "pending client must reach EOF")

    def run(self):
        self.setup()
        self.phase = "baseline"
        self.probe("P01", ("192.0.2.2", 9443), True)
        self.phase = "original"
        original = self.start_owner("ORIGINAL", "original-1")
        self.trust(original, "initial-explicit-enrollment")
        self.probe("P02", ("127.0.0.1", 7898), True, status="SIMULATED_PATH_CONSISTENT")
        self.probe(
            "P03",
            ("127.0.0.1", 7898),
            False,
            wrong_nonce=True,
            status="APPLICATION_PROTOCOL_REJECT",
        )
        self.probe("P04", ("192.0.2.2", 9444), True)
        self.stop_owner()
        self.phase = "ingress_stopped"
        self.probe(
            "P05", ("127.0.0.1", 7898), False, status="PROXY_INGRESS_UNAVAILABLE"
        )
        self.probe("P06", ("192.0.2.2", 9444), True)
        self.phase = "replacement"
        self.start_owner("REPLACEMENT", "replacement-1")
        self.probe(
            "P07", ("127.0.0.1", 7898), True, status="PROXY_INGRESS_OWNER_UNTRUSTED"
        )
        self.probe("P08", ("192.0.2.2", 9444), True)
        self.stop_owner()
        self.phase = "recovered_unenrolled"
        recovered = self.start_owner("RECOVERED", "recovered-1")
        self.probe("P09", ("127.0.0.1", 7898), True, status="RECOVERY_REQUIRED")
        self.trust(
            self.owner_readback("re-enroll"), "new-instance-independent-reenrollment"
        )
        self.phase = "recovered_enrolled"
        self.probe("P10", ("127.0.0.1", 7898), True, status="SIMULATED_PATH_CONSISTENT")
        self.control("peer", "target-off")
        self.phase = "upstream_down"
        self.probe(
            "P11", ("127.0.0.1", 7898), False, status="UPSTREAM_NODE_UNAVAILABLE"
        )
        self.probe("P12", ("192.0.2.2", 9444), True)
        self.control("peer", "target-on")
        self.phase = "upstream_recovered"
        self.probe("P13", ("127.0.0.1", 7898), True, status="SIMULATED_PATH_CONSISTENT")
        self.probe("P14", ("192.0.2.2", 9444), True)
        self.phase = "before_pending_stop"
        self.probe("P15", ("127.0.0.1", 7898), True, status="SIMULATED_PATH_CONSISTENT")
        self.probe("P16", ("192.0.2.2", 9444), True)
        self.phase = "pending_stop"
        self.pending_stop()
        self.phase = "final_physical"
        self.probe(
            "P18", ("127.0.0.1", 7898), False, status="PROXY_INGRESS_UNAVAILABLE"
        )
        self.probe("P19", ("192.0.2.2", 9443), True)
        self.probe("P20", ("192.0.2.2", 9444), True)
        self.log(
            "result",
            complete=True,
            requests=self.requests,
            production=False,
            windows_wfp=False,
        )

    def cleanup(self):
        errors = []
        if self.owner is not None:
            try:
                self.stop_owner()
            except BaseException as e:
                errors.append(repr(e))
                if self.owner.poll() is None:
                    self.owner.terminate()
                    try:
                        self.owner.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        self.owner.kill()
                        self.owner.wait()
                self.owner = None
        for child, err, label in self.captures:
            if child.poll() is None:
                child.send_signal(signal.SIGINT)
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                errors.append("capture forced " + label)
                child.kill()
                child.wait()
            err.close()
            self.log("capture_stopped", label=label, code=child.returncode)
        if self.peer is not None and self.peer.poll() is None:
            try:
                self.control("peer", "stop")
                self.peer.wait(timeout=5)
            except BaseException as e:
                errors.append(repr(e))
                self.peer.kill()
                self.peer.wait()
        if self.peer is not None:
            self.log("peer_stopped", code=self.peer.returncode)
        if any(
            link["ifname"] == "egress0"
            for link in json.loads(command("ip", "-j", "link"))
        ):
            deleted = subprocess.run(
                ["ip", "link", "del", "egress0"], capture_output=True
            )
            require(
                deleted.returncode == 0
                or not any(
                    link["ifname"] == "egress0"
                    for link in json.loads(command("ip", "-j", "link"))
                ),
                "veth cleanup",
            )
        final = self.state("core-final")
        initial = read_json(self.out / "core-initial.json")
        require(
            {link["ifname"] for link in final["links"]} == {"lo"}, "final interfaces"
        )
        for family in (4, 6):
            for key in ("routes", "rules"):
                require(
                    final[key + str(family)] == initial[key + str(family)],
                    "final routing " + key,
                )
        self.log("cleanup", errors=errors, routing_equal=True, interfaces=["lo"])
        self.events.close()
        require(not errors, "cleanup errors " + repr(errors))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--host-context", required=True)
    args = parser.parse_args()
    host = json.loads(args.host_context)
    require(set(host) == {"net", "user", "mnt", "pid"}, "four host contexts")
    require(os.getpid() == 1 and os.getuid() == 0, "fresh PID1/userroot required")
    for kind, original in host.items():
        require(
            os.readlink(f"/proc/self/ns/{kind}") != original,
            "host namespace forbidden " + kind,
        )
    mapping = [
        list(map(int, row.split()))
        for row in Path("/proc/self/uid_map").read_text().splitlines()
    ]
    require(
        len(mapping) == 1
        and mapping[0][0] == 0
        and mapping[0][1] > 0
        and mapping[0][2] == 1,
        "rootless UID mapping",
    )
    require(
        len(args.nonce) == 32 and all(c in "0123456789abcdef" for c in args.nonce),
        "nonce",
    )
    lab = Lab(args, host)
    try:
        lab.run()
    except BaseException as e:
        lab.log("failure", exception=repr(e))
        raise
    finally:
        lab.cleanup()


if __name__ == "__main__":
    main()

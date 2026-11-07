"""Run the A7-05 fixture only in a newly unshared, zero-uplink network namespace."""

from __future__ import annotations
import argparse, hashlib, http.client, ipaddress, json, os, signal, socket, struct, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOST_NETNS = None
FAKE = ipaddress.ip_network("198.18.0.0/15")


def need(value, message):
    if not value:
        raise RuntimeError(message)


def jread(path):
    return json.loads(Path(path).read_text())


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def netns():
    return os.readlink("/proc/self/ns/net")


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def recv_exact(s, n):
    data = b""
    while len(data) < n:
        part = s.recv(n - len(data))
        if not part:
            raise EOFError("short read")
        data += part
    return data


def name_wire(name):
    return (
        b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split(".")) + b"\0"
    )


def read_name(data, offset, depth=0):
    need(depth < 10, "dns compression loop")
    parts = []
    while True:
        need(offset < len(data), "dns name bounds")
        n = data[offset]
        offset += 1
        if n == 0:
            return ".".join(parts), offset
        if n & 0xC0 == 0xC0:
            need(offset < len(data), "dns pointer bounds")
            p = ((n & 63) << 8) | data[offset]
            s, _ = read_name(data, p, depth + 1)
            return ".".join(parts + [s]), offset + 1
        need(n <= 63 and offset + n <= len(data), "dns label bounds")
        parts.append(data[offset : offset + n].decode("ascii"))
        offset += n


def dns_answers(data, ident, name):
    need(len(data) >= 12, "dns response short")
    i, flags, qd, an, ns, ar = struct.unpack("!6H", data[:12])
    need(
        i == ident and flags & 0x8000 and flags & 15 == 0 and qd == 1,
        "dns response header",
    )
    q, off = read_name(data, 12)
    need(q == name, "dns question mismatch")
    need(data[off : off + 4] == b"\0\1\0\1", "dns question type")
    off += 4
    answers = []
    for _ in range(an):
        _, off = read_name(data, off)
        need(off + 10 <= len(data), "dns answer bounds")
        typ, cls, ttl, n = struct.unpack("!HHIH", data[off : off + 10])
        off += 10
        need(off + n <= len(data), "dns rdata bounds")
        if typ == 1 and cls == 1:
            need(n == 4, "dns address length")
            answers.append(socket.inet_ntoa(data[off : off + n]))
        off += n
    need(answers, "dns no A answer")
    return answers


class Lab:
    def __init__(self, out, nonce):
        self.out = out
        self.nonce = nonce
        self.core = netns()
        self.peer = None
        self.peer_pid = None
        self.mihomo = None
        self.captures = []
        self.phase = "setup"
        self.generation = 0
        self.case_count = 0
        self.dns_count = 0
        self.events = (out / "core-events.jsonl").open("x", buffering=1)

    def log(self, typ, **row):
        self.events.write(
            json.dumps(
                dict(
                    type=typ,
                    wall_ns=time.time_ns(),
                    mono_ns=time.monotonic_ns(),
                    pid=os.getpid(),
                    netns=netns(),
                    phase=self.phase,
                    **row,
                ),
                sort_keys=True,
            )
            + "\n"
        )

    def save(self, name, value):
        p = self.out / name
        need(not p.exists(), "existing evidence " + name)
        p.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
        return value

    def state(self, label):
        r = {
            k: json.loads(command("ip", "-j", *v))
            for k, v in {
                "links": ["link", "show"],
                "addresses": ["address", "show"],
                "routes": ["route", "show", "table", "all"],
                "rules": ["rule", "show"],
            }.items()
        }
        r.update(netns=netns(), pid=os.getpid(), wall_ns=time.time_ns())
        self.save(label + ".json", r)
        return r

    def peer_cmd(self, cmd, **fields):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect("/run/a705/peer-control.sock")
            s.sendall((json.dumps(dict(command=cmd, **fields)) + "\n").encode())
            raw = b""
            while not raw.endswith(b"\n"):
                raw += s.recv(65536)
                need(len(raw) < 1048576, "control length")
        answer = json.loads(raw)
        self.log("peer_control", command=cmd, fields=fields, response=answer)
        return answer

    def api(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", 19090, timeout=3)
        payload = None if body is None else json.dumps(body)
        start = time.time_ns()
        c.request(method, path, payload, {"Content-Type": "application/json"})
        r = c.getresponse()
        raw = r.read()
        status = r.status
        c.close()
        self.log(
            "api",
            method=method,
            path=path,
            body=body,
            status=status,
            raw=raw.decode(),
            start_ns=start,
        )
        need(status in (200, 204), "API status " + str(status) + " " + raw.decode())
        return json.loads(raw) if raw else None

    def select(self, name):
        self.api("PUT", "/proxies/SELECT", {"name": name})
        r = self.api("GET", "/proxies/SELECT")
        need(r["now"] == name, "selected node readback")

    def capture(self, label, interface, peer=False):
        prefix = ["nsenter", "-t", str(self.peer_pid), "-n"] if peer else []
        err = (self.out / (label + ".capture.stderr")).open("xb")
        p = subprocess.Popen(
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
            stdout=subprocess.DEVNULL,
            stderr=err,
        )
        self.captures.append((p, err, label))
        time.sleep(0.15)
        need(p.poll() is None, "capture failed " + label)

    def setup(self):
        need(
            self.core != HOST_NETNS
            and len(json.loads(command("ip", "-j", "link"))) == 1,
            "namespace isolation required",
        )
        command("mount", "--make-rprivate", "/")
        for target, content in [
            ("/etc/resolv.conf", "nameserver 127.0.0.1\n"),
            ("/etc/hosts", "127.0.0.1 localhost\n"),
        ]:
            f = self.out / ("private-" + Path(target).name)
            f.write_text(content)
            command("mount", "--bind", str(f), target)
        command(
            "mount",
            "-t",
            "tmpfs",
            "-o",
            "nosuid,nodev,noexec,size=1m",
            "a705-private-run",
            "/run",
        )
        Path("/run/a705").mkdir()
        command("mount", "--bind", str(self.out), "/run/a705")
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
                "/run/a705",
                "--nonce",
                self.nonce,
                "--host-netns",
                HOST_NETNS,
                "--core-netns",
                self.core,
            ],
            stdout=(self.out / "peer.stdout").open("xb"),
            stderr=(self.out / "peer.stderr").open("xb"),
        )
        deadline = time.monotonic() + 12
        while not (self.out / "peer-waiting.json").exists():
            need(self.peer.poll() is None, "peer early exit")
            need(time.monotonic() < deadline, "peer waiting deadline")
            time.sleep(0.05)
        waiting = jread(self.out / "peer-waiting.json")
        self.peer_pid = waiting["pid"]
        need(
            self.peer_pid == self.peer.pid
            and waiting["netns"] not in (HOST_NETNS, self.core),
            "peer namespace identity",
        )
        command("ip", "link", "add", "egress0", "type", "veth", "peer", "name", "peer0")
        command("ip", "link", "set", "peer0", "netns", str(self.peer_pid))
        command("ip", "addr", "add", "192.0.2.1/30", "dev", "egress0")
        command("ip", "link", "set", "egress0", "up")
        command("ip", "route", "add", "default", "via", "192.0.2.2", "dev", "egress0")
        prefix = ["nsenter", "-t", str(self.peer_pid), "-n"]
        for args in [
            ("link", "set", "lo", "up"),
            ("addr", "add", "192.0.2.2/30", "dev", "peer0"),
            ("link", "set", "peer0", "up"),
        ]:
            command(*prefix, "ip", *args)
        for ip in ("198.51.100.2", "198.51.100.3", "198.51.100.10", "198.51.100.11"):
            command(*prefix, "ip", "addr", "add", ip + "/32", "dev", "lo")
        self.save(
            "network-ready.json",
            {
                "peer_pid": self.peer_pid,
                "peer_netns": waiting["netns"],
                "core_netns": self.core,
                "host_netns": HOST_NETNS,
            },
        )
        while not (self.out / "peer-ready.json").exists():
            need(self.peer.poll() is None, "peer readiness exit")
            need(time.monotonic() < deadline, "peer ready deadline")
            time.sleep(0.05)
        self.save(
            "peer-network-before.json",
            {
                k: json.loads(command(*prefix, "ip", "-j", *v))
                for k, v in {
                    "links": ["link"],
                    "addresses": ["addr"],
                    "routes": ["route", "show", "table", "all"],
                    "rules": ["rule"],
                }.items()
            },
        )
        self.state("core-physical")
        self.capture("peer", "any", peer=True)
        self.capture("core-physical", "egress0")
        self.capture("core-loopback", "lo")
        self.log(
            "setup",
            namespaces={
                kind: os.readlink(f"/proc/self/ns/{kind}")
                for kind in ("net", "user", "mnt", "pid")
            },
            uid_map=Path("/proc/self/uid_map").read_text(),
            host_netns=HOST_NETNS,
            core_netns=self.core,
            peer=jread(self.out / "peer-ready.json"),
        )

    def config(self, mode, override=False):
        domains = [
            "proxy",
            "cache",
            "bypass",
            "policy",
            "default",
            "hijackudp",
            "hijacktcp",
            "stale",
            "override",
        ]
        rules = (
            (["DOMAIN,proxy.a705.test,REJECT"] if override else [])
            + ["DOMAIN,direct.a705.test,DIRECT", "DOMAIN,reject.a705.test,REJECT"]
            + [f"DOMAIN,{x}.a705.test,SELECT" for x in domains]
            + ["MATCH,REJECT"]
        )
        return {
            "mixed-port": 17898,
            "allow-lan": False,
            "bind-address": "127.0.0.1",
            "mode": "rule",
            "log-level": "debug",
            "ipv6": False,
            "find-process-mode": "off",
            "interface-name": "egress0",
            "external-controller": "127.0.0.1:19090",
            "secret": "",
            "geo-auto-update": False,
            "profile": {"store-selected": False, "store-fake-ip": False},
            "sniffer": {"enable": False},
            "dns": {
                "enable": True,
                "listen": "127.0.0.1:1053",
                "ipv6": False,
                "use-hosts": False,
                "use-system-hosts": False,
                "enhanced-mode": mode,
                "fake-ip-range": "198.18.0.1/15",
                "fake-ip-filter-mode": "blacklist",
                "fake-ip-filter": [
                    "bypass.a705.test",
                    "policy.a705.test",
                    "default.a705.test",
                    "cache.a705.test",
                ],
                "default-nameserver": ["192.0.2.2"],
                "nameserver": ["udp://192.0.2.2:5353"],
                "nameserver-policy": {"policy.a705.test": "tcp://192.0.2.2:5354"},
            },
            "tun": {
                "enable": True,
                "stack": "gvisor",
                "device": "a705tun",
                "auto-route": True,
                "auto-redirect": False,
                "auto-detect-interface": False,
                "dns-mode": "disabled",
                "dns-hijack": ["any:53", "tcp://any:53"],
                "strict-route": True,
                "mtu": 1500,
                "route-exclude-address": ["192.0.2.0/30"],
                "iproute2-table-index": 2705,
                "iproute2-rule-index": 9705,
            },
            "proxies": [
                {
                    "name": name,
                    "type": "socks5",
                    "server": "192.0.2.2",
                    "port": port,
                    "udp": False,
                }
                for name, port in [("NODE_A", 1081), ("NODE_B", 1082)]
            ],
            "proxy-groups": [
                {
                    "name": "SELECT",
                    "type": "select",
                    "proxies": ["NODE_A", "NODE_B", "DIRECT", "REJECT"],
                }
            ],
            "rules": rules,
        }

    def config_file(self, mode, override=False):
        self.generation += 1
        p = self.out / f"config-{self.generation}.json"
        p.write_text(json.dumps(self.config(mode, override), indent=2) + "\n")
        self.log(
            "configuration",
            generation=self.generation,
            path=p.name,
            sha256=sha(p),
            mode=mode,
            override=override,
        )
        return p

    def start(self, mode, phase):
        self.phase = phase
        need(self.mihomo is None, "running instance")
        cfg = self.config_file(mode)
        home = self.out / f"home-{self.generation}"
        home.mkdir()
        binary = HERE / "mihomo-v1.19.33"
        env = {
            k: v
            for k, v in os.environ.items()
            if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
        }
        env.update(
            HOME=str(home), DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/a705-no-dbus"
        )
        check = subprocess.run(
            [str(binary), "-t", "-d", str(home), "-f", str(cfg)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=12,
        )
        (self.out / f"config-{self.generation}-check.txt").write_bytes(check.stdout)
        need(check.returncode == 0, "configuration validation")
        log = (self.out / f"mihomo-{self.generation}.log").open("xb")
        self.mihomo = subprocess.Popen(
            [str(binary), "-d", str(home), "-f", str(cfg)],
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 12
        while True:
            need(self.mihomo.poll() is None, "mihomo early exit")
            try:
                with socket.create_connection(("127.0.0.1", 19090), timeout=0.1):
                    break
            except OSError:
                need(time.monotonic() < deadline, "mihomo API deadline")
                time.sleep(0.05)
        identity = {
            "pid": self.mihomo.pid,
            "netns": os.readlink(f"/proc/{self.mihomo.pid}/ns/net"),
            "exe": os.readlink(f"/proc/{self.mihomo.pid}/exe"),
            "binary_sha256": sha(binary),
            "stat": Path(f"/proc/{self.mihomo.pid}/stat").read_text(),
            "cmdline_hex": Path(f"/proc/{self.mihomo.pid}/cmdline").read_bytes().hex(),
        }
        need(identity["netns"] == self.core, "mihomo namespace")
        self.log("mihomo_started", identity=identity)
        self.api("GET", "/version")
        self.api("GET", "/configs")
        while True:
            try:
                probe = json.loads(command("ip", "-j", "route", "get", "198.18.0.4"))
                if probe and probe[0].get("dev") == "a705tun":
                    break
            except subprocess.CalledProcessError:
                pass
            need(
                self.mihomo.poll() is None and time.monotonic() < deadline,
                "TUN route readiness",
            )
            time.sleep(0.05)
        self.state(f"core-active-{self.generation}")
        self.capture(f"tun-{self.generation}", "a705tun")
        self.select("NODE_A")

    def stop_tun_captures(self):
        for p, err, label in list(self.captures):
            if label.startswith("tun-"):
                if p.poll() is None:
                    p.send_signal(signal.SIGINT)
                p.wait(timeout=5)
                err.close()
                self.log("capture_stopped", label=label, exit=p.returncode)
                self.captures.remove((p, err, label))

    def reload(self, cfg):
        self.stop_tun_captures()
        self.api("PUT", "/configs?force=true", {"payload": cfg.read_text()})
        deadline = time.monotonic() + 12
        while True:
            probe = json.loads(command("ip", "-j", "route", "get", "198.18.0.4"))
            if probe and probe[0].get("dev") == "a705tun":
                break
            need(time.monotonic() < deadline, "reload route readiness")
            time.sleep(0.05)
        self.state(f"core-active-{self.generation}")
        self.capture(f"tun-{self.generation}", "a705tun")
        self.api("GET", "/configs")

    def stop(self):
        if self.mihomo is None:
            return
        self.stop_tun_captures()
        self.mihomo.terminate()
        try:
            self.mihomo.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.mihomo.kill()
            self.mihomo.wait(timeout=5)
            raise RuntimeError("mihomo forced stop")
        self.log(
            "mihomo_stopped", child_pid=self.mihomo.pid, exit=self.mihomo.returncode
        )
        self.mihomo = None
        state = self.state(f"core-stopped-{self.generation}")
        need({x["ifname"] for x in state["links"]} == {"lo", "egress0"}, "TUN remains")
        need(
            all(str(x.get("table", "main")) != "2705" for x in state["routes"]),
            "TUN route remains",
        )
        need(
            all(
                x.get("priority", 0) < 9705 or x.get("priority", 0) > 9800
                for x in state["rules"]
            ),
            "TUN rule remains",
        )

    def dns(
        self,
        ident,
        name,
        transport="udp",
        destination=("127.0.0.1", 1053),
        fake=None,
        answer=None,
    ):
        self.dns_count += 1
        qid = 0x7000 + self.dns_count
        query = (
            struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + name_wire(name) + b"\0\1\0\1"
        )
        start = time.time_ns()
        response = b""
        error = None
        local = None
        s = socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM,
        )
        s.settimeout(2)
        try:
            s.bind(("0.0.0.0", 0))
            local = s.getsockname()
            if transport == "udp":
                s.connect(destination)
                local = s.getsockname()
                s.send(query)
                response, peer = s.recvfrom(65535)
                need(peer == destination, "dns response peer")
            else:
                s.connect(destination)
                local = s.getsockname()
                s.sendall(struct.pack("!H", len(query)) + query)
                response = recv_exact(s, struct.unpack("!H", recv_exact(s, 2))[0])
            answers = dns_answers(response, qid, name)
        except (OSError, EOFError) as e:
            error = repr(e)
            answers = []
        finally:
            s.close()
        self.log(
            "dns",
            id=ident,
            domain=name,
            transport=transport,
            destination=list(destination),
            local=list(local) if local else None,
            start_ns=start,
            end_ns=time.time_ns(),
            query=query.hex(),
            response=response.hex(),
            answers=answers,
            error=error,
            expected_fake=fake,
            expected_answer=answer,
        )
        need(error is None, "dns failed " + ident + " " + str(error))
        if fake is not None:
            need(
                all((ipaddress.ip_address(x) in FAKE) == fake for x in answers),
                "dns fake range " + ident,
            )
        if answer is not None:
            need(answers == [answer], "dns exact answer " + ident)
        return answers[0]

    def tcp(self, ident, address, expected, domain=None, bound_source=None):
        self.case_count += 1
        start = time.time_ns()
        self.log(
            "route_get",
            id=ident,
            address=address,
            bound_source=bound_source,
            result=json.loads(
                command(
                    "ip",
                    "-j",
                    "route",
                    "get",
                    address,
                    *(["from", bound_source] if bound_source else []),
                )
            ),
        )
        before = self.peer_cmd("snapshot")
        request = (
            json.dumps({"nonce": self.nonce, "case": ident}, separators=(",", ":"))
            + "\n"
        ).encode()
        response = b""
        error = None
        connection = None
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(12 if expected == "NODE_FAILED" else 2)
        try:
            s.bind((bound_source or "0.0.0.0", 0))
            local = s.getsockname()
            s.connect((address, 9443))
            local = s.getsockname()
            s.sendall(request)
            while not response.endswith(b"\n"):
                part = s.recv(4096)
                if not part:
                    break
                response += part
                need(len(response) <= 4096, "target response length")
            if response:
                parsed = json.loads(response)
                need(
                    parsed["nonce"] == self.nonce and parsed["case"] == ident,
                    "target exact ACK",
                )
                if self.mihomo is not None:
                    items = self.api("GET", "/connections")["connections"]
                    matches = [
                        x for x in items if int(x["metadata"]["sourcePort"]) == local[1]
                    ]
                    need(len(matches) == 1, "API flow cardinality " + ident)
                    connection = matches[0]
                    need(
                        connection["metadata"].get("host") == domain,
                        "API domain association " + ident,
                    )
        except (OSError, EOFError) as e:
            error = repr(e)
        finally:
            local = s.getsockname()
            s.close()
        after = self.peer_cmd("snapshot")
        end = time.time_ns()
        self.log(
            "tcp",
            id=ident,
            domain=domain,
            address=address,
            port=9443,
            local=list(local),
            start_ns=start,
            end_ns=end,
            request=request.hex(),
            response=response.hex(),
            error=error,
            expected=expected,
            connection=connection,
            peer_before=before,
            peer_after=after,
            generation=self.generation,
        )
        if expected in ("NODE_A", "NODE_B", "DIRECT"):
            need(response, "expected ACK " + ident)
            parsed = json.loads(response)
            need(
                parsed["source"]
                == {
                    "NODE_A": "198.51.100.10",
                    "NODE_B": "198.51.100.11",
                    "DIRECT": "192.0.2.1",
                }[expected],
                "independent egress source " + ident,
            )
            if connection is not None:
                need(expected in connection["chains"], "API route chain " + ident)
        else:
            need(not response, "unexpected business ACK " + ident)

    def run(self):
        self.setup()
        self.phase = "baseline"
        self.dns(
            "D01",
            "baseline.a705.test",
            destination=("192.0.2.2", 5353),
            answer="198.51.100.2",
        )
        self.dns(
            "D02",
            "baseline-tcp.a705.test",
            "tcp",
            ("192.0.2.2", 5353),
            answer="198.51.100.2",
        )
        self.tcp("T01", "198.51.100.2", "DIRECT")
        self.start("fake-ip", "fake_on")
        proxy = self.dns("D03", "proxy.a705.test", fake=True)
        self.tcp("T02", proxy, "NODE_A", "proxy.a705.test")
        need(
            self.dns("D04", "proxy.a705.test", "tcp", fake=True) == proxy,
            "cached mapping",
        )
        self.tcp("T03", proxy, "NODE_A", "proxy.a705.test")
        for d, t, host in [
            ("D05", "T04", "bypass"),
            ("D06", "T05", "policy"),
            ("D07", "T06", "default"),
        ]:
            a = self.dns(d, host + ".a705.test", fake=False, answer="198.51.100.2")
            self.tcp(t, a, "NODE_A", host + ".a705.test")
        for d, t, host, transport in [
            ("D08", "T07", "hijackudp", "udp"),
            ("D09", "T08", "hijacktcp", "tcp"),
        ]:
            a = self.dns(
                d, host + ".a705.test", transport, ("203.0.113.53", 53), fake=True
            )
            self.tcp(t, a, "NODE_A", host + ".a705.test")
        for d, t, host, route in [
            ("D10", "T09", "direct", "DIRECT"),
            ("D11", "T10", "reject", "REJECT"),
            ("D12", "T11", "unmatched", "REJECT"),
        ]:
            a = self.dns(d, host + ".a705.test", fake=True)
            self.tcp(t, a, route, host + ".a705.test")
        for t, route in [("T12", "NODE_B"), ("T13", "DIRECT"), ("T14", "REJECT")]:
            self.select(route)
            self.tcp(t, proxy, route, "proxy.a705.test")
        self.select("NODE_A")
        self.peer_cmd("node", name="NODE_A", enabled=False)
        self.tcp("T15", proxy, "NODE_FAILED", "proxy.a705.test")
        self.select("NODE_B")
        self.tcp("T16", proxy, "NODE_B", "proxy.a705.test")
        self.peer_cmd("node", name="NODE_A", enabled=True)
        self.select("NODE_A")
        self.tcp("T17", proxy, "NODE_A", "proxy.a705.test")
        stale = self.dns("D13", "stale.a705.test", fake=True)
        self.api("POST", "/cache/fakeip/flush")
        self.tcp("T18", stale, "MAPPING_MISSING", "stale.a705.test")
        proxy = self.dns("D14", "proxy.a705.test", fake=True)
        self.tcp("T19", proxy, "NODE_A", "proxy.a705.test")
        cfg = self.config_file("fake-ip", override=True)
        self.reload(cfg)
        self.api("GET", "/rules")
        self.tcp("T20", proxy, "REJECT", "proxy.a705.test")
        cfg = self.config_file("fake-ip")
        self.reload(cfg)
        self.select("NODE_A")
        proxy = self.dns("D15", "proxy.a705.test", fake=True)
        self.tcp("T21", proxy, "NODE_A", "proxy.a705.test")
        self.stop()
        self.phase = "tun_removed"
        self.tcp("T22", proxy, "NO_TUN", "proxy.a705.test")
        self.dns(
            "D16",
            "physical.a705.test",
            destination=("192.0.2.2", 5353),
            answer="198.51.100.2",
        )
        self.tcp("T23", "198.51.100.2", "DIRECT")
        self.start("redir-host", "fake_off")
        a = self.dns("D17", "proxy.a705.test", fake=False, answer="198.51.100.2")
        self.tcp("T24", a, "NODE_A", "proxy.a705.test")
        self.dns("D18", "policy.a705.test", "tcp", fake=False, answer="198.51.100.2")
        a = self.dns("D19", "cache.a705.test", fake=False, answer="198.51.100.2")
        before = self.peer_cmd("snapshot")
        self.peer_cmd("answer", address="198.51.100.3")
        self.dns("D20", "cache.a705.test", fake=False, answer="198.51.100.2")
        after = self.peer_cmd("snapshot")
        self.log("cache_comparison", before=before, after=after)
        self.api("POST", "/cache/dns/flush")
        a = self.dns("D21", "cache.a705.test", fake=False, answer="198.51.100.3")
        self.tcp("T25", a, "NODE_A", "cache.a705.test")
        for d, t, host, transport in [
            ("D22", "T26", "hijackudp", "udp"),
            ("D23", "T27", "hijacktcp", "tcp"),
        ]:
            a = self.dns(
                d,
                host + ".a705.test",
                transport,
                ("203.0.113.53", 53),
                fake=False,
                answer="198.51.100.3",
            )
            self.tcp(t, a, "NODE_A", host + ".a705.test")
        a = self.dns("D24", "reject.a705.test", fake=False, answer="198.51.100.3")
        self.tcp("T28", a, "REJECT", "reject.a705.test")
        self.stop()
        self.peer_cmd("answer", address="198.51.100.2")
        self.start("fake-ip", "recovered")
        a = self.dns("D25", "proxy.a705.test", fake=True)
        self.tcp("T29", a, "NODE_A", "proxy.a705.test")
        self.tcp(
            "T30", a, "BOUND_SOURCE_BYPASS", "proxy.a705.test", bound_source="192.0.2.1"
        )
        self.stop()
        self.phase = "final_physical"
        self.tcp("T31", "198.51.100.2", "DIRECT")
        self.log(
            "result",
            tcp=self.case_count,
            dns=self.dns_count,
            complete=True,
            production=False,
        )

    def cleanup(self):
        errors = []
        if self.mihomo is not None:
            try:
                self.stop()
            except BaseException as e:
                errors.append(repr(e))
        for p, err, label in self.captures:
            if p.poll() is None:
                p.send_signal(signal.SIGINT)
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                errors.append("capture force kill " + label)
            err.close()
            self.log("capture_stopped", label=label, exit=p.returncode)
        if self.peer is not None and self.peer.poll() is None:
            try:
                self.peer_cmd("stop")
            except BaseException as e:
                errors.append(repr(e))
                self.peer.terminate()
            try:
                self.peer.wait(timeout=6)
            except subprocess.TimeoutExpired:
                self.peer.kill()
                self.peer.wait()
                errors.append("peer force kill")
        if self.peer is not None:
            self.log("peer_stopped", child_pid=self.peer.pid, exit=self.peer.returncode)
        state = self.state("core-cleanup")
        if "egress0" in {x["ifname"] for x in state["links"]}:
            deleted = subprocess.run(
                ["ip", "link", "del", "egress0"], capture_output=True, text=True
            )
            if deleted.returncode:
                need(
                    "egress0"
                    not in {
                        x["ifname"] for x in json.loads(command("ip", "-j", "link"))
                    },
                    "veth removal failed",
                )
        final = self.state("core-final")
        need({x["ifname"] for x in final["links"]} == {"lo"}, "final interface cleanup")
        self.log("cleanup", errors=errors, final_interfaces=["lo"])
        self.events.close()
        need(not errors, "cleanup errors " + repr(errors))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--evidence", type=Path, required=True)
    p.add_argument("--nonce", required=True)
    p.add_argument("--host-context", required=True)
    a = p.parse_args()
    need(len(a.nonce) == 32 and all(x in "0123456789abcdef" for x in a.nonce), "nonce")
    host_context = json.loads(a.host_context)
    need(set(host_context) == {"net", "user", "mnt", "pid"}, "host namespace context")
    HOST_NETNS = host_context["net"]
    need(os.getpid() == 1 and os.getuid() == 0, "fresh user and PID namespace required")
    for kind, original in host_context.items():
        need(
            os.readlink(f"/proc/self/ns/{kind}") != original,
            "HOST namespace forbidden: " + kind,
        )
    need(netns() != HOST_NETNS, "HOST forbidden")
    lab = Lab(a.evidence.resolve(), a.nonce)
    try:
        lab.run()
    except BaseException as e:
        lab.log("failure", exception=repr(e))
        lab.state("core-failure")
        raise
    finally:
        lab.cleanup()

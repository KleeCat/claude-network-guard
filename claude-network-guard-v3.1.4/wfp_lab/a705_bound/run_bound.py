"""Fake-prefix routing candidate, only within four freshly unshared namespaces."""

from pathlib import Path
import argparse
import importlib.util
import json
import os
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent


def load_base(path):
    spec = importlib.util.spec_from_file_location(
        "a705_frozen_base", path / "run_lab.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(args):
    base = load_base(args.base_fixture)
    host = json.loads(args.host_context)
    base.need(set(host) == {"net", "user", "mnt", "pid"}, "four host identities")
    base.need(
        os.getpid() == 1 and os.getuid() == 0, "isolated PID 1 / user root required"
    )
    for kind, original in host.items():
        base.need(
            os.readlink(f"/proc/self/ns/{kind}") != original,
            "host namespace forbidden " + kind,
        )
    base.need(
        len(args.nonce) == 32 and all(c in "0123456789abcdef" for c in args.nonce),
        "nonce",
    )
    base.HOST_NETNS = host["net"]

    class BoundLab(base.Lab):
        guard = False

        def start(self, mode, phase):
            original = base.HERE
            base.HERE = HERE
            try:
                super().start(mode, phase)
            finally:
                base.HERE = original

        def set_guard(self, enable):
            base.need(enable != self.guard, "guard state transition")
            actions = [
                ["priority", "9702", "to", "198.18.0.0/15", "lookup", "2705"],
                ["priority", "9703", "to", "198.18.0.0/15", "prohibit"],
            ]
            # Install the fallback denial first. On removal, remove routing first.
            for rule in (reversed(actions) if enable else actions):
                base.command("ip", "rule", "add" if enable else "del", *rule)
            base.command("ip", "route", "flush", "cache")
            self.guard = enable
            self.log(
                "guard_change",
                enabled=enable,
                rules=json.loads(base.command("ip", "-j", "rule")),
            )
            self.state("guard-" + ("on" if enable else "off") + "-" + self.phase)

        def probe(self, ident, address, expected, domain=None, bound=False):
            self.case_count += 1
            source = "192.0.2.1" if bound else None
            route = subprocess.run(
                [
                    "ip",
                    "-j",
                    "route",
                    "get",
                    address,
                    *(["from", source] if source else []),
                ],
                capture_output=True,
                text=True,
            )
            self.log(
                "route_get",
                id=ident,
                address=address,
                bound_source=source,
                code=route.returncode,
                result=json.loads(route.stdout) if route.returncode == 0 else None,
                stderr=route.stderr,
            )
            before = self.peer_cmd("snapshot")
            request = (
                json.dumps({"nonce": self.nonce, "case": ident}, separators=(",", ":"))
                + "\n"
            ).encode()
            response = b""
            error = None
            error_number = None
            connection = None
            sock = socket.socket()
            sock.settimeout(1.5)
            sock.bind((source or "0.0.0.0", 0))
            local = sock.getsockname()
            start = time.time_ns()
            try:
                sock.connect((address, 9443))
                local = sock.getsockname()
                sock.sendall(request)
                while not response.endswith(b"\n"):
                    part = sock.recv(4096)
                    if not part:
                        break
                    response += part
                    base.need(len(response) <= 4096, "ACK size")
                if response and self.mihomo is not None:
                    all_connections = self.api("GET", "/connections")["connections"]
                    if all_connections is None:
                        all_connections = []
                    base.need(
                        isinstance(all_connections, list), "API connections schema"
                    )
                    matches = [
                        c
                        for c in all_connections
                        if int(c["metadata"]["sourcePort"]) == local[1]
                    ]
                    base.need(len(matches) <= 1, "per-flow API cardinality")
                    connection = matches[0] if matches else None
            except OSError as e:
                error, error_number = repr(e), e.errno
            finally:
                local = sock.getsockname()
                sock.close()
            end = time.time_ns()
            after = self.peer_cmd("snapshot")
            self.log(
                "tcp",
                id=ident,
                address=address,
                domain=domain,
                bound_source=source,
                local=list(local),
                port=9443,
                start_ns=start,
                end_ns=end,
                request=request.hex(),
                response=response.hex(),
                error=error,
                errno=error_number,
                connection=connection,
                generation=self.generation,
                guard=self.guard,
                expected=expected,
                peer_before=before,
                peer_after=after,
            )
            if expected in {"NODE_A", "NODE_B", "DIRECT", "PHYSICAL_DIRECT"}:
                base.need(bool(response), "expected ACK " + ident)
                parsed = json.loads(response)
                base.need(
                    parsed["nonce"] == self.nonce and parsed["case"] == ident,
                    "exact ACK " + ident,
                )
                base.need(
                    parsed["source"]
                    == {
                        "NODE_A": "198.51.100.10",
                        "NODE_B": "198.51.100.11",
                        "DIRECT": "192.0.2.1",
                        "PHYSICAL_DIRECT": "192.0.2.1",
                    }[expected],
                    "target source " + ident,
                )
                if expected == "PHYSICAL_DIRECT":
                    base.need(
                        connection is None,
                        "physical bypass must not have TUN flow " + ident,
                    )
                else:
                    base.need(
                        connection is not None and expected in connection["chains"],
                        "API route " + ident,
                    )
                    base.need(
                        connection["metadata"].get("host") == domain,
                        "domain association " + ident,
                    )
            else:
                base.need(not response, "unexpected ACK " + ident)
            if expected == "PROHIBIT":
                base.need(
                    route.returncode != 0 and error_number == 13,
                    "local prohibit evidence " + ident,
                )

        def run(self):
            self.setup()
            self.phase = "baseline"
            self.probe("B01", "198.51.100.2", "PHYSICAL_DIRECT", bound=True)
            self.start("fake-ip", "original")
            fake = self.dns("BD01", "proxy.a705.test", fake=True)
            rejected = self.dns("BD02", "reject.a705.test", fake=True)
            direct = self.dns("BD03", "direct.a705.test", fake=True)
            self.probe("B02", fake, "BYPASS", "proxy.a705.test", bound=True)
            self.probe("B03", fake, "NODE_A", "proxy.a705.test")
            self.phase = "guard_active"
            self.set_guard(True)
            self.probe("B04", fake, "NODE_A", "proxy.a705.test", bound=True)
            self.probe("B05", fake, "NODE_A", "proxy.a705.test")
            self.select("NODE_B")
            self.probe("B06", fake, "NODE_B", "proxy.a705.test", bound=True)
            self.select("DIRECT")
            self.probe("B07", fake, "DIRECT", "proxy.a705.test", bound=True)
            self.select("REJECT")
            self.probe("B08", fake, "REJECT", "proxy.a705.test", bound=True)
            self.probe("B09", rejected, "REJECT", "reject.a705.test", bound=True)
            self.probe("B10", direct, "DIRECT", "direct.a705.test", bound=True)
            # A real destination is outside this prefix guard even under SELECT=REJECT.
            self.probe("B11", "198.51.100.2", "PHYSICAL_DIRECT", bound=True)
            self.phase = "guard_removed"
            self.set_guard(False)
            self.probe("B12", fake, "BYPASS", "proxy.a705.test", bound=True)
            self.probe("B13", fake, "REJECT", "proxy.a705.test")
            self.phase = "guard_reinstalled"
            self.set_guard(True)
            self.select("NODE_A")
            self.probe("B14", fake, "NODE_A", "proxy.a705.test", bound=True)
            self.stop()
            self.phase = "tun_stopped_guard_retained"
            self.state("guard-retained-no-tun")
            self.probe("B15", fake, "PROHIBIT", "proxy.a705.test", bound=True)
            self.probe("B16", fake, "PROHIBIT", "proxy.a705.test")
            self.probe("B17", "198.51.100.2", "PHYSICAL_DIRECT", bound=True)
            self.phase = "guard_removed_no_tun"
            self.set_guard(False)
            self.probe("B18", fake, "BYPASS", "proxy.a705.test", bound=True)
            self.start("fake-ip", "recovered")
            recovered = self.dns("BD04", "proxy.a705.test", fake=True)
            self.probe("B19", recovered, "BYPASS", "proxy.a705.test", bound=True)
            self.probe("B20", recovered, "NODE_A", "proxy.a705.test")
            self.stop()
            self.phase = "final_physical"
            self.probe("B21", "198.51.100.2", "PHYSICAL_DIRECT", bound=True)
            self.log(
                "result",
                complete=True,
                tcp=self.case_count,
                dns=self.dns_count,
                production=False,
            )

        def cleanup(self):
            if self.guard:
                self.phase = "cleanup_guard"
                self.set_guard(False)
            super().cleanup()
            initial = base.jread(self.out / "core-initial.json")
            final = base.jread(self.out / "core-final.json")
            base.need(
                initial["rules"] == final["rules"], "final RPDB differs from initial"
            )
            base.need(
                initial["routes"] == final["routes"], "final routes differ from initial"
            )
            self.save(
                "guard-cleanup-proof.json", {"rules_equal": True, "routes_equal": True}
            )

    lab = BoundLab(args.evidence.resolve(), args.nonce)
    try:
        lab.run()
    except BaseException as e:
        lab.log("failure", exception=repr(e))
        lab.state("core-failure")
        raise
    finally:
        lab.cleanup()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--host-context", required=True)
    parser.add_argument("--base-fixture", type=Path, required=True)
    run(parser.parse_args())

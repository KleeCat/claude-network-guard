#!/usr/bin/env python3
"""Independent fixed-destination A7-09 witness in a third closed network namespace.

No import-time sockets or network changes. --self-check exercises only pure
parsing and validation. The parent configures the private veth before this
service validates the topology and opens any TCP or control listener.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

ADDRESS = "192.0.2.2"
PORT = 9443
NON_TARGET_PORT = 9444
MAX_LINE = 4096
IO_SECONDS = 5
CASE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
CONTROL_PATH = Path("/run/a709/peer-control.sock")


def require(value, message):
    if not value:
        raise ValueError(message)


def namespace(value):
    require(
        isinstance(value, str) and re.fullmatch(r"net:\[[0-9]+\]", value),
        "netns identity",
    )
    return value


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def decode(raw):
    require(isinstance(raw, bytes) and 2 <= len(raw) <= MAX_LINE, "line bounds")
    require(raw.endswith(b"\n") and b"\n" not in raw[:-1], "exactly one complete line")
    value = json.loads(raw)
    require(isinstance(value, dict), "JSON object")
    return value


def request(raw, nonce):
    value = decode(raw)
    require(set(value) == {"nonce", "case"}, "exact target request keys")
    require(value["nonce"] == nonce, "target nonce")
    require(
        isinstance(value["case"], str) and CASE.fullmatch(value["case"]), "target case"
    )
    return value


def control_request(raw, nonce):
    value = decode(raw)
    require(set(value) == {"nonce", "command"}, "exact control keys")
    require(value["nonce"] == nonce, "control nonce")
    require(
        value["command"] in {"snapshot", "target-off", "target-on", "stop"},
        "control command",
    )
    return value


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        stream.write(encode(value).decode("ascii"))
        stream.flush()
        os.fsync(stream.fileno())


def process_identity():
    raw = Path("/proc/self/stat").read_text()
    right = raw.rfind(")")
    require(right > 0, "stat comm")
    fields = raw[right + 1 :].split()
    require(len(fields) >= 20, "stat length")
    return {
        "pid": os.getpid(),
        "start_ticks": int(fields[19]),
        "stat_raw": raw,
        "exe": os.readlink("/proc/self/exe"),
        "exe_sha256": hashlib.sha256(Path("/proc/self/exe").read_bytes()).hexdigest(),
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "cmdline_hex": Path("/proc/self/cmdline").read_bytes().hex(),
        "namespaces": {
            k: os.readlink(f"/proc/self/ns/{k}") for k in ("net", "user", "mnt", "pid")
        },
        "uid_map": Path("/proc/self/uid_map").read_text(),
    }


def validate_network(proof):
    links = proof["links"]
    require(
        {x["ifname"] for x in links} == {"lo", "peer0"}, "only lo and peer0 permitted"
    )
    peer = next(x for x in links if x["ifname"] == "peer0")
    require(
        peer.get("linkinfo", {}).get("info_kind") == "veth" and "UP" in peer["flags"],
        "peer0 active veth",
    )
    require(all("UP" in x["flags"] for x in links), "both fixture interfaces active")
    actual4 = {
        (x["ifname"], a["local"], a["prefixlen"])
        for x in proof["addresses"]
        for a in x.get("addr_info", [])
        if a["family"] == "inet"
    }
    require(
        actual4 == {("lo", "127.0.0.1", 8), ("peer0", ADDRESS, 30)},
        "exact peer IPv4 addresses",
    )
    for link in proof["addresses"]:
        for address in link.get("addr_info", []):
            if address["family"] == "inet6":
                require(
                    address["local"] == "::1"
                    or ipaddress.ip_address(address["local"]).is_link_local,
                    "no nonlocal peer IPv6 address",
                )
    require(
        not any(x.get("dst") == "default" for x in proof["routes4"] + proof["routes6"]),
        "no default route",
    )
    require(
        proof["ipv4_forwarding"] == proof["ipv6_forwarding"] == 0, "forwarding disabled"
    )


def network_proof():
    def ip(*args):
        return json.loads(
            subprocess.check_output(["ip", "-j", *args], text=True, timeout=3)
        )

    proof = {
        "links": ip("-d", "link"),
        "addresses": ip("addr"),
        "routes4": ip("-4", "route", "show", "table", "all"),
        "routes6": ip("-6", "route", "show", "table", "all"),
        "rules4": ip("-4", "rule"),
        "rules6": ip("-6", "rule"),
        "ipv4_forwarding": int(Path("/proc/sys/net/ipv4/ip_forward").read_text()),
        "ipv6_forwarding": int(
            Path("/proc/sys/net/ipv6/conf/all/forwarding").read_text()
        ),
    }
    validate_network(proof)
    return proof


class Peer:
    def __init__(self, args, netns):
        self.args = args
        self.netns = netns
        self.identity = process_identity()
        self.events = (args.evidence / "peer-events.jsonl").open(
            "x", encoding="utf-8", buffering=1
        )
        self.counts = Counter()
        self.stop_event = asyncio.Event()
        self.target_server = None
        self.non_target_server = None
        self.control_server = None
        self.target_tasks = set()
        self.non_target_tasks = set()
        self.control_tasks = set()
        self.target_writers = set()
        self.non_target_writers = set()
        self.control_writers = set()
        self.control_created = False
        self.network = None

    def event(self, kind, **fields):
        self.counts[kind] += 1
        self.events.write(
            encode(
                dict(
                    type=kind,
                    nonce=self.args.nonce,
                    pid=os.getpid(),
                    netns=self.netns,
                    wall_ns=time.time_ns(),
                    mono_ns=time.monotonic_ns(),
                    **fields,
                )
            ).decode("ascii")
        )
        self.events.flush()

    def snapshot(self):
        return dict(
            ok=True,
            nonce=self.args.nonce,
            pid=os.getpid(),
            netns=self.netns,
            target_enabled=self.target_server is not None
            and self.target_server.is_serving(),
            non_target_enabled=self.non_target_server is not None
            and self.non_target_server.is_serving(),
            counts=dict(self.counts),
            active_clients=len(self.target_tasks),
            active_non_target_clients=len(self.non_target_tasks),
        )

    def spawn(self, coroutine, tasks):
        task = asyncio.create_task(coroutine)
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    def accept_target(self, reader, writer, port=PORT):
        server = self.target_server if port == PORT else self.non_target_server
        if server is None or not server.is_serving():
            writer.close()
            return
        writers = self.target_writers if port == PORT else self.non_target_writers
        tasks = self.target_tasks if port == PORT else self.non_target_tasks
        writers.add(writer)
        self.spawn(self.target(reader, writer, port), tasks)

    def accept_control(self, reader, writer):
        if self.control_server is None or not self.control_server.is_serving():
            writer.close()
            return
        self.control_writers.add(writer)
        self.spawn(self.control(reader, writer), self.control_tasks)

    async def finish_owned(self, tasks, writers):
        for writer in tuple(writers):
            writer.close()
        pending = tuple(tasks)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), 2)
        require(all(task.done() for task in pending), "owned task still pending")
        # A done callback may still be queued; remove only tasks proved done.
        tasks.difference_update(pending)
        for writer in tuple(writers):
            await self.close_writer(writer)
            writers.discard(writer)
        require(not tasks and not writers, "owned resources remain")

    async def close_writer(self, writer):
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 0.5)
        except (OSError, asyncio.TimeoutError):
            pass

    async def target(self, reader, writer, port=PORT):
        owned_writers = self.target_writers if port == PORT else self.non_target_writers
        owned_writers.add(writer)
        local = list(writer.get_extra_info("sockname"))
        remote = list(writer.get_extra_info("peername"))
        raw = b""
        try:
            raw = await asyncio.wait_for(reader.readline(), IO_SECONDS)
            value = request(raw, self.args.nonce)
            response = dict(
                nonce=self.args.nonce,
                case=value["case"],
                target=ADDRESS,
                port=port,
                source=remote[0],
                peer_pid=os.getpid(),
            )
            encoded = encode(response)
            writer.write(encoded)
            await asyncio.wait_for(writer.drain(), IO_SECONDS)
            self.event(
                "target_request",
                case=value["case"],
                port=port,
                local=local,
                peer=remote,
                request=value,
                response=response,
                request_hex=raw.hex(),
                response_hex=encoded.hex(),
            )
            try:
                extra = await asyncio.wait_for(reader.read(1), IO_SECONDS)
                reason = "client_eof" if not extra else "extra_data"
            except asyncio.TimeoutError:
                reason = "hold_deadline"
            self.event(
                "target_close",
                case=value["case"],
                port=port,
                local=local,
                peer=remote,
                reason=reason,
            )
        except (OSError, ValueError, UnicodeError, asyncio.TimeoutError) as exc:
            self.event(
                "target_rejected",
                port=port,
                local=local,
                peer=remote,
                request_hex=raw.hex(),
                error=type(exc).__name__,
                detail=str(exc),
            )
        except asyncio.CancelledError:
            self.event("target_cancelled", port=port, local=local, peer=remote)
            raise
        finally:
            owned_writers.discard(writer)
            await self.close_writer(writer)

    async def set_target(self, enabled):
        if enabled:
            require(self.target_server is None, "target already enabled")
            self.target_server = await asyncio.start_server(
                self.accept_target,
                ADDRESS,
                PORT,
                limit=MAX_LINE + 1,
                reuse_address=True,
            )
        else:
            require(self.target_server is not None, "target already disabled")
            self.target_server.close()
            await self.finish_owned(self.target_tasks, self.target_writers)
            await asyncio.wait_for(self.target_server.wait_closed(), 2)
            self.target_server = None
        self.event(
            "target_state", enabled=enabled, active_clients=len(self.target_tasks)
        )

    async def close_non_target(self):
        if self.non_target_server is not None:
            self.non_target_server.close()
            await self.finish_owned(self.non_target_tasks, self.non_target_writers)
            await asyncio.wait_for(self.non_target_server.wait_closed(), 2)
            self.non_target_server = None

    async def control(self, reader, writer):
        self.control_writers.add(writer)
        raw = b""
        stop = False
        try:
            raw = await asyncio.wait_for(reader.readline(), IO_SECONDS)
            value = control_request(raw, self.args.nonce)
            cmd = value["command"]
            if cmd == "target-off":
                await self.set_target(False)
            elif cmd == "target-on":
                await self.set_target(True)
            elif cmd == "stop":
                stop = True
            self.event("control", request=value, request_hex=raw.hex())
            response = self.snapshot()
            writer.write(encode(response))
            await asyncio.wait_for(writer.drain(), IO_SECONDS)
        except (OSError, ValueError, UnicodeError, asyncio.TimeoutError) as exc:
            self.event(
                "control_rejected",
                request_hex=raw.hex(),
                error=type(exc).__name__,
                detail=str(exc),
            )
            writer.write(encode(dict(ok=False, error=type(exc).__name__)))
            try:
                await asyncio.wait_for(writer.drain(), 0.5)
            except (OSError, asyncio.TimeoutError):
                pass
        finally:
            self.control_writers.discard(writer)
            await self.close_writer(writer)
            if stop:
                self.stop_event.set()

    async def wait_ready(self):
        write_json(
            self.args.evidence / "peer-waiting.json",
            dict(pid=os.getpid(), netns=self.netns),
        )
        deadline = time.monotonic() + 30
        path = self.args.evidence / "network-ready.json"
        while not path.exists():
            if self.stop_event.is_set():
                return False
            require(time.monotonic() < deadline, "network-ready timeout")
            await asyncio.sleep(0.05)
        value = json.loads(path.read_text())
        require(
            value.get("peer_pid") == os.getpid()
            and value.get("peer_netns") == self.netns,
            "network-ready peer identity",
        )
        require(
            value.get("core_netns") == self.args.core_netns
            and value.get("host_netns") == self.args.host_netns,
            "network-ready parent identities",
        )
        self.network = network_proof()
        self.event("network_ready", network=self.network, identity=self.identity)
        return True

    async def run(self):
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(signum, self.stop_event.set)
        try:
            if not await self.wait_ready():
                return
            require(not CONTROL_PATH.exists(), "existing control socket refused")
            await self.set_target(True)
            self.non_target_server = await asyncio.start_server(
                lambda r, w: self.accept_target(r, w, NON_TARGET_PORT),
                ADDRESS,
                NON_TARGET_PORT,
                limit=MAX_LINE + 1,
                reuse_address=True,
            )
            self.control_server = await asyncio.start_unix_server(
                self.accept_control,
                path=CONTROL_PATH,
                limit=MAX_LINE + 1,
            )
            self.control_created = True
            os.chmod(CONTROL_PATH, 0o600)
            self.event("services_ready", state=self.snapshot())
            write_json(
                self.args.evidence / "peer-ready.json",
                dict(**self.snapshot(), network=self.network, identity=self.identity),
            )
            await self.stop_event.wait()
        finally:
            if self.target_server is not None:
                await self.set_target(False)
            await self.close_non_target()
            if self.control_server is not None:
                self.control_server.close()
                await self.finish_owned(self.control_tasks, self.control_writers)
                await asyncio.wait_for(self.control_server.wait_closed(), 2)
            if self.control_created:
                CONTROL_PATH.unlink()
            stopped = dict(
                **self.snapshot(),
                listeners_closed=self.target_server is None
                and self.non_target_server is None
                and (
                    self.control_server is None or not self.control_server.is_serving()
                ),
                tasks_done=not self.target_tasks
                and not self.non_target_tasks
                and not self.control_tasks,
            )
            self.event("services_stopped", state=stopped)
            write_json(self.args.evidence / "peer-stopped.json", stopped)
            self.events.close()


def self_check():
    nonce = "a" * 32
    good = encode(dict(nonce=nonce, case="N01"))
    assert request(good, nonce) == {"nonce": nonce, "case": "N01"}
    bad = [
        good[:-1],
        good + b"\n",
        encode(dict(nonce="b" * 32, case="N01")),
        encode(dict(nonce=nonce, case="bad space")),
        encode(dict(nonce=nonce, case="N01", extra=1)),
        b"[]\n",
        b"\xff\n",
        b"{\n",
        b"x" * 4097 + b"\n",
    ]
    for raw in bad:
        try:
            request(raw, nonce)
        except (ValueError, UnicodeError):
            continue
        raise AssertionError("invalid request accepted")
    for command in ("snapshot", "target-off", "target-on", "stop"):
        assert (
            control_request(encode(dict(nonce=nonce, command=command)), nonce)[
                "command"
            ]
            == command
        )
    for value in (
        dict(nonce="b" * 32, command="stop"),
        dict(nonce=nonce, command="invalid"),
        dict(nonce=nonce, command="stop", extra=1),
    ):
        try:
            control_request(encode(value), nonce)
        except ValueError:
            continue
        raise AssertionError("invalid control accepted")
    proof = dict(
        links=[
            dict(ifname="lo", flags=["UP"]),
            dict(ifname="peer0", flags=["UP"], linkinfo=dict(info_kind="veth")),
        ],
        addresses=[
            dict(
                ifname="lo",
                addr_info=[dict(family="inet", local="127.0.0.1", prefixlen=8)],
            ),
            dict(
                ifname="peer0",
                addr_info=[dict(family="inet", local=ADDRESS, prefixlen=30)],
            ),
        ],
        routes4=[],
        routes6=[],
        ipv4_forwarding=0,
        ipv6_forwarding=0,
    )
    validate_network(proof)
    for key, value in (
        ("routes4", [dict(dst="default")]),
        ("routes6", [dict(dst="default")]),
        ("ipv4_forwarding", 1),
        ("ipv6_forwarding", 1),
        ("links", []),
        ("addresses", []),
    ):
        copy = dict(proof, **{key: value})
        try:
            validate_network(copy)
        except ValueError:
            continue
        raise AssertionError("invalid topology accepted")
    print(
        "A709 peer offline self-check PASS: exact requests, controls, addresses, no default routes or forwarding; no sockets opened"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--nonce")
    parser.add_argument("--host-netns")
    parser.add_argument("--core-netns")
    args = parser.parse_args()
    if args.self_check:
        self_check()
        return 0
    require(
        args.evidence is not None
        and args.evidence.is_dir()
        and not args.evidence.is_symlink(),
        "ordinary evidence directory",
    )
    require(
        args.nonce is not None and re.fullmatch("[0-9a-f]{32}", args.nonce), "nonce"
    )
    host, core = namespace(args.host_netns), namespace(args.core_netns)
    current = namespace(os.readlink("/proc/self/ns/net"))
    require(len({host, core, current}) == 3, "distinct closed peer namespace required")
    mapping = [
        list(map(int, x.split()))
        for x in Path("/proc/self/uid_map").read_text().splitlines()
    ]
    require(
        os.getuid() == 0
        and len(mapping) == 1
        and mapping[0][0] == 0
        and mapping[0][1] > 0
        and mapping[0][2] == 1,
        "peer root must map to one unprivileged host UID",
    )
    peer = Peer(args, current)
    try:
        asyncio.run(peer.run())
    except Exception as exc:
        print(
            f"A709 PEER ERROR {type(exc).__name__}: {exc}", file=sys.stderr, flush=True
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

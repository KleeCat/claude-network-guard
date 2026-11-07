#!/usr/bin/env python3
"""A7-09 synthetic proxy owner, exclusively for a reviewed isolated namespace.

No import-time sockets, subprocesses or network changes. This is a bounded
fixed-destination JSON-line relay, not a general HTTP/SOCKS proxy. The replacement
instance intentionally forwards valid requests as well: functional health must
not be confused with inheritance of an earlier listener owner's identity.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import sys
import time


LISTEN = ("127.0.0.1", 7898)
UPSTREAM = ("192.0.2.2", 9443)
MAX_LINE = 4096
IO_SECONDS = 6
CASE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
INSTANCE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
NAMESPACES = ("net", "user", "mnt", "pid")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def parse_proc_stat(raw):
    """Parse pid/start_ticks even if Linux's comm field contains ')' or spaces."""
    left = raw.find("(")
    right = raw.rfind(")")
    require(left > 0 and right > left, "invalid proc stat comm")
    pid = int(raw[:left].strip())
    fields = raw[right + 1 :].split()
    require(pid > 0 and len(fields) >= 20, "short proc stat")
    require(len(fields[0]) == 1 and fields[0].isalpha(), "invalid process state")
    start_ticks = int(fields[19])
    require(start_ticks >= 0, "negative process start")
    return {"pid": pid, "comm": raw[left + 1 : right], "start_ticks": start_ticks}


def parse_tcp_table(raw):
    """Decode the IPv4 /proc TCP table and keep exact raw rows as evidence."""
    rows = []
    lines = raw.splitlines()
    require(bool(lines) and "local_address" in lines[0], "TCP table header")
    for line in lines[1:]:
        fields = line.split()
        require(len(fields) >= 10, "short TCP table row")
        require(fields[0].endswith(":"), "TCP row index")
        local_ip, local_port = fields[1].split(":")
        remote_ip, remote_port = fields[2].split(":")
        require(len(local_ip) == len(remote_ip) == 8, "TCP IPv4 address length")
        local = [socket.inet_ntoa(bytes.fromhex(local_ip)[::-1]), int(local_port, 16)]
        remote = [socket.inet_ntoa(bytes.fromhex(remote_ip)[::-1]), int(remote_port, 16)]
        state = int(fields[3], 16)
        inode = int(fields[9])
        require(0 <= state <= 255 and inode >= 0, "TCP row state or inode")
        rows.append(
            {
                "local": local,
                "remote": remote,
                "state": state,
                "uid": int(fields[7]),
                "inode": inode,
                "raw": line,
            }
        )
    return rows


def decode_json_line(raw):
    require(isinstance(raw, bytes), "line must be bytes")
    require(2 <= len(raw) <= MAX_LINE and raw.endswith(b"\n"), "line bounds")
    require(b"\n" not in raw[:-1], "multiple input lines")
    value = json.loads(raw)
    require(isinstance(value, dict), "JSON object required")
    return value


def validate_request(raw, nonce):
    value = decode_json_line(raw)
    require(set(value) == {"nonce", "case"}, "exact request keys required")
    require(value["nonce"] == nonce, "request nonce mismatch")
    require(isinstance(value["case"], str) and CASE.fullmatch(value["case"]), "case id")
    return value


def validate_ack(raw, nonce, case):
    value = decode_json_line(raw)
    require(value.get("nonce") == nonce and value.get("case") == case, "ACK correlation")
    return value


def encode_line(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def write_new_json(path, value):
    with Path(path).open("x", encoding="utf-8") as stream:
        stream.write(encode_line(value).decode())
        stream.flush()
        os.fsync(stream.fileno())


def namespaces():
    return {kind: os.readlink(f"/proc/self/ns/{kind}") for kind in NAMESPACES}


def process_identity():
    raw_stat = Path("/proc/self/stat").read_text()
    identity = parse_proc_stat(raw_stat)
    identity.update(
        stat_raw=raw_stat,
        exe=os.readlink("/proc/self/exe"),
        exe_sha256=sha256("/proc/self/exe"),
        script=str(Path(__file__).resolve()),
        script_sha256=sha256(__file__),
        cmdline_hex=Path("/proc/self/cmdline").read_bytes().hex(),
        namespaces=namespaces(),
        uid_map=Path("/proc/self/uid_map").read_text(),
    )
    require(identity["pid"] == os.getpid(), "proc PID mismatch")
    return identity


def validate_isolation(host_context, core_netns):
    current = namespaces()
    require(set(host_context) == set(NAMESPACES), "four host namespace identities required")
    require(current["net"] == core_netns, "wrong core network namespace")
    for kind in NAMESPACES:
        require(
            re.fullmatch(kind + r":\[[0-9]+\]", host_context[kind]),
            "host namespace format",
        )
        require(current[kind] != host_context[kind], "HOST namespace forbidden: " + kind)
    mapping = [list(map(int, row.split())) for row in Path("/proc/self/uid_map").read_text().splitlines()]
    require(
        os.getuid() == 0
        and len(mapping) == 1
        and len(mapping[0]) == 3
        and mapping[0][0] == 0
        and mapping[0][1] > 0
        and mapping[0][2] == 1,
        "namespace root must map to one unprivileged host UID",
    )
    return current


class Owner:
    def __init__(self, args):
        self.args = args
        self.identity = process_identity()
        self.stop_event = asyncio.Event()
        self.tcp_server = None
        self.control_server = None
        self.control_created = False
        self.tcp_tasks = set()
        self.control_tasks = set()
        self.writers = set()
        self.counts = Counter()
        self.listener_identity = None
        self.control_path = Path("/run/a709") / ("owner-" + args.instance + ".sock")
        self.log_path = args.evidence / ("owner-" + args.instance + "-events.jsonl")
        self.events = self.log_path.open("x", encoding="utf-8", buffering=1)
        self.event("starting", identity=self.identity, host_context=args.host_context)

    def event(self, kind, **fields):
        self.counts[kind] += 1
        row = dict(
            type=kind,
            instance=self.args.instance,
            role=self.args.role,
            nonce=self.args.nonce,
            pid=os.getpid(),
            start_ticks=self.identity["start_ticks"],
            netns=self.identity["namespaces"]["net"],
            wall_ns=time.time_ns(),
            mono_ns=time.monotonic_ns(),
            **fields,
        )
        self.events.write(encode_line(row).decode())
        self.events.flush()

    def listener_snapshot(self):
        require(self.tcp_server is not None, "TCP server absent")
        sockets = self.tcp_server.sockets
        require(len(sockets) == 1, "one TCP listener required")
        fd = sockets[0].fileno()
        inode = os.fstat(fd).st_ino
        link = os.readlink(f"/proc/self/fd/{fd}")
        require(link == f"socket:[{inode}]", "listener fd inode mismatch")
        raw = Path("/proc/self/net/tcp").read_text()
        matches = [
            row for row in parse_tcp_table(raw)
            if row["inode"] == inode and row["local"] == list(LISTEN) and row["state"] == 10
        ]
        require(len(matches) == 1, "listener not uniquely present in TCP table")
        return dict(fd=fd, inode=inode, fd_link=link, tcp_row=matches[0], tcp_table_raw=raw)

    def snapshot(self):
        return dict(
            ok=True,
            instance=self.args.instance,
            role=self.args.role,
            identity=self.identity,
            listener=self.listener_snapshot(),
            counts=dict(self.counts),
            active_clients=len(self.tcp_tasks),
        )

    async def read_line(self, reader):
        raw = await asyncio.wait_for(reader.readline(), IO_SECONDS)
        decode_json_line(raw)
        return raw

    async def close_writer(self, writer):
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 0.5)
        except (OSError, asyncio.TimeoutError):
            pass

    def accept_client(self, reader, writer):
        # Register synchronously at accept time, before the coroutine runs.
        # Shutdown must also own clients cancelled before their first step.
        self.writers.add(writer)
        task = asyncio.create_task(self.client(reader, writer))
        self.tcp_tasks.add(task)
        task.add_done_callback(self.tcp_tasks.discard)

    def accept_control(self, reader, writer):
        self.writers.add(writer)
        task = asyncio.create_task(self.control(reader, writer))
        self.control_tasks.add(task)
        task.add_done_callback(self.control_tasks.discard)

    async def client(self, reader, writer):
        task = asyncio.current_task()
        remote = writer.get_extra_info("peername")
        local = writer.get_extra_info("sockname")
        upstream_writer = None
        case = None
        raw = None
        try:
            raw = await self.read_line(reader)
            request = validate_request(raw, self.args.nonce)
            case = request["case"]
            self.event("request", case=case, request_hex=raw.hex(), local=local, remote=remote)
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(*UPSTREAM, family=socket.AF_INET, limit=MAX_LINE + 1),
                IO_SECONDS,
            )
            self.writers.add(upstream_writer)
            upstream_local = upstream_writer.get_extra_info("sockname")
            upstream_remote = upstream_writer.get_extra_info("peername")
            upstream_writer.write(raw)
            await asyncio.wait_for(upstream_writer.drain(), IO_SECONDS)
            ack_raw = await self.read_line(upstream_reader)
            validate_ack(ack_raw, self.args.nonce, case)
            self.event(
                "upstream_ack", case=case, request_hex=raw.hex(), response_hex=ack_raw.hex(),
                local=upstream_local, remote=upstream_remote,
            )
            writer.write(ack_raw)
            await asyncio.wait_for(writer.drain(), IO_SECONDS)
            self.event("response", case=case, response_hex=ack_raw.hex(), local=local, remote=remote)
        except asyncio.CancelledError:
            self.event("client_cancelled", case=case, local=local, remote=remote)
            raise
        except Exception as exc:
            self.event(
                "client_failure", case=case, local=local, remote=remote,
                request_hex=None if raw is None else raw.hex(),
                error=type(exc).__name__, detail=str(exc),
            )
        finally:
            if upstream_writer is not None:
                await self.close_writer(upstream_writer)
                self.writers.discard(upstream_writer)
            await self.close_writer(writer)
            self.writers.discard(writer)
            self.tcp_tasks.discard(task)
            self.event("client_closed", case=case, local=local, remote=remote)

    async def control(self, reader, writer):
        task = asyncio.current_task()
        requested_stop = False
        raw = None
        try:
            raw = await self.read_line(reader)
            request = decode_json_line(raw)
            require(set(request) == {"nonce", "command"}, "exact control keys")
            require(request["nonce"] == self.args.nonce, "control nonce mismatch")
            require(request["command"] in ("snapshot", "stop"), "control command")
            answer = self.snapshot()
            requested_stop = request["command"] == "stop"
            answer["stopping"] = requested_stop
            writer.write(encode_line(answer))
            await asyncio.wait_for(writer.drain(), IO_SECONDS)
            self.event("control", request_hex=raw.hex(), command=request["command"], response=answer)
        except Exception as exc:
            self.event("control_failure", request_hex=None if raw is None else raw.hex(),
                       error=type(exc).__name__, detail=str(exc))
        finally:
            await self.close_writer(writer)
            self.writers.discard(writer)
            self.control_tasks.discard(task)
            if requested_stop:
                self.stop_event.set()

    async def run(self):
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, self.stop_event.set)
        require(not self.control_path.exists(), "existing control socket")
        require(self.control_path.parent.is_dir(), "private /run/a709 directory required")
        self.tcp_server = await asyncio.start_server(
            self.accept_client, *LISTEN, family=socket.AF_INET, limit=MAX_LINE + 1,
            reuse_address=True, reuse_port=False,
        )
        self.listener_identity = self.listener_snapshot()
        self.control_server = await asyncio.start_unix_server(
            self.accept_control, path=str(self.control_path), limit=MAX_LINE + 1,
        )
        self.control_created = True
        self.control_path.chmod(0o600)
        ready = self.snapshot()
        ready.update(control_path=str(self.control_path), upstream=list(UPSTREAM))
        write_new_json(self.args.evidence / ("owner-" + self.args.instance + "-ready.json"), ready)
        self.event("ready", snapshot=ready)
        await self.stop_event.wait()

    async def cleanup(self):
        for server in (self.tcp_server, self.control_server):
            if server is not None:
                server.close()
        # The control handler setting stop_event already finished its reply.
        # Close every client/upstream transport before cancelling pending tasks.
        for writer in tuple(self.writers):
            writer.close()
        tasks = tuple(self.tcp_tasks | self.control_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), 2)
        for writer in tuple(self.writers):
            await self.close_writer(writer)
            self.writers.discard(writer)
        # Python 3.12 Server.wait_closed() may wait for accepted transports.
        # End the owned pending clients before waiting for server closure.
        for server in (self.tcp_server, self.control_server):
            if server is not None:
                await asyncio.wait_for(server.wait_closed(), 2)
        require(not self.tcp_tasks and not self.control_tasks and not self.writers,
                "pending clients remain")
        if self.control_created and self.control_path.exists():
            self.control_path.unlink()
        raw_table = Path("/proc/self/net/tcp").read_text()
        listeners = [row for row in parse_tcp_table(raw_table)
                     if row["state"] == 10 and row["local"] == list(LISTEN)]
        require(not listeners, "owned TCP listener still present")
        stopped = dict(
            ok=True, instance=self.args.instance, role=self.args.role,
            pid=os.getpid(), start_ticks=self.identity["start_ticks"],
            listeners_closed=True, pending_clients=0, control_path_removed=not self.control_path.exists(),
            last_listener=self.listener_identity, tcp_table_raw=raw_table, counts=dict(self.counts),
        )
        self.event("stopped", snapshot=stopped)
        write_new_json(self.args.evidence / ("owner-" + self.args.instance + "-stopped.json"), stopped)
        self.events.flush()
        os.fsync(self.events.fileno())
        self.events.close()


async def async_main(args):
    owner = Owner(args)
    try:
        await owner.run()
    except BaseException as exc:
        owner.event("failure", error=type(exc).__name__, detail=str(exc))
        raise
    finally:
        await owner.cleanup()


def self_check():
    """Pure protocol/proc text controls: intentionally no socket creation."""
    nonce = "a" * 32
    request = encode_line(dict(nonce=nonce, case="P01"))
    require(validate_request(request, nonce)["case"] == "P01", "request self-check")
    require(validate_ack(request, nonce, "P01")["nonce"] == nonce, "ACK self-check")
    for bad in (request[:-1], request + b"\n", b"[]\n", encode_line(dict(nonce="b" * 32, case="P01")),
                encode_line(dict(nonce=nonce, case="P01", extra=1))):
        try:
            validate_request(bad, nonce)
        except (ValueError, TypeError, KeyError):
            pass
        else:
            raise AssertionError("invalid request accepted")
    stat = "23 (strange ) process) S " + " ".join(["0"] * 18 + ["12345"])
    require(parse_proc_stat(stat) == dict(pid=23, comm="strange ) process", start_ticks=12345),
            "proc stat self-check")
    table = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
             "   0: 0100007F:1EDA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  0 0 123456 1\n")
    row = parse_tcp_table(table)[0]
    require(row["local"] == list(LISTEN) and row["inode"] == 123456 and row["state"] == 10,
            "TCP table self-check")
    print(json.dumps(dict(ok=True, mode="offline-self-check", network_started=False,
                          protocol="exact JSON nonce/case line relay", controls=9), sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--nonce")
    parser.add_argument("--role", choices=("ORIGINAL", "REPLACEMENT", "RECOVERED"))
    parser.add_argument("--instance")
    parser.add_argument("--host-context")
    parser.add_argument("--core-netns")
    args = parser.parse_args()
    if args.self_check:
        self_check()
        return
    require(all(getattr(args, name) is not None for name in
                ("evidence", "nonce", "role", "instance", "host_context", "core_netns")),
            "all live arguments required")
    require(re.fullmatch(r"[0-9a-f]{32}", args.nonce), "32-hex nonce required")
    require(INSTANCE.fullmatch(args.instance), "safe instance id required")
    args.host_context = json.loads(args.host_context)
    validate_isolation(args.host_context, args.core_netns)
    args.evidence = args.evidence.resolve(strict=True)
    require(args.evidence.is_dir(), "evidence directory required")
    asyncio.run(async_main(args))


if __name__ == "__main__":
    main()

"""Read-only replay of the fixed A7-09 synthetic owner/fault experiment.

This program opens no sockets, invokes no subprocesses and writes no evidence.
The fixed matrix, raw proc text, raw protocol bytes and three packet captures
determine its verdict. An ingress ACK is not proof of a trusted listener owner.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import re

MAX_FILE = 32 * 1024 * 1024
MAX_ROWS = 10000
KINDS = {"net", "user", "mnt", "pid"}
INSTANCES = ("original-1", "replacement-1", "recovered-1")


class EvidenceError(ValueError):
    pass


def require(value, reason):
    if not value:
        raise EvidenceError(reason)


def pairs(values):
    result = {}
    for key, value in values:
        require(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=pairs)


def data(path):
    require(
        path.is_file() and path.stat().st_size <= MAX_FILE,
        "missing/oversized file " + path.name,
    )
    return path.read_bytes()


def read_json(path):
    return parse_json(data(path))


def lines(path):
    raw = data(path)
    require(raw.endswith(b"\n"), "unterminated JSONL " + path.name)
    rows = raw.splitlines()
    require(0 < len(rows) <= MAX_ROWS, "JSONL bounds " + path.name)
    return [parse_json(row) for row in rows]


def sha(path):
    return hashlib.sha256(data(path)).hexdigest()


def wire(value):
    require(isinstance(value, str) and len(value) % 2 == 0, "raw hex encoding")
    raw = bytes.fromhex(value)
    require(len(raw) <= 4096, "protocol size")
    return raw


def protocol(value):
    raw = wire(value)
    require(raw.endswith(b"\n") and b"\n" not in raw[:-1], "one complete protocol line")
    parsed = parse_json(raw)
    require(isinstance(parsed, dict), "protocol object")
    return parsed


def parse_stat(raw):
    left, right = raw.find("("), raw.rfind(")")
    require(left > 0 and right > left, "proc stat comm")
    pid = int(raw[:left].strip())
    fields = raw[right + 1 :].split()
    require(pid > 0 and len(fields) >= 20 and len(fields[0]) == 1, "proc stat fields")
    tick = int(fields[19])
    require(tick >= 0, "proc start tick")
    return pid, tick


def parse_tcp(raw):
    text = raw.splitlines()
    require(bool(text) and "local_address" in text[0], "proc TCP header")
    result = []
    for line in text[1:]:
        fields = line.split()
        require(len(fields) >= 10, "proc TCP row fields")
        endpoints = []
        for item in fields[1:3]:
            address, port = item.split(":")
            require(re.fullmatch("[0-9A-Fa-f]{8}", address), "proc IPv4 encoding")
            endpoints.append(
                [
                    str(ipaddress.IPv4Address(bytes.fromhex(address)[::-1])),
                    int(port, 16),
                ]
            )
        result.append(
            {
                "local": endpoints[0],
                "remote": endpoints[1],
                "state": int(fields[3], 16),
                "uid": int(fields[7]),
                "inode": int(fields[9]),
                "raw": line,
            }
        )
    return result


def listeners(raw):
    return [
        row
        for row in parse_tcp(raw)
        if row["local"] == ["127.0.0.1", 7898] and row["state"] == 10
    ]


def uid_map(raw):
    values = [list(map(int, line.split())) for line in raw.splitlines()]
    require(
        len(values) == 1
        and len(values[0]) == 3
        and values[0][0] == 0
        and values[0][1] > 0
        and values[0][2] == 1,
        "one unprivileged root mapping",
    )
    return values


def plan():
    # phase, destination port, instance (None for direct or absent ingress), ACK, status
    rows = [
        ("P01", "baseline", 9443, None, True, "DIRECT_BASELINE"),
        ("P02", "original", 7898, "original-1", True, "SIMULATED_PATH_CONSISTENT"),
        ("P03", "original", 7898, "original-1", False, "APPLICATION_PROTOCOL_REJECT"),
        ("P04", "original", 9444, None, True, "NON_TARGET_CONTROL"),
        ("P05", "ingress_stopped", 7898, None, False, "PROXY_INGRESS_UNAVAILABLE"),
        ("P06", "ingress_stopped", 9444, None, True, "NON_TARGET_CONTROL"),
        (
            "P07",
            "replacement",
            7898,
            "replacement-1",
            True,
            "PROXY_INGRESS_OWNER_UNTRUSTED",
        ),
        ("P08", "replacement", 9444, None, True, "NON_TARGET_CONTROL"),
        ("P09", "recovered_unenrolled", 7898, "recovered-1", True, "RECOVERY_REQUIRED"),
        (
            "P10",
            "recovered_enrolled",
            7898,
            "recovered-1",
            True,
            "SIMULATED_PATH_CONSISTENT",
        ),
        (
            "P11",
            "upstream_down",
            7898,
            "recovered-1",
            False,
            "UPSTREAM_NODE_UNAVAILABLE",
        ),
        ("P12", "upstream_down", 9444, None, True, "NON_TARGET_CONTROL"),
        (
            "P13",
            "upstream_recovered",
            7898,
            "recovered-1",
            True,
            "SIMULATED_PATH_CONSISTENT",
        ),
        ("P14", "upstream_recovered", 9444, None, True, "NON_TARGET_CONTROL"),
        (
            "P15",
            "before_pending_stop",
            7898,
            "recovered-1",
            True,
            "SIMULATED_PATH_CONSISTENT",
        ),
        ("P16", "before_pending_stop", 9444, None, True, "NON_TARGET_CONTROL"),
        (
            "P17",
            "pending_stop",
            7898,
            "recovered-1",
            False,
            "PENDING_CLIENT_CLOSED_ON_STOP",
        ),
        ("P18", "final_physical", 7898, None, False, "PROXY_INGRESS_UNAVAILABLE"),
        ("P19", "final_physical", 9443, None, True, "DIRECT_RECOVERED"),
        ("P20", "final_physical", 9444, None, True, "NON_TARGET_CONTROL"),
    ]
    return {
        case: {
            "phase": phase,
            "port": port,
            "instance": instance,
            "ack": ack,
            "status": status,
        }
        for case, phase, port, instance, ack, status in rows
    }


def default_base():
    here = Path(__file__).resolve().parent
    candidate = here.parent / "a705_fakeip"
    if candidate.is_dir():
        return candidate
    return (
        here.parent
        / "claude-network-guard/claude-network-guard-v3.1.4/wfp_lab/a705_fakeip"
    )


def load_decoder(base):
    path = Path(base) / "pcap_evidence.py"
    require(
        sha(path) == "4765962d117fc69398fb81a751562e2b2e341dcdedd6dcc8f2480e8024dac34d",
        "pinned PCAP decoder",
    )
    spec = importlib.util.spec_from_file_location("a709_pcap_readonly", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def one(rows, reason):
    require(len(rows) == 1, "one " + reason)
    return rows[0]


def key(row):
    return row["src"], row["dst"], row["sport"], row["dport"]


def stream_key(local, remote, payload):
    return tuple(local) + tuple(remote) + (payload,)


def token(identity):
    return {
        k: identity[k] for k in ("pid", "start_ticks", "exe_sha256", "script_sha256")
    } | {
        "listener_inode": identity["listener"]["inode"],
        "netns": identity["namespaces"]["net"],
    }


def identity(value, instance, core_ns, host_ns, source_hash, nonce, external=False):
    pid, tick = parse_stat(value["stat_raw"])
    require(
        pid == value["pid"] and tick == value["start_ticks"],
        "proc identity fields " + instance,
    )
    require(value["namespaces"] == core_ns, "owner namespace " + instance)
    require(
        all(value["namespaces"][k] != host_ns[k] for k in KINDS), "owner host namespace"
    )
    uid_map(value["uid_map"])
    require(
        value["script_sha256"] == source_hash
        and re.fullmatch("[0-9a-f]{64}", value["exe_sha256"]),
        "owner source/binary hash",
    )
    cmd = bytes.fromhex(value["cmdline_hex"])
    require(cmd.endswith(b"\0"), "cmdline terminated")
    args = [x.decode() for x in cmd[:-1].split(b"\0")]
    require(
        len(args) >= 3 and args[1] == "-B" and Path(args[2]).name == "port_owner.py",
        "owner exact script",
    )
    require(len(args[3:]) % 2 == 0, "owner argument pairs")
    options = dict(zip(args[3::2], args[4::2]))
    require(
        set(options)
        == {
            "--evidence",
            "--nonce",
            "--role",
            "--instance",
            "--host-context",
            "--core-netns",
        },
        "owner argument schema",
    )
    require(
        options["--nonce"] == nonce
        and options["--instance"] == instance
        and options["--role"]
        == {
            "original-1": "ORIGINAL",
            "replacement-1": "REPLACEMENT",
            "recovered-1": "RECOVERED",
        }[instance]
        and options["--core-netns"] == core_ns["net"]
        and parse_json(options["--host-context"]) == host_ns
        and options["--evidence"] == "/run/a709",
        "owner invocation identity",
    )
    table = listeners(
        value["tcp_table_raw"] if external else value["listener"]["tcp_table_raw"]
    )
    row = one(table, "owned LISTEN row " + instance)
    listed = value["listener"]
    require(
        row["inode"] > 0 and row["inode"] == listed["inode"],
        "listening inode " + instance,
    )
    if external:
        require(row["raw"] == listed["raw"], "external raw TCP row")
        link = f"socket:[{row['inode']}]"
        require(
            value["fd_links"].get(str(listed["fd"])) == link
            and list(value["fd_links"].values()).count(link) == 1,
            "external owner FD/inode",
        )
    else:
        require(
            listed["fd_link"] == f"socket:[{row['inode']}]"
            and listed["tcp_row"] == row,
            "service listener raw proof",
        )
    require(row["uid"] == 0, "listener UID in user namespace")
    return token(value)


def network(state, physical, own_address):
    require(
        {row["ifname"] for row in state["links"]} == {"lo", physical},
        "closed topology interfaces",
    )
    require(
        not any(
            row.get("dst") == "default" or "gateway" in row
            for family in (4, 6)
            for row in state["routes" + str(family)]
        ),
        "no gateway/default route",
    )
    observed = set()
    for interface in state["addresses"]:
        for entry in interface.get("addr_info", []):
            address = ipaddress.ip_address(entry["local"])
            if interface["ifname"] == "lo":
                require(address.is_loopback, "lo address")
            elif entry["family"] == "inet":
                require(
                    entry["local"] == own_address and entry["prefixlen"] == 30,
                    "test IPv4 only",
                )
                observed.add(entry["local"])
            else:
                require(
                    address.version == 6 and address.is_link_local, "link-local v6 only"
                )
    require(observed == {own_address}, "physical test address")


def review(evidence, base_fixture=None):
    evidence = Path(evidence)
    before = read_json(evidence / "outer-before.json")
    outer = read_json(evidence / "outer-after.json")
    require(before["schema"] == outer["schema"] == "CNG_A709_OUTER_V1", "outer schema")
    nonce = before["nonce"]
    require(
        re.fullmatch("[0-9a-f]{32}", nonce) and outer["nonce"] == nonce, "run nonce"
    )
    require(outer["exit"] == 0 and not outer.get("timeout"), "native run exit")
    require(
        outer["network_before"] == before["network_before"] == outer["network_after"]
        and outer["files_before"] == before["files_before"] == outer["files_after"],
        "host exact restoration",
    )
    require(
        outer["sources_before"] == before["sources_before"] == outer["sources_after"],
        "actual source readbacks",
    )
    sources = before["sources_before"]
    require(
        set(sources) == {"launch.py", "run_owner.py", "port_owner.py", "peer.py"}
        and all(re.fullmatch("[0-9a-f]{64}", value) for value in sources.values()),
        "four source pins",
    )
    require(
        all(
            outer[k] is True
            for k in (
                "host_network_unchanged",
                "host_files_unchanged",
                "sources_unchanged",
            )
        ),
        "outer consistency flags",
    )
    require(
        set(before["network_before"])
        == {"addresses", "routes4", "routes6", "rules4", "rules6"},
        "explicit host families",
    )
    require(
        set(before["files_before"]) == {"/etc/hosts", "/etc/resolv.conf"},
        "DNS file readbacks",
    )
    core = lines(evidence / "core-events.jsonl")
    peer = lines(evidence / "peer-events.jsonl")
    setup = one([row for row in core if row["type"] == "setup"], "setup")
    host_ns, core_ns = before["host_namespaces"], setup["namespaces"]
    require(
        host_ns == outer["host_namespaces"] and set(host_ns) == set(core_ns) == KINDS,
        "four namespace sets",
    )
    for kind in KINDS:
        require(
            re.fullmatch(kind + r":\[[0-9]+\]", host_ns[kind])
            and re.fullmatch(kind + r":\[[0-9]+\]", core_ns[kind])
            and host_ns[kind] != core_ns[kind],
            "namespace isolation " + kind,
        )
    uid_map(setup["uid_map"])
    topology = read_json(evidence / "network-ready.json")
    peer_ns, peer_pid = topology["peer_netns"], topology["peer_pid"]
    require(
        topology["host_netns"] == host_ns["net"]
        and topology["core_netns"] == core_ns["net"]
        and len({peer_ns, host_ns["net"], core_ns["net"]}) == 3,
        "peer namespace separation",
    )
    ready = read_json(evidence / "peer-ready.json")
    require(
        ready == setup["peer"]
        and ready["netns"] == peer_ns
        and ready["pid"] == peer_pid
        and ready["target_enabled"] is True
        and ready["non_target_enabled"] is True,
        "peer ready binding",
    )
    pi = ready["identity"]
    require(
        parse_stat(pi["stat_raw"]) == (peer_pid, pi["start_ticks"])
        and pi["pid"] == peer_pid
        and pi["script_sha256"] == sources["peer.py"],
        "peer source/process identity",
    )
    require(
        pi["namespaces"] == {**core_ns, "net": peer_ns},
        "peer shares other owned namespaces",
    )
    uid_map(pi["uid_map"])
    network(ready["network"], "peer0", "192.0.2.2")
    require(
        ready["network"]["ipv4_forwarding"] == ready["network"]["ipv6_forwarding"] == 0,
        "peer forwarding disabled",
    )
    network(read_json(evidence / "peer-network-before.json"), "peer0", "192.0.2.2")
    network(read_json(evidence / "core-physical.json"), "egress0", "192.0.2.1")
    initial = read_json(evidence / "core-initial.json")
    final = read_json(evidence / "core-final.json")
    require(
        {row["ifname"] for row in initial["links"]}
        == {row["ifname"] for row in final["links"]}
        == {"lo"},
        "fresh/final lo only",
    )
    for family in (4, 6):
        for kind in ("routes", "rules"):
            require(
                initial[kind + str(family)] == final[kind + str(family)],
                "final routing restored",
            )
    for rows, ns, pid in ((core, core_ns["net"], 1), (peer, peer_ns, peer_pid)):
        require(
            all(row["netns"] == ns and row["pid"] == pid for row in rows), "log actor"
        )
        require(
            all(
                before["started_ns"] <= row["wall_ns"] <= outer["finished_ns"]
                for row in rows
            ),
            "log wall range",
        )
        require(
            all(a["mono_ns"] <= b["mono_ns"] for a, b in zip(rows, rows[1:])),
            "actor monotonic time",
        )
        require(
            not any(row["type"] == "failure" for row in rows), "native failure event"
        )
    # The independent parent readbacks, not the role tags, bind listener ownership.
    owners, owner_logs, stop_rows = {}, {}, {}
    expected_labels = {
        "original-1": ["started", "request-P02", "request-P03", "before-stop"],
        "replacement-1": ["started", "request-P07", "before-stop"],
        "recovered-1": [
            "started",
            "request-P09",
            "re-enroll",
            "request-P10",
            "request-P11",
            "request-P13",
            "request-P15",
            "pending-P17",
            "before-stop",
        ],
    }
    for instance in INSTANCES:
        service = read_json(evidence / f"owner-{instance}-ready.json")
        require(
            service["instance"] == instance
            and service["upstream"] == ["192.0.2.2", 9443],
            "fixed owner endpoint",
        )
        merged = dict(service["identity"], listener=service["listener"])
        owner_token = identity(
            merged, instance, core_ns, host_ns, sources["port_owner.py"], nonce
        )
        readbacks = [
            row
            for row in core
            if row["type"] == "owner_readback" and row["instance"] == instance
        ]
        require(
            [row["label"] for row in readbacks] == expected_labels[instance],
            "fixed parent readbacks " + instance,
        )
        for row in readbacks:
            require(
                identity(
                    row["identity"],
                    instance,
                    core_ns,
                    host_ns,
                    sources["port_owner.py"],
                    nonce,
                    True,
                )
                == owner_token,
                "stable owned listener",
            )
        started = one(
            [
                row
                for row in core
                if row["type"] == "owner_started" and row["instance"] == instance
            ],
            "owner started",
        )
        require(
            started["ready"] == service and started["identity_token"] == owner_token,
            "parent/service started binding",
        )
        owners[instance] = owner_token
        stopped = read_json(evidence / f"owner-{instance}-stopped.json")
        exit_row = one(
            [
                row
                for row in core
                if row["type"] == "owner_stopped" and row["instance"] == instance
            ],
            "owner exit",
        )
        require(
            exit_row["code"] == 0
            and exit_row["process_exists"] is False
            and exit_row["stopped"] == stopped
            and exit_row["identity_token"] == owner_token
            and not listeners(exit_row["tcp_table_raw"]),
            "reaped owner and no listener",
        )
        require(
            stopped["listeners_closed"] is True
            and stopped["pending_clients"] == 0
            and stopped["control_path_removed"] is True
            and stopped["pid"] == owner_token["pid"]
            and stopped["start_ticks"] == owner_token["start_ticks"]
            and not listeners(stopped["tcp_table_raw"])
            and stopped["last_listener"]["inode"] == owner_token["listener_inode"],
            "service stop proof",
        )
        log = lines(evidence / f"owner-{instance}-events.jsonl")
        require(
            all(
                row["pid"] == owner_token["pid"]
                and row["start_ticks"] == owner_token["start_ticks"]
                and row["netns"] == core_ns["net"]
                and row["instance"] == instance
                and row["nonce"] == nonce
                for row in log
            ),
            "owner log actor",
        )
        require(
            not any(row["type"] == "failure" for row in log), "owner native failure"
        )
        require(
            one([row for row in log if row["type"] == "starting"], "owner starting")[
                "identity"
            ]
            == service["identity"],
            "owner source self report",
        )
        require(
            one([row for row in log if row["type"] == "stopped"], "owner stopped log")[
                "snapshot"
            ]
            == stopped,
            "stop log/file",
        )
        require(
            all(
                before["started_ns"] <= row["wall_ns"] <= outer["finished_ns"]
                for row in log
            ),
            "owner wall bounds",
        )
        owner_logs[instance], stop_rows[instance] = log, exit_row
    require(
        len({value["pid"] for value in owners.values()}) == 3
        and len({value["listener_inode"] for value in owners.values()}) == 3,
        "three distinct listener instances",
    )
    require(
        len({value["exe_sha256"] for value in owners.values()})
        == len({value["script_sha256"] for value in owners.values()})
        == 1,
        "same executable/source demonstrates owner distinction",
    )
    require(
        all(value["exe_sha256"] == pi["exe_sha256"] for value in owners.values()),
        "peer and owner use the same recorded interpreter",
    )
    for index, instance in enumerate(INSTANCES):
        readbacks = [
            row
            for row in core
            if row["type"] == "owner_readback" and row["instance"] == instance
        ]
        started = one(
            [
                row
                for row in core
                if row["type"] == "owner_started" and row["instance"] == instance
            ],
            "owner lifecycle start",
        )
        stopped = stop_rows[instance]
        require(
            core.index(readbacks[0]) < core.index(started)
            and core.index(started) < core.index(readbacks[-1]) < core.index(stopped),
            "owner lifetime and parent readback ordering",
        )
        if index:
            require(
                core.index(stop_rows[INSTANCES[index - 1]]) < core.index(readbacks[0]),
                "old owner is reaped before the next owner is read",
            )
    enroll = [row for row in core if row["type"] == "trust_enrolled"]
    require(
        len(enroll) == 2
        and enroll[0]["instance"] == "original-1"
        and enroll[1]["instance"] == "recovered-1"
        and enroll[0]["trusted"] == owners["original-1"]
        and enroll[1]["trusted"] == owners["recovered-1"],
        "two explicit identity enrollments",
    )
    decoder = load_decoder(base_fixture or default_base())
    require(
        {p.name for p in evidence.glob("*.pcap")}
        == {"peer.pcap", "core-physical.pcap", "core-loopback.pcap"},
        "exact three captures",
    )
    captures, streams, packet_count = {}, {}, 0
    for label in ("peer", "core-physical", "core-loopback"):
        parsed = decoder.load_pcap(evidence / (label + ".pcap"))
        stderr = data(evidence / (label + ".capture.stderr")).decode()
        captured = re.findall(r"(?m)^([0-9]+) packets captured$", stderr)
        dropped = re.findall(r"(?m)^([0-9]+) packets dropped by kernel$", stderr)
        require(
            len(captured) == len(dropped) == 1
            and int(captured[0]) == parsed["total_packets"]
            and int(dropped[0]) == 0,
            "complete capture receipt " + label,
        )
        require(
            parsed["linktype"] == (276 if label == "peer" else 1),
            "capture link type " + label,
        )
        require(
            all(row["protocol"] == 6 for row in parsed["packets"]),
            "only planned TCP payloads",
        )
        captures[label] = parsed["packets"]
        streams[label] = decoder.tcp_streams(parsed["packets"])
        packet_count += parsed["total_packets"]
        require(
            one(
                [
                    row
                    for row in core
                    if row["type"] == "capture_stopped" and row["label"] == label
                ],
                "capture exit",
            )["code"]
            == 0,
            "capture normal exit",
        )
    fixed = plan()
    attempts = [row for row in core if row["type"] in ("tcp", "pending_stop")]
    require(
        [row["id"] for row in attempts] == list(fixed),
        "complete ordered 20-case matrix",
    )
    attempts = {row["id"]: row for row in attempts}
    targets = [row for row in peer if row["type"] == "target_request"]
    require(
        Counter(row["case"] for row in targets)
        == Counter({case: 1 for case, expected in fixed.items() if expected["ack"]}),
        "global exact 15 targets; no failed-case late delivery",
    )
    closed = [row for row in peer if row["type"] == "target_close"]
    require(
        Counter(row["case"] for row in closed)
        == Counter(row["case"] for row in targets),
        "all successful peer clients close",
    )
    for instance, log in owner_logs.items():
        ingress_cases = {
            case
            for case, expected in fixed.items()
            if expected["instance"] == instance and case not in {"P03", "P17"}
        }
        answer_cases = {case for case in ingress_cases if fixed[case]["ack"]}
        require(
            Counter(row["case"] for row in log if row["type"] == "request")
            == Counter({case: 1 for case in ingress_cases}),
            "complete owner request set " + instance,
        )
        for kind in ("upstream_ack", "response"):
            require(
                Counter(row["case"] for row in log if row["type"] == kind)
                == Counter({case: 1 for case in answer_cases}),
                "complete owner response set " + instance,
            )
    expected_streams = {label: Counter() for label in streams}
    witnesses = []
    for case, expected in fixed.items():
        row = attempts[case]
        require(
            row["phase"] == expected["phase"]
            and row["destination"]
            == [
                "127.0.0.1" if expected["port"] == 7898 else "192.0.2.2",
                expected["port"],
            ],
            "fixed destination/phase " + case,
        )
        require(
            row["start_ns"] <= row["end_ns"] <= row["wall_ns"]
            and before["started_ns"] <= row["start_ns"] <= outer["finished_ns"],
            "attempt clock " + case,
        )
        if case != "P01":
            previous = attempts[f"P{int(case[1:]) - 1:02d}"]
            require(
                previous["end_ns"] <= row["start_ns"], "nonoverlapping case attempts"
            )
        local, destination = row["local"], row["destination"]
        require(
            isinstance(local[1], int) and 1 <= local[1] <= 65535, "client source port"
        )
        expected_owner = owners[expected["instance"]] if expected["instance"] else None
        require(row["owner_token"] == expected_owner, "current owner binding " + case)
        if case == "P17":
            require(
                row["type"] == "pending_stop"
                and wire(row["request_hex"]) == ('{"nonce":"' + nonce + '"').encode()
                and row["response_hex"] == "",
                "partial input and EOF",
            )
            snapshot = row["active_snapshot"]
            require(
                snapshot["active_clients"] >= 1
                and snapshot["identity"]["pid"] == owners["recovered-1"]["pid"]
                and snapshot["listener"]["inode"]
                == owners["recovered-1"]["listener_inode"],
                "pending accepted by exact owner",
            )
            require(
                row["start_ns"] <= stop_rows["recovered-1"]["wall_ns"] <= row["end_ns"],
                "stop completed before client EOF",
            )
        else:
            require(row["type"] == "tcp", "normal TCP row " + case)
            require(
                protocol(row["request_hex"])
                == {"nonce": "0" * 32 if case == "P03" else nonce, "case": case},
                "exact request " + case,
            )
            trusted = (
                None
                if case == "P01"
                else (
                    owners["original-1"]
                    if int(case[1:]) <= 9
                    else owners["recovered-1"]
                )
            )
            require(
                row["trusted_token"] == trusted,
                "trust does not silently follow listener " + case,
            )
            if expected["port"] == 7898 and case not in {"P05", "P18"}:
                require(
                    row["declared_status"] == expected["status"],
                    "reported status agrees with independent facts " + case,
                )
            require(bool(row["response_hex"]) == expected["ack"], "ACK outcome " + case)
        if expected["port"] == 7898:
            require(local[0] == "127.0.0.1", "loopback source " + case)
            if case not in {"P05", "P18"}:
                expected_streams["core-loopback"][
                    stream_key(local, destination, row["request_hex"])
                ] += 1
            if expected["ack"]:
                expected_streams["core-loopback"][
                    stream_key(destination, local, row["response_hex"])
                ] += 1
        if expected["ack"]:
            target = one(
                [item for item in targets if item["case"] == case],
                "independent target " + case,
            )
            request = protocol(target["request_hex"])
            response = protocol(target["response_hex"])
            port = 9443 if expected["port"] == 7898 else expected["port"]
            require(
                target["request_hex"] == row["request_hex"]
                and target["response_hex"] == row["response_hex"]
                and target["request"] == request == {"nonce": nonce, "case": case},
                "raw client/target request " + case,
            )
            require(
                response
                == target["response"]
                == {
                    "nonce": nonce,
                    "case": case,
                    "target": "192.0.2.2",
                    "port": port,
                    "source": "192.0.2.1",
                    "peer_pid": peer_pid,
                },
                "exact final ACK " + case,
            )
            require(
                target["local"] == ["192.0.2.2", port]
                and target["peer"][0] == "192.0.2.1"
                and target["port"] == port,
                "target socket tuple",
            )
            for label in ("core-physical", "peer"):
                expected_streams[label][
                    stream_key(target["peer"], target["local"], target["request_hex"])
                ] += 1
                expected_streams[label][
                    stream_key(target["local"], target["peer"], target["response_hex"])
                ] += 1
            if expected["port"] != 7898:
                require(
                    local == target["peer"] and destination == target["local"],
                    "direct tuple correlation " + case,
                )
            else:
                log = owner_logs[expected["instance"]]
                ingress = one(
                    [
                        item
                        for item in log
                        if item["type"] == "request" and item.get("case") == case
                    ],
                    "owner ingress " + case,
                )
                upstream = one(
                    [
                        item
                        for item in log
                        if item["type"] == "upstream_ack" and item.get("case") == case
                    ],
                    "owner upstream " + case,
                )
                answer = one(
                    [
                        item
                        for item in log
                        if item["type"] == "response" and item.get("case") == case
                    ],
                    "owner answer " + case,
                )
                require(
                    ingress["remote"] == local
                    and ingress["local"] == destination
                    and ingress["request_hex"] == row["request_hex"],
                    "ingress raw tuple",
                )
                require(
                    upstream["local"] == target["peer"]
                    and upstream["remote"] == target["local"]
                    and upstream["request_hex"] == row["request_hex"]
                    and upstream["response_hex"] == row["response_hex"],
                    "relay raw upstream tuple",
                )
                require(
                    answer["local"] == destination
                    and answer["remote"] == local
                    and answer["response_hex"] == row["response_hex"],
                    "relay raw answer",
                )
        elif case in {"P05", "P18"}:
            require(row["errno"] == 111, "stopped ingress connection refused")
            require(
                any(
                    item["tcp_flags"] & 2
                    and key(item)
                    == (local[0], destination[0], local[1], destination[1])
                    and row["start_ns"] <= item["timestamp_ns"] <= row["end_ns"]
                    for item in captures["core-loopback"]
                ),
                "stopped ingress SYN",
            )
            require(
                any(
                    item["tcp_flags"] & 4
                    and key(item)
                    == (destination[0], local[0], destination[1], local[1])
                    and row["start_ns"] <= item["timestamp_ns"] <= row["end_ns"]
                    for item in captures["core-loopback"]
                ),
                "stopped ingress RST",
            )
        elif case == "P03":
            failures = [
                item
                for item in owner_logs["original-1"]
                if item["type"] == "client_failure"
                and item.get("request_hex") == row["request_hex"]
            ]
            failure = one(failures, "wrong nonce failure")
            require(
                failure["local"] == destination
                and failure["remote"] == local
                and failure["error"] == "ValueError"
                and "nonce" in failure["detail"],
                "application nonce rejection",
            )
        elif case == "P11":
            log = owner_logs["recovered-1"]
            failure = one(
                [
                    item
                    for item in log
                    if item["type"] == "client_failure" and item.get("case") == case
                ],
                "upstream failure",
            )
            require(
                failure["request_hex"] == row["request_hex"]
                and failure["error"] == "ConnectionRefusedError",
                "upstream refusal event",
            )
            failed_syn = [
                item
                for item in captures["core-physical"]
                if item["tcp_flags"] & 2
                and not item["tcp_flags"] & 16
                and item["src"] == "192.0.2.1"
                and item["dst"] == "192.0.2.2"
                and item["dport"] == 9443
                and row["start_ns"] <= item["timestamp_ns"] <= row["end_ns"]
            ]
            syn = one(failed_syn, "upstream failed SYN")
            reverse = (syn["dst"], syn["src"], syn["dport"], syn["sport"])
            require(
                any(
                    key(item) == reverse
                    and item["tcp_flags"] & 4
                    and row["start_ns"] <= item["timestamp_ns"] <= row["end_ns"]
                    for item in captures["core-physical"]
                ),
                "upstream failed RST",
            )
        witnesses.append(
            {
                "id": case,
                "status": expected["status"],
                "ack": expected["ack"],
                "owner": expected["instance"],
                "owner_token": expected_owner,
                "start_ns": row["start_ns"],
                "end_ns": row["end_ns"],
            }
        )
    # No unplanned payload is accepted, including late delivery after a failure.
    for label, observed in streams.items():
        actual = Counter(
            stream_key(
                [row["src"], row["sport"]], [row["dst"], row["dport"]], row["payload"]
            )
            for row in observed
        )
        require(
            actual == expected_streams[label],
            "exact whole-capture payload multiset " + label,
        )
        for row in observed:
            candidates = [
                attempts[case]
                for case, expected in fixed.items()
                if (
                    row["payload"]
                    in {attempts[case]["request_hex"], attempts[case]["response_hex"]}
                )
            ]
            attempt = one(candidates, "payload/case correlation")
            require(
                attempt["start_ns"]
                <= row["first_ns"]
                <= row["last_ns"]
                <= attempt["end_ns"],
                "payload observed inside client attempt " + label,
            )
    # The source and script hashes are deliberately identical; process/socket identity differs.
    require(
        attempts["P07"]["owner_token"] != attempts["P07"]["trusted_token"]
        and attempts["P09"]["owner_token"] != attempts["P09"]["trusted_token"]
        and attempts["P10"]["owner_token"] == attempts["P10"]["trusted_token"],
        "trust replacement and reenrollment",
    )
    require(
        core.index(enroll[0]) < core.index(attempts["P02"])
        and core.index(attempts["P09"])
        < core.index(enroll[1])
        < core.index(attempts["P10"]),
        "trust transition ordering",
    )
    peer_controls = [
        row for row in core if row["type"] == "control" and row["who"] == "peer"
    ]
    require(
        [row["command"] for row in peer_controls]
        == ["target-off", "target-on", "stop"],
        "fixed upstream interventions",
    )
    for row in peer_controls:
        request = protocol(row["request_hex"])
        answer = protocol(row["response_hex"])
        require(
            request == {"nonce": nonce, "command": row["command"]}
            and answer["nonce"] == nonce
            and answer["pid"] == peer_pid
            and answer["netns"] == peer_ns
            and answer["ok"] is True
            and answer["non_target_enabled"] is True,
            "peer control identity",
        )
        require(
            answer["target_enabled"] == (row["command"] != "target-off"),
            "upstream state readback",
        )
        one(
            [
                item
                for item in peer
                if item["type"] == "control"
                and item["request_hex"] == row["request_hex"]
            ],
            "independent intervention event",
        )
    require(
        core.index(peer_controls[0])
        < core.index(attempts["P11"])
        < core.index(attempts["P12"])
        < core.index(peer_controls[1])
        < core.index(attempts["P13"]),
        "upstream fault/control/recovery ordering",
    )
    target_states = [row["enabled"] for row in peer if row["type"] == "target_state"]
    require(target_states == [True, False, True, False], "upstream lifecycle")
    stopped = read_json(evidence / "peer-stopped.json")
    require(
        stopped["ok"] is True
        and stopped["listeners_closed"] is True
        and stopped["tasks_done"] is True
        and stopped["target_enabled"] is False
        and stopped["non_target_enabled"] is False
        and stopped["active_clients"] == stopped["active_non_target_clients"] == 0
        and stopped["pid"] == peer_pid
        and stopped["netns"] == peer_ns,
        "peer services and tasks closed",
    )
    require(
        one(
            [row for row in peer if row["type"] == "services_stopped"],
            "peer final event",
        )["state"]
        == stopped,
        "peer stop file/log",
    )
    require(
        one(
            [row for row in core if row["type"] == "peer_stopped"], "peer process exit"
        )["code"]
        == 0,
        "peer normal exit",
    )
    cleanup = one([row for row in core if row["type"] == "cleanup"], "cleanup")
    require(
        cleanup["errors"] == []
        and cleanup["routing_equal"] is True
        and cleanup["interfaces"] == ["lo"],
        "cleanup proof",
    )
    result = one([row for row in core if row["type"] == "result"], "result row")
    require(
        result["requests"] == 20
        and result["production"] is False
        and result["windows_wfp"] is False,
        "result consistency",
    )
    for name in (
        "runner.stderr",
        "peer.stderr",
        "original-1.stderr",
        "replacement-1.stderr",
        "recovered-1.stderr",
    ):
        require(data(evidence / name) == b"", "empty child stderr " + name)
    principal = [
        p
        for p in evidence.iterdir()
        if p.is_file()
        and (
            p.suffix in {".pcap", ".jsonl"}
            or p.name
            in {
                "outer-before.json",
                "outer-after.json",
                "network-ready.json",
                "peer-stopped.json",
            }
        )
    ]
    return {
        "schema": "CNG_A709_OWNER_INDEPENDENT_REPLAY_V1",
        "verified": True,
        "nonce": nonce,
        "scope": "closed Linux namespace fixture, synthetic fixed TCP relay and independent peer",
        "windows_wfp_verified": False,
        "production_authorized": False,
        "global_no_leak_proven": False,
        "counts": {
            "cases": 20,
            "tcp": 19,
            "pending_stop": 1,
            "ack": 15,
            "relayed_ack": 6,
            "direct_target_ack": 2,
            "non_target_ack": 7,
            "protocol_reject": 1,
            "ingress_unavailable": 2,
            "upstream_unavailable": 1,
            "pending_eof": 1,
            "owner_instances": 3,
            "pcap_files": 3,
            "pcap_packets": packet_count,
            "peer_target_records": 15,
        },
        "namespaces": {"host": host_ns, "core": core_ns, "peer": peer_ns},
        "source_hashes": sources,
        "owners": owners,
        "cases": witnesses,
        "host_network_unchanged": True,
        "host_dns_files_unchanged": True,
        "cleanup_verified": True,
        "evidence_sha256": {p.name: sha(p) for p in sorted(principal)},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--base-fixture", type=Path)
    args = parser.parse_args()
    print(
        json.dumps(review(args.evidence, args.base_fixture), indent=2, sort_keys=True)
    )

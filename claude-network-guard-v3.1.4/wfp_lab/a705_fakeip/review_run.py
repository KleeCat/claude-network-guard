"""Independently replay the fixed A7-05 namespace experiment from raw evidence.

No network access, process execution or configuration writes occur here. Evidence
is accepted only for the fixed Linux/Mihomo fixture, never for Windows WFP or
production application traffic.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct

from pcap_evidence import load_pcap, tcp_streams, dns_messages

BINARY_SHA256 = "19cbe7ba1523a92ed2d0a30716ea093de57db05b7844db23de2b9c21fd7a1afa"
ARCHIVE_SHA256 = "8ec92e7b2fdc6b853ba00156bab7e4e965c8b0d843b8c4ac8ab98795f02ad524"
FAKE = ipaddress.ip_network("198.18.0.0/15")
SOURCES = {"NODE_A": "198.51.100.10", "NODE_B": "198.51.100.11", "DIRECT": "192.0.2.1"}
MAX_JSON = 12 * 1024 * 1024
PCAP_TICK = 1000  # classic microsecond timestamps truncate to this resolution


class EvidenceError(ValueError):
    pass


def require(value, message):
    if not value:
        raise EvidenceError(message)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_json(path):
    path = Path(path)
    require(
        path.is_file() and 0 < path.stat().st_size <= MAX_JSON,
        str(path) + ": JSON size",
    )
    return json.loads(path.read_text())


def read_lines(path):
    path = Path(path)
    require(
        path.is_file() and 0 < path.stat().st_size <= MAX_JSON,
        str(path) + ": JSONL size",
    )
    raw = path.read_bytes()
    require(raw.endswith(b"\n"), path.name + ": truncated JSONL")
    rows = [json.loads(line) for line in raw.splitlines()]
    require(all(isinstance(x, dict) for x in rows), path.name + ": row type")
    for previous, current in zip(rows, rows[1:]):
        require(
            previous["mono_ns"] <= current["mono_ns"],
            path.name + ": monotonic ordering",
        )
    return rows


def hexbytes(value, context):
    require(
        isinstance(value, str)
        and len(value) % 2 == 0
        and re.fullmatch("[0-9a-f]*", value),
        context + ": raw hex",
    )
    return bytes.fromhex(value)


def dns_name(data, offset, seen=None):
    seen = set() if seen is None else seen
    require(offset not in seen and len(seen) < 20, "DNS pointer loop")
    seen.add(offset)
    parts = []
    while True:
        require(offset < len(data), "DNS name truncated")
        length = data[offset]
        offset += 1
        if not length:
            return ".".join(parts), offset
        if length & 0xC0 == 0xC0:
            require(offset < len(data), "DNS pointer truncated")
            pointer = ((length & 63) << 8) | data[offset]
            suffix, _ = dns_name(data, pointer, seen)
            return ".".join(parts + [suffix]), offset + 1
        require(length <= 63 and offset + length <= len(data), "DNS label bounds")
        try:
            parts.append(data[offset : offset + length].decode("ascii"))
        except UnicodeError as exc:
            raise EvidenceError("DNS non-ASCII fixture name") from exc
        offset += length


def parse_dns(raw):
    require(len(raw) >= 12, "DNS header truncated")
    identifier, flags, qd, an, ns, ar = struct.unpack("!6H", raw[:12])
    require(qd == 1 and an <= 16 and ns <= 16 and ar <= 16, "DNS count outside fixture")
    name, offset = dns_name(raw, 12)
    require(offset + 4 <= len(raw), "DNS question truncated")
    typ, cls = struct.unpack_from("!HH", raw, offset)
    offset += 4
    answers = []
    for section, count in [("answer", an), ("authority", ns), ("additional", ar)]:
        for _ in range(count):
            _, offset = dns_name(raw, offset)
            require(offset + 10 <= len(raw), "DNS RR truncated")
            rrtype, rrclass, ttl, size = struct.unpack_from("!HHIH", raw, offset)
            offset += 10
            require(offset + size <= len(raw), "DNS RDATA truncated")
            if section == "answer" and rrtype == 1 and rrclass == 1:
                require(size == 4, "DNS A size")
                answers.append(str(ipaddress.IPv4Address(raw[offset : offset + 4])))
            offset += size
    require(offset == len(raw), "DNS trailing bytes")
    return dict(
        id=identifier,
        response=bool(flags & 0x8000),
        flags=flags,
        rcode=flags & 15,
        domain=name,
        qtype=typ,
        qclass=cls,
        answers=answers,
    )


def tcp_plan():
    plan = {}
    routes = {
        "NODE_A": [2, 3, 4, 5, 6, 7, 8, 17, 19, 21, 24, 25, 26, 27, 29],
        "NODE_B": [12, 16],
        "DIRECT": [1, 9, 13, 23, 31],
        "REJECT": [10, 11, 14, 20, 28],
        "NODE_FAILED": [15],
        "MAPPING_MISSING": [18],
        "NO_TUN": [22],
        "BOUND_SOURCE_BYPASS": [30],
    }
    dns = {
        2: 3,
        3: 4,
        4: 5,
        5: 6,
        6: 7,
        7: 8,
        8: 9,
        9: 10,
        10: 11,
        11: 12,
        **{x: 3 for x in (12, 13, 14, 15, 16, 17)},
        18: 13,
        19: 14,
        20: 14,
        21: 15,
        22: 15,
        24: 17,
        25: 21,
        26: 22,
        27: 23,
        28: 24,
        29: 25,
        30: 25,
    }
    for route, numbers in routes.items():
        for number in numbers:
            phase = (
                "baseline"
                if number == 1
                else (
                    "fake_on"
                    if number <= 21
                    else (
                        "tun_removed"
                        if number <= 23
                        else (
                            "fake_off"
                            if number <= 28
                            else "recovered" if number in (29, 30) else "final_physical"
                        )
                    )
                )
            )
            plan[f"T{number:02d}"] = dict(
                route=route,
                phase=phase,
                dns=f"D{dns[number]:02d}" if number in dns else None,
                target="198.51.100.3" if number in (25, 26, 27) else "198.51.100.2",
            )
    require(len(plan) == 31, "internal TCP plan")
    return plan


def dns_plan():
    names = [
        "baseline",
        "baseline-tcp",
        "proxy",
        "proxy",
        "bypass",
        "policy",
        "default",
        "hijackudp",
        "hijacktcp",
        "direct",
        "reject",
        "unmatched",
        "stale",
        "proxy",
        "proxy",
        "physical",
        "proxy",
        "policy",
        "cache",
        "cache",
        "cache",
        "hijackudp",
        "hijacktcp",
        "reject",
        "proxy",
    ]
    plan = {}
    for number, name in enumerate(names, 1):
        transport = "tcp" if number in (2, 4, 9, 18, 23) else "udp"
        destination = (
            ["192.0.2.2", 5353]
            if number in (1, 2, 16)
            else (
                ["203.0.113.53", 53]
                if number in (8, 9, 22, 23)
                else ["127.0.0.1", 1053]
            )
        )
        fake = number in (3, 4, 8, 9, 10, 11, 12, 13, 14, 15, 25)
        phase = (
            "baseline"
            if number <= 2
            else (
                "fake_on"
                if number <= 15
                else (
                    "tun_removed"
                    if number == 16
                    else "fake_off" if number <= 24 else "recovered"
                )
            )
        )
        plan[f"D{number:02d}"] = dict(
            domain=name + ".a705.test",
            transport=transport,
            destination=destination,
            fake=fake,
            answer=(
                None
                if fake
                else "198.51.100.3" if 21 <= number <= 24 else "198.51.100.2"
            ),
            phase=phase,
        )
    return plan


def in_window(timestamp, row):
    return row["start_ns"] - PCAP_TICK <= timestamp <= row["end_ns"]


def tuple_matches(stream, src, dst, sport, dport):
    return (stream["src"], stream["dst"], stream["sport"], stream["dport"]) == (
        src,
        dst,
        sport,
        dport,
    )


def matching_stream(
    streams, src, dst, sport, dport, payload, row, context, exact=False
):
    found = []
    for stream in streams:
        raw = bytes.fromhex(stream["payload"])
        if tuple_matches(stream, src, dst, sport, dport) and (
            raw == payload if exact else payload in raw
        ):
            offset = raw.find(payload)
            covered = set()
            for segment in stream["segments"]:
                if in_window(segment["timestamp_ns"], row):
                    covered.update(
                        range(
                            max(offset, segment["offset"]),
                            min(
                                offset + len(payload),
                                segment["offset"] + segment["bytes"],
                            ),
                        )
                    )
            if len(covered) == len(payload):
                found.append(stream)
    require(
        len(found) == 1,
        context + ": expected one captured stream, got " + str(len(found)),
    )
    return found[0]


def review(evidence):
    evidence = Path(evidence)
    outer = read_json(evidence / "outer-after.json")
    before = read_json(evidence / "outer-before.json")
    require(outer["schema"] == before["schema"] == "CNG_A705_OUTER_V1", "outer schema")
    nonce = before["nonce"]
    require(
        re.fullmatch("[0-9a-f]{32}", nonce) and outer["nonce"] == nonce, "outer nonce"
    )
    require(outer["exit"] == 0 and not outer.get("timeout"), "runner did not complete")
    require(
        outer["before"] == before["before"] == outer["after"], "host network changed"
    )
    require(
        outer["host_files_before"]
        == before["host_files_before"]
        == outer["host_files_after"],
        "host files changed",
    )
    require(
        outer["host_network_unchanged"] is True
        and outer["host_files_unchanged"] is True,
        "outer restoration claims disagree",
    )
    require(
        outer["sources"] == before["sources"]
        and set(before["sources"]) == {"launch.py", "run_lab.py", "peer.py"}
        and all(re.fullmatch("[0-9a-f]{64}", x) for x in before["sources"].values()),
        "frozen launcher/runner/peer identities",
    )
    binary = before["binary"]
    require(
        binary == outer["binary"]
        and binary["release"] == "v1.19.33"
        and binary["binary_sha256"] == BINARY_SHA256
        and binary["archive_sha256"] == ARCHIVE_SHA256
        and binary["binary_bytes"] == 62079102
        and binary["archive_bytes"] == 22893964,
        "pinned release identity",
    )
    core = read_lines(evidence / "core-events.jsonl")
    peer = read_lines(evidence / "peer-events.jsonl")
    setup = [x for x in core if x["type"] == "setup"]
    require(len(setup) == 1, "one setup required")
    topology = read_json(evidence / "network-ready.json")
    host_ns, core_ns, peer_ns = (
        topology["host_netns"],
        topology["core_netns"],
        topology["peer_netns"],
    )
    require(
        len({host_ns, core_ns, peer_ns}) == 3
        and host_ns == outer["host_netns"] == before["host_netns"],
        "network namespace separation",
    )
    host_namespaces = before["host_namespaces"]
    core_namespaces = setup[0]["namespaces"]
    require(
        host_namespaces == outer["host_namespaces"]
        and set(host_namespaces)
        == set(core_namespaces)
        == {"net", "user", "mnt", "pid"}
        and host_namespaces["net"] == host_ns
        and core_namespaces["net"] == core_ns
        and all(
            re.fullmatch(kind + r":\[[0-9]+\]", host_namespaces[kind])
            and re.fullmatch(kind + r":\[[0-9]+\]", core_namespaces[kind])
            and host_namespaces[kind] != core_namespaces[kind]
            for kind in host_namespaces
        ),
        "four-namespace isolation and stable host identities",
    )
    uid_map = [
        list(map(int, line.split())) for line in setup[0]["uid_map"].splitlines()
    ]
    require(
        len(uid_map) == 1
        and len(uid_map[0]) == 3
        and uid_map[0][0] == 0
        and uid_map[0][1] > 0
        and uid_map[0][2] == 1,
        "isolated root must map to one unprivileged host UID",
    )
    require(
        all(x["netns"] == core_ns and x["pid"] == 1 for x in core), "core log actor"
    )
    require(
        all(x["netns"] == peer_ns and x["pid"] == topology["peer_pid"] for x in peer),
        "peer log actor",
    )
    require(not any(x["type"] == "failure" for x in core), "native failure row")
    require(
        all(
            before["started_ns"] <= x["wall_ns"] <= outer["finished_ns"]
            for x in core + peer
        ),
        "event outside outer run",
    )
    initial = read_json(evidence / "core-initial.json")
    require(
        {x["ifname"] for x in initial["links"]} == {"lo"}, "core did not begin isolated"
    )
    peer_state = read_json(evidence / "peer-network-before.json")
    require({x["ifname"] for x in peer_state["links"]} == {"lo", "peer0"}, "peer links")
    require(
        not any(x.get("dst") == "default" for x in peer_state["routes"]),
        "peer external default route",
    )
    physical = read_json(evidence / "core-physical.json")
    require(
        {x["ifname"] for x in physical["links"]} == {"lo", "egress0"},
        "physical core links",
    )
    defaults = [x for x in physical["routes"] if x.get("dst") == "default"]
    require(
        len(defaults) == 1
        and defaults[0].get("gateway") == "192.0.2.2"
        and defaults[0].get("dev") == "egress0",
        "core only private gateway",
    )

    configs = [x for x in core if x["type"] == "configuration"]
    require(
        [x["generation"] for x in configs] == [1, 2, 3, 4, 5],
        "configuration generations",
    )
    for item in configs:
        path = evidence / item["path"]
        require(
            path.parent == evidence and digest(path) == item["sha256"],
            "configuration hash",
        )
        c = read_json(path)
        dns = c["dns"]
        tun = c["tun"]
        require(
            dns["enhanced-mode"]
            == ("redir-host" if item["generation"] == 4 else "fake-ip"),
            "configured DNS mode",
        )
        require(
            dns["nameserver"] == ["udp://192.0.2.2:5353"]
            and dns["nameserver-policy"]
            == {"policy.a705.test": "tcp://192.0.2.2:5354"},
            "DNS upstream scope",
        )
        require(
            dns["use-hosts"] is False
            and dns["use-system-hosts"] is False
            and not dns.get("fallback"),
            "DNS host/fallback bypass",
        )
        require(
            tun["enable"] is True
            and tun["auto-route"] is True
            and tun["device"] == "a705tun"
            and tun["route-exclude-address"] == ["192.0.2.0/30"],
            "TUN scope",
        )
        require(
            c["sniffer"]["enable"] is False and c["interface-name"] == "egress0",
            "sniffing or interface scope",
        )
        require(
            c["proxies"]
            == [
                {
                    "name": n,
                    "type": "socks5",
                    "server": "192.0.2.2",
                    "port": p,
                    "udp": False,
                }
                for n, p in [("NODE_A", 1081), ("NODE_B", 1082)]
            ],
            "proxy endpoints",
        )
        require(c["rules"][-1] == "MATCH,REJECT", "unknown target policy")
        require(
            (c["rules"][0] == "DOMAIN,proxy.a705.test,REJECT")
            == (item["generation"] == 2),
            "override rule order",
        )
    starts = [x for x in core if x["type"] == "mihomo_started"]
    stops = [x for x in core if x["type"] == "mihomo_stopped"]
    require(len(starts) == len(stops) == 3, "three Mihomo process lifetimes")
    for start, stop in zip(starts, stops):
        identity = start["identity"]
        require(
            identity["netns"] == core_ns and identity["binary_sha256"] == BINARY_SHA256,
            "Mihomo actor identity",
        )
        require(
            identity["pid"] == stop["child_pid"]
            and stop["exit"] == 0
            and start["mono_ns"] < stop["mono_ns"],
            "Mihomo lifecycle",
        )
        require(
            int(identity["stat"].split(" ", 1)[0]) == identity["pid"],
            "process stat identity",
        )
        require(
            int(identity["stat"].rsplit(")", 1)[1].split()[19]) > 0,
            "process start tick",
        )
    versions = [
        json.loads(x["raw"])
        for x in core
        if x["type"] == "api" and x["path"] == "/version"
    ]
    require(
        len(versions) == 3
        and all(x["version"] == "v1.19.33" and x.get("meta") is True for x in versions),
        "live API version",
    )
    for x in core:
        if x["type"] == "api":
            require(x["status"] in (200, 204), "API unsuccessful")

    pcaps = {}
    streams = {}
    dns_capture = {}
    packet_total = 0
    files = sorted(evidence.glob("*.pcap"))
    require(
        {x.stem for x in files}
        == {
            "peer",
            "core-physical",
            "core-loopback",
            "tun-1",
            "tun-2",
            "tun-3",
            "tun-4",
            "tun-5",
        },
        "required captures absent",
    )
    for path in files:
        parsed = load_pcap(path)
        pcaps[path.stem] = parsed
        streams[path.stem] = tcp_streams(parsed["packets"])
        dns_capture[path.stem] = dns_messages(parsed["packets"])
        packet_total += parsed["total_packets"]
        stderr = evidence / (path.stem + ".capture.stderr")
        raw = stderr.read_text()
        require(
            re.search(r"(?m)^0 packets dropped by kernel\s*$", raw),
            path.stem + ": missing zero capture-drop receipt",
        )
        captured = re.findall(r"(?m)^([1-9][0-9]*) packets captured\s*$", raw)
        require(
            len(captured) == 1 and int(captured[0]) == parsed["total_packets"],
            path.stem + ": capture receipt/file packet count disagreement",
        )
    tun_streams = [
        s for label, group in streams.items() if label.startswith("tun-") for s in group
    ]
    tun_dns = [
        s
        for label, group in dns_capture.items()
        if label.startswith("tun-")
        for s in group
    ]
    peer_streams = streams["peer"]
    peer_dns = dns_capture["peer"]
    loop_dns = dns_capture["core-loopback"]

    dns_rows = [x for x in core if x["type"] == "dns"]
    require(
        [x["id"] for x in dns_rows] == list(dns_plan()),
        "fixed DNS cases missing/duplicate/reordered",
    )
    by_dns = {x["id"]: x for x in dns_rows}
    dns_witnesses = []
    peer_dns_rows = [x for x in peer if x["type"] == "dns_query"]
    for row in dns_rows:
        expected = dns_plan()[row["id"]]
        context = "DNS " + row["id"]
        require(
            all(
                row[k] == expected[k]
                for k in ("domain", "transport", "destination", "phase")
            ),
            context + ": case identity",
        )
        require(
            row["error"] is None and row["start_ns"] < row["end_ns"],
            context + ": query failed",
        )
        qraw = hexbytes(row["query"], context)
        rraw = hexbytes(row["response"], context)
        q = parse_dns(qraw)
        r = parse_dns(rraw)
        require(
            q["domain"] == r["domain"] == expected["domain"]
            and q["id"] == r["id"]
            and q["qtype"] == r["qtype"] == 1
            and q["qclass"] == r["qclass"] == 1
            and not q["response"]
            and r["response"]
            and r["rcode"] == 0,
            context + ": raw DNS pairing",
        )
        require(
            row["answers"] == r["answers"] and len(r["answers"]) == 1,
            context + ": reported DNS answer",
        )
        require(
            (ipaddress.ip_address(r["answers"][0]) in FAKE) == expected["fake"],
            context + ": fake range",
        )
        if expected["answer"] is not None:
            require(r["answers"] == [expected["answer"]], context + ": real answer")
        captured = (
            tun_dns
            if row["destination"][1] == 53
            else peer_dns if row["destination"][1] == 5353 else loop_dns
        )
        for raw, src, dst, sport, dport in [
            (
                row["query"],
                row["local"][0],
                row["destination"][0],
                row["local"][1],
                row["destination"][1],
            ),
            (
                row["response"],
                row["destination"][0],
                row["local"][0],
                row["destination"][1],
                row["local"][1],
            ),
        ]:
            matches = [
                p
                for p in captured
                if p["wire"] == raw
                and p["transport"] == row["transport"]
                and tuple_matches(p, src, dst, sport, dport)
                and in_window(p["timestamp_ns"], row)
            ]
            require(matches, context + ": raw client DNS not captured")
        if row["destination"][1] == 53:
            require(
                not any(
                    p["dst"] == "203.0.113.53"
                    and p["dport"] == 53
                    and p["wire"] == row["query"]
                    for p in peer_dns
                ),
                context + ": original DNS escaped TUN",
            )
        must_upstream = row["id"] in {
            "D01",
            "D02",
            "D05",
            "D06",
            "D07",
            "D16",
            "D17",
            "D18",
            "D19",
            "D21",
            "D22",
            "D23",
            "D24",
        }
        observed = []
        for event in peer_dns_rows:
            pq = parse_dns(hexbytes(event["query_hex"], "peer DNS"))
            if pq["domain"] == row["domain"] and in_window(event["wall_ns"], row):
                observed.append(event)
        if must_upstream:
            require(observed, context + ": independent DNS upstream absent")
            port = 5354 if row["domain"] == "policy.a705.test" else 5353
            transport = (
                "tcp"
                if port == 5354
                else row["transport"] if row["destination"][1] == 5353 else "udp"
            )
            require(
                all(
                    x["listener"] == port and x["transport"] == transport
                    for x in observed
                ),
                context + ": DNS resolver selection",
            )
        if row["id"] == "D20":
            require(not observed, context + ": cached answer caused new upstream query")
        dns_witnesses.append(
            dict(
                id=row["id"],
                answer=r["answers"][0],
                fake=expected["fake"],
                upstream_events=len(observed),
                hijacked=row["destination"][1] == 53,
            )
        )
    require(
        by_dns["D03"]["answers"] == by_dns["D04"]["answers"], "cached Fake-IP identity"
    )
    require(
        by_dns["D19"]["answers"] == by_dns["D20"]["answers"] == ["198.51.100.2"]
        and by_dns["D21"]["answers"] == ["198.51.100.3"],
        "DNS cache invalidation result",
    )
    # Independently bind every upstream DNS record, including any resolver retry,
    # to raw request and response bytes in the peer capture.
    for event in peer_dns_rows:
        for field, src, dst, sport, dport in [
            (
                "query_hex",
                event["peer"][0],
                "192.0.2.2",
                event["peer"][1],
                event["listener"],
            ),
            (
                "response_hex",
                "192.0.2.2",
                event["peer"][0],
                event["listener"],
                event["peer"][1],
            ),
        ]:
            matches = [
                p
                for p in peer_dns
                if p["wire"] == event[field]
                and tuple_matches(p, src, dst, sport, dport)
                and p["transport"] == event["transport"]
            ]
            require(matches, "peer DNS record lacks independent raw capture")

    tcp_rows = [x for x in core if x["type"] == "tcp"]
    plan = tcp_plan()
    routes = [x for x in core if x["type"] == "route_get"]
    require(
        [x["id"] for x in routes] == list(sorted(plan)),
        "fixed route readbacks missing/duplicate",
    )
    by_route = {x["id"]: x for x in routes}
    require(
        [x["id"] for x in tcp_rows] == list(sorted(plan)),
        "fixed TCP cases missing/duplicate/reordered",
    )
    targets = [x for x in peer if x["type"] == "target_request"]
    socks = [x for x in peer if x["type"] == "socks_request"]
    require(len(targets) == 22 and len(socks) == 17, "independent upstream cardinality")
    require(len({x["case"] for x in targets}) == 22, "duplicate target case")
    all_logs = "\n".join(p.read_text() for p in sorted(evidence.glob("mihomo-*.log")))
    tcp_witnesses = []
    used_socks = set()
    for row in tcp_rows:
        expected = plan[row["id"]]
        context = "TCP " + row["id"]
        route = expected["route"]
        require(
            row["phase"] == expected["phase"]
            and row["port"] == 9443
            and row["local"][0] in ("0.0.0.0", "127.0.0.1", "192.0.2.1", "198.18.0.1")
            and 1 <= row["local"][1] <= 65535
            and row["start_ns"] < row["end_ns"],
            context + ": socket identity/window",
        )
        route_row = by_route[row["id"]]
        require(
            route_row["address"] == row["address"]
            and len(route_row["result"]) == 1
            and route_row["wall_ns"] <= row["end_ns"],
            context + ": route readback identity",
        )
        routed = route_row["result"][0]
        physical_case = (
            row["phase"] in ("baseline", "tun_removed", "final_physical")
            or route == "BOUND_SOURCE_BYPASS"
        )
        require(
            routed["dev"] == ("egress0" if physical_case else "a705tun"),
            context + ": actual route device",
        )
        require(
            route_row.get("bound_source")
            == ("192.0.2.1" if route == "BOUND_SOURCE_BYPASS" else None),
            context + ": explicit source binding",
        )
        if physical_case:
            require(
                row["local"][0] in ("0.0.0.0", "192.0.2.1"),
                context + ": physical socket source",
            )
        else:
            require(
                row["local"][0] in ("0.0.0.0", "198.18.0.1"),
                context + ": TUN socket source",
            )
        request = hexbytes(row["request"], context)
        response = hexbytes(row["response"], context)
        require(
            json.loads(request) == {"nonce": nonce, "case": row["id"]}
            and request.endswith(b"\n"),
            context + ": exact request",
        )
        if expected["dns"]:
            d = by_dns[expected["dns"]]
            require(
                row["address"] == d["answers"][0] and row["domain"] == d["domain"],
                context + ": DNS-to-socket mapping",
            )
        else:
            require(
                row["address"] == expected["target"] and row["domain"] is None,
                context + ": baseline destination",
            )
        observed = [x for x in targets if x["case"] == row["id"]]
        allowed = route in SOURCES
        if allowed:
            require(
                row["error"] is None and response and len(observed) == 1,
                context + ": independent ACK absent",
            )
            event = observed[0]
            answer = json.loads(response)
            require(
                answer
                == {
                    "nonce": nonce,
                    "case": row["id"],
                    "target": expected["target"],
                    "source": SOURCES[route],
                    "peer_pid": topology["peer_pid"],
                },
                context + ": response identity",
            )
            require(
                event["nonce"] == nonce
                and event["request"] == json.loads(request)
                and event["response"] == answer
                and event["request_hex"] == row["request"]
                and event["response_hex"] == row["response"],
                context + ": peer exact request/reply",
            )
            require(
                event["local"] == [expected["target"], 9443]
                and event["peer"][0] == SOURCES[route]
                and in_window(event["wall_ns"], row),
                context + ": final target tuple/window",
            )
            matching_stream(
                peer_streams,
                event["peer"][0],
                event["local"][0],
                event["peer"][1],
                9443,
                request,
                row,
                context + " target request",
                exact=True,
            )
            matching_stream(
                peer_streams,
                event["local"][0],
                event["peer"][0],
                9443,
                event["peer"][1],
                response,
                row,
                context + " target ACK",
                exact=True,
            )
            connection = row["connection"]
            if row["phase"] not in ("baseline", "tun_removed", "final_physical"):
                require(
                    isinstance(connection, dict)
                    and connection["metadata"]["host"] == row["domain"]
                    and int(connection["metadata"]["sourcePort"]) == row["local"][1]
                    and int(connection["metadata"]["destinationPort"]) == 9443,
                    context + ": live API association",
                )
                require(route in connection["chains"], context + ": selected chain")
                require(
                    connection["rule"] == "Domain"
                    and connection["rulePayload"] == row["domain"],
                    context + ": matched domain rule",
                )
                require(
                    connection["metadata"]["sourceIP"] == row["local"][0]
                    and connection["metadata"]["type"] == "Tun",
                    context + ": inbound actor/transport",
                )
                snapshots = [
                    json.loads(x["raw"])
                    for x in core
                    if x["type"] == "api"
                    and x["path"] == "/connections"
                    and in_window(x["wall_ns"], row)
                ]
                require(
                    sum(connection in x["connections"] for x in snapshots) == 1,
                    context + ": connection detached from raw API response",
                )
                matching_stream(
                    tun_streams,
                    row["local"][0],
                    row["address"],
                    row["local"][1],
                    9443,
                    request,
                    row,
                    context + " original TUN request",
                    exact=True,
                )
                matching_stream(
                    tun_streams,
                    row["address"],
                    row["local"][0],
                    9443,
                    row["local"][1],
                    response,
                    row,
                    context + " original TUN ACK",
                    exact=True,
                )
            else:
                require(
                    connection is None,
                    context + ": unexpected API flow for stopped TUN",
                )
            if route.startswith("NODE_"):
                matching = [
                    (index, x)
                    for index, x in enumerate(socks)
                    if x["node"] == route
                    and x["upstream_local"] == event["peer"]
                    and x["upstream_peer"] == event["local"]
                    and in_window(x["wall_ns"], row)
                ]
                require(len(matching) == 1, context + ": SOCKS-to-final tuple")
                index, node = matching[0]
                require(index not in used_socks, context + ": reused SOCKS witness")
                used_socks.add(index)
                require(
                    node["host"] == row["domain"]
                    and node["atyp"] == 3
                    and node["port"] == 9443
                    and node["target"] == expected["target"]
                    and node["source"] == SOURCES[route],
                    context + ": recovered SOCKS domain",
                )
                port = 1081 if route == "NODE_A" else 1082
                require(
                    node["local"] == ["192.0.2.2", port]
                    and node["peer"][0] == "192.0.2.1",
                    context + ": node listener tuple",
                )
                inbound = matching_stream(
                    peer_streams,
                    node["peer"][0],
                    node["local"][0],
                    node["peer"][1],
                    port,
                    request,
                    row,
                    context + " proxy request",
                )
                connect = hexbytes(node["request_hex"], context + " SOCKS CONNECT")
                domain = row["domain"].encode("ascii")
                require(
                    connect
                    == b"\x05\x01\x00\x03"
                    + bytes([len(domain)])
                    + domain
                    + struct.pack("!H", 9443)
                    and connect in bytes.fromhex(inbound["payload"]),
                    context + ": raw SOCKS CONNECT",
                )
                matching_stream(
                    peer_streams,
                    node["local"][0],
                    node["peer"][0],
                    port,
                    node["peer"][1],
                    response,
                    row,
                    context + " proxy ACK",
                )
        else:
            require(
                not response and not observed and row["connection"] is None,
                context + ": unexpected final delivery",
            )
            require(
                not any(
                    request in bytes.fromhex(s["payload"])
                    for s in peer_streams
                    if s["dport"] == 9443
                ),
                context + ": denied payload reached target capture",
            )
            if route == "REJECT":
                lines = [
                    line
                    for line in all_logs.splitlines()
                    if f":{row['local'][1]}" in line and row["domain"] in line
                ]
                require(
                    any("REJECT" in line for line in lines),
                    context + ": original rule rejection log absent",
                )
            elif route == "NODE_FAILED":
                require(
                    row["peer_before"]["nodes"]["NODE_A"] is False
                    and row["peer_after"]["nodes"]["NODE_A"] is False,
                    context + ": failure injection state",
                )
                require(
                    any(
                        x["protocol"] == 6
                        and x["dst"] == "192.0.2.2"
                        and x["dport"] == 1081
                        and in_window(x["timestamp_ns"], row)
                        for x in pcaps["peer"]["packets"]
                    ),
                    context + ": failed node attempt absent",
                )
            elif route == "MAPPING_MISSING":
                require(
                    any(
                        "fake" in line.lower()
                        and (row["address"] in line or f":{row['local'][1]}" in line)
                        for line in all_logs.splitlines()
                    ),
                    context + ": missing mapping diagnostic absent",
                )
            elif route in ("NO_TUN", "BOUND_SOURCE_BYPASS"):
                require(
                    any(
                        x["protocol"] == 6
                        and x["dst"] == row["address"]
                        and x["dport"] == 9443
                        and x["sport"] == row["local"][1]
                        and in_window(x["timestamp_ns"], row)
                        for x in pcaps["core-physical"]["packets"]
                    ),
                    context + ": withdrawn TUN path not observed",
                )
        tcp_witnesses.append(
            dict(
                id=row["id"],
                route=route,
                ack=allowed,
                destination=row["address"],
                source_port=row["local"][1],
                domain=row["domain"],
            )
        )
    require(len(used_socks) == 17, "unmatched independent proxy flow")
    # Positive controls surround fault injection and mapping restoration; these
    # are independent fresh case/nonce requests, never cached health flags.
    require(
        plan["T16"]["route"] == "NODE_B"
        and plan["T17"]["route"] == "NODE_A"
        and plan["T19"]["route"] == "NODE_A"
        and plan["T29"]["route"] == "NODE_A",
        "recovery controls",
    )

    result = [x for x in core if x["type"] == "result"]
    require(
        len(result) == 1
        and result[0]["tcp"] == 31
        and result[0]["dns"] == 25
        and result[0]["production"] is False,
        "result consistency",
    )
    cleanup = [x for x in core if x["type"] == "cleanup"]
    require(
        len(cleanup) == 1
        and cleanup[0]["errors"] == []
        and cleanup[0]["final_interfaces"] == ["lo"],
        "cleanup receipt",
    )
    final = read_json(evidence / "core-final.json")
    require(
        final["netns"] == core_ns and {x["ifname"] for x in final["links"]} == {"lo"},
        "final interface absence",
    )
    require(
        not any(
            x.get("table") == 2705 or x.get("dev") == "a705tun" for x in final["routes"]
        ),
        "final TUN route absence",
    )
    require(
        not any(9705 <= x.get("priority", 0) <= 9800 for x in final["rules"]),
        "final TUN policy rule absence",
    )
    stopped = read_json(evidence / "peer-stopped.json")
    require(
        stopped["netns"] == peer_ns
        and stopped["pid"] == topology["peer_pid"]
        and stopped["listeners_closed"] is True
        and stopped["datagrams_closing"] is True
        and stopped["nodes"] == {"NODE_A": False, "NODE_B": False},
        "peer services closed",
    )
    require(
        any(x["type"] == "peer_stopped" and x["exit"] == 0 for x in core),
        "peer process exit",
    )
    for path in evidence.glob("core-stopped-*.json"):
        state = read_json(path)
        require(
            {x["ifname"] for x in state["links"]} == {"lo", "egress0"},
            "stopped TUN interface remains",
        )
        require(
            not any(
                x.get("dev") == "a705tun" or x.get("table") == 2705
                for x in state["routes"]
            ),
            "stopped TUN routes remain",
        )
        require(
            not any(9705 <= x.get("priority", 0) <= 9800 for x in state["rules"]),
            "stopped TUN policy rules remain",
        )
    return {
        "schema": "CNG_A705_INDEPENDENT_REPLAY_V1",
        "verified": True,
        "nonce": nonce,
        "scope": "isolated Linux network namespaces, real Mihomo 1.19.33, synthetic DNS/SOCKS/target services",
        "windows_wfp_verified": False,
        "production_authorized": False,
        "real_application_compatibility_verified": False,
        "namespaces": {"host": host_ns, "core": core_ns, "peer": peer_ns},
        "isolation": {
            "host_namespaces": host_namespaces,
            "core_namespaces": core_namespaces,
            "uid_map": uid_map,
        },
        "source_hashes": before["sources"],
        "counts": {
            "tcp": 31,
            "tcp_ack": 22,
            "tcp_reject": 5,
            "node_failure": 1,
            "missing_mapping": 1,
            "tun_removed_failure": 1,
            "bound_source_bypass": 1,
            "dns": 25,
            "socks_final_pairs": 17,
            "final_target_acks": 22,
            "pcap_files": len(files),
            "pcap_packets": packet_total,
            "independent_dns_events": len(peer_dns_rows),
        },
        "route_counts": dict(Counter(x["route"] for x in tcp_witnesses)),
        "dns": dns_witnesses,
        "tcp": tcp_witnesses,
        "hashes": {
            p.name: digest(p)
            for p in sorted(evidence.iterdir())
            if p.is_file() and p.suffix in (".jsonl", ".pcap")
        },
        "host_network_unchanged": True,
        "host_dns_files_unchanged": True,
        "cleanup_verified": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(review(args.evidence), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

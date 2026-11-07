"""Read-only independent replay of the fixed A7-05 fake-prefix experiment.

No network access or process execution. Results apply only to the reviewed
Linux namespace fixture, not Windows WFP or application-identity protection.
"""

from __future__ import annotations

import argparse
from collections import Counter
import importlib.util
import ipaddress
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
PIN = "19cbe7ba1523a92ed2d0a30716ea093de57db05b7844db23de2b9c21fd7a1afa"
BASE_PINS = {
    "base_run_lab.py": "b7150a09565c58ad314faa01d300f0a4a81dfa73855398665a4e8f73ddd5f61f",
    "peer.py": "dcd1d60607014da6b55f989f8012d85504a931f16e5dfe7215896c480c3a29e8",
}


def base_directory():
    path = HERE.parent / "a705_fakeip"
    if not path.exists():
        path = (
            HERE.parent
            / "claude-network-guard/claude-network-guard-v3.1.4/wfp_lab/a705_fakeip"
        )
    return path.resolve()


def load_support(path):
    sys.path.insert(0, str(path))
    spec = importlib.util.spec_from_file_location(
        "a705_replay_helpers", path / "review_run.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class EvidenceError(ValueError):
    pass


def require(value, message):
    if not value:
        raise EvidenceError(message)


def tcp_plan():
    routes = {
        "NODE_A": [3, 4, 5, 14, 20],
        "NODE_B": [6],
        "DIRECT": [7, 10],
        "PHYSICAL_DIRECT": [1, 11, 17, 21],
        "REJECT": [8, 9, 13],
        "BYPASS": [2, 12, 18, 19],
        "PROHIBIT": [15, 16],
    }
    plan = {}
    for route, numbers in routes.items():
        for n in numbers:
            phase = (
                "baseline"
                if n == 1
                else (
                    "original"
                    if n <= 3
                    else (
                        "guard_active"
                        if n <= 11
                        else (
                            "guard_removed"
                            if n <= 13
                            else (
                                "guard_reinstalled"
                                if n == 14
                                else (
                                    "tun_stopped_guard_retained"
                                    if n <= 17
                                    else (
                                        "guard_removed_no_tun"
                                        if n == 18
                                        else (
                                            "recovered" if n <= 20 else "final_physical"
                                        )
                                    )
                                )
                            )
                        )
                    )
                )
            )
            domain = (
                None
                if route == "PHYSICAL_DIRECT"
                else (
                    "reject.a705.test"
                    if n == 9
                    else "direct.a705.test" if n == 10 else "proxy.a705.test"
                )
            )
            dns = (
                None
                if domain is None
                else (
                    "BD02"
                    if n == 9
                    else "BD03" if n == 10 else "BD04" if n >= 19 else "BD01"
                )
            )
            plan[f"B{n:02d}"] = {
                "route": route,
                "phase": phase,
                "domain": domain,
                "dns": dns,
                "guard": 4 <= n <= 11 or 14 <= n <= 17,
                "bound": n not in (3, 5, 13, 16, 20),
                "generation": 0 if n == 1 else 1 if n <= 18 else 2,
                "selector": (
                    None
                    if n == 1
                    else (
                        "NODE_A"
                        if n <= 5 or n >= 14
                        else "NODE_B" if n == 6 else "DIRECT" if n == 7 else "REJECT"
                    )
                ),
            }
    return dict(sorted(plan.items()))


def check_guard(rules, present, context):
    owned = [x for x in rules if x.get("priority") in (9702, 9703)]
    if not present:
        require(not owned, context + ": guard remains")
        return
    require(
        owned
        == [
            {
                "priority": 9702,
                "src": "all",
                "dst": "198.18.0.0",
                "dstlen": 15,
                "table": "2705",
            },
            {
                "priority": 9703,
                "src": "all",
                "dst": "198.18.0.0",
                "dstlen": 15,
                "action": "prohibit",
            },
        ],
        context + ": exact lookup/prohibit prefix and order",
    )
    priorities = [x["priority"] for x in rules]
    require(priorities == sorted(priorities), context + ": RPDB ordering")
    local = [x for x in rules if x.get("priority") == 0]
    require(
        local == [{"priority": 0, "src": "all", "table": "local"}],
        context + ": local-table precedence",
    )


def has_client_syn(packets, row, helper):
    return any(
        p["protocol"] == 6
        and p["dst"] == row["address"]
        and p["dport"] == 9443
        and p["sport"] == row["local"][1]
        and p["tcp_flags"] & 2
        and helper.in_window(p["timestamp_ns"], row)
        for p in packets
    )


def review(evidence, base_fixture=None):
    h = load_support(Path(base_fixture or base_directory()).resolve())
    evidence = Path(evidence).resolve()
    before = h.read_json(evidence / "outer-before.json")
    outer = h.read_json(evidence / "outer-after.json")
    require(
        before["schema"] == outer["schema"] == "CNG_A705_BOUND_OUTER_V1", "outer schema"
    )
    nonce = before["nonce"]
    require(
        re.fullmatch("[0-9a-f]{32}", nonce) and nonce == outer["nonce"], "run nonce"
    )
    require(outer["exit"] == 0 and not outer.get("timeout"), "native run failed")
    require(
        before["network_before"] == outer["network_before"] == outer["network_after"],
        "host network changed",
    )
    require(
        set(before["network_before"])
        == {"addresses", "routes4", "routes6", "rules4", "rules6"},
        "both-family host readbacks",
    )
    require(
        before["files_before"] == outer["files_before"] == outer["files_after"],
        "host DNS files changed",
    )
    require(
        before["sources_before"] == outer["sources_before"] == outer["sources_after"],
        "source bytes changed",
    )
    for claim in (
        "host_network_unchanged",
        "host_files_unchanged",
        "sources_unchanged",
    ):
        require(outer[claim] is True, "outer consistency " + claim)
    sources = before["sources_before"]
    require(
        set(sources) == {"launch.py", "run_bound.py", "base_run_lab.py", "peer.py"},
        "source set",
    )
    require(
        all(re.fullmatch("[0-9a-f]{64}", v) for v in sources.values()),
        "source hash format",
    )
    require(all(sources[k] == v for k, v in BASE_PINS.items()), "fixed base identities")
    require(before["binary_sha256"] == outer["binary_sha256"] == PIN, "binary pin")
    core = h.read_lines(evidence / "core-events.jsonl")
    peer = h.read_lines(evidence / "peer-events.jsonl")
    require(not any(x["type"] == "failure" for x in core), "failure event")
    setups = [x for x in core if x["type"] == "setup"]
    require(len(setups) == 1, "one setup")
    setup = setups[0]
    host_ns = before["host_namespaces"]
    core_ns = setup["namespaces"]
    require(
        host_ns == outer["host_namespaces"]
        and set(host_ns) == set(core_ns) == {"net", "user", "mnt", "pid"},
        "namespace fields",
    )
    require(
        all(
            re.fullmatch(k + r":\[[0-9]+\]", v) and v != core_ns[k]
            for k, v in host_ns.items()
        ),
        "four fresh namespaces",
    )
    require(
        all(re.fullmatch(k + r":\[[0-9]+\]", v) for k, v in core_ns.items()),
        "core namespace syntax",
    )
    uidmap = [list(map(int, x.split())) for x in setup["uid_map"].splitlines()]
    require(
        len(uidmap) == 1
        and len(uidmap[0]) == 3
        and uidmap[0][0] == 0
        and uidmap[0][1] > 0
        and uidmap[0][2] == 1,
        "unprivileged one-UID mapping",
    )
    topology = h.read_json(evidence / "network-ready.json")
    require(
        topology["core_netns"] == core_ns["net"]
        and topology["host_netns"] == host_ns["net"]
        and len({topology[k] for k in ("core_netns", "host_netns", "peer_netns")}) == 3,
        "three network namespaces",
    )
    require(
        all(x["netns"] == core_ns["net"] and x["pid"] == 1 for x in core), "core actor"
    )
    require(
        all(
            x["netns"] == topology["peer_netns"] and x["pid"] == topology["peer_pid"]
            for x in peer
        ),
        "peer actor",
    )
    require(
        all(
            before["started_ns"] <= x["wall_ns"] <= outer["finished_ns"]
            for x in core + peer
        ),
        "event outer window",
    )
    initial = h.read_json(evidence / "core-initial.json")
    final = h.read_json(evidence / "core-final.json")
    require({x["ifname"] for x in initial["links"]} == {"lo"}, "fresh core interface")
    require(
        {x["ifname"] for x in final["links"]} == {"lo"}
        and final["netns"] == core_ns["net"],
        "final interface cleanup",
    )
    require(
        initial["rules"] == final["rules"] and initial["routes"] == final["routes"],
        "final RPDB/routes differ from initial",
    )
    check_guard(final["rules"], False, "final RPDB")
    peer_network = h.read_json(evidence / "peer-network-before.json")
    require(
        {x["ifname"] for x in peer_network["links"]} == {"lo", "peer0"}
        and not any(x.get("dst") == "default" for x in peer_network["routes"]),
        "closed peer topology",
    )
    physical = h.read_json(evidence / "core-physical.json")
    defaults = [x for x in physical["routes"] if x.get("dst") == "default"]
    require(
        len(defaults) == 1
        and defaults[0].get("gateway") == "192.0.2.2"
        and defaults[0].get("dev") == "egress0",
        "core closed default gateway",
    )

    changes = [x for x in core if x["type"] == "guard_change"]
    require(
        [(x["enabled"], x["phase"]) for x in changes]
        == [
            (True, "guard_active"),
            (False, "guard_removed"),
            (True, "guard_reinstalled"),
            (False, "guard_removed_no_tun"),
        ],
        "guard intervention order",
    )
    for change in changes:
        check_guard(change["rules"], change["enabled"], "guard event")
        state = h.read_json(
            evidence
            / (
                "guard-"
                + ("on" if change["enabled"] else "off")
                + "-"
                + change["phase"]
                + ".json"
            )
        )
        require(
            state["netns"] == core_ns["net"] and state["rules"] == change["rules"],
            "separate guard rule readback",
        )
    retained = h.read_json(evidence / "guard-retained-no-tun.json")
    check_guard(retained["rules"], True, "guard retained")
    require(
        {x["ifname"] for x in retained["links"]} == {"lo", "egress0"}
        and not any(
            str(x.get("table")) == "2705" or x.get("dev") == "a705tun"
            for x in retained["routes"]
        ),
        "retained guard without TUN or routes",
    )

    configs = [x for x in core if x["type"] == "configuration"]
    require([x["generation"] for x in configs] == [1, 2], "two configurations")
    for generation in (1, 2):
        active = h.read_json(evidence / f"core-active-{generation}.json")
        check_guard(active["rules"], False, "initial Mihomo rule snapshot")
    for item in configs:
        path = evidence / item["path"]
        require(
            path.parent == evidence and h.digest(path) == item["sha256"],
            "configuration hash",
        )
        config = h.read_json(path)
        tun = config["tun"]
        require(
            tun["enable"] is True
            and tun["auto-route"] is True
            and tun["auto-redirect"] is False
            and tun["device"] == "a705tun"
            and tun["iproute2-table-index"] == 2705
            and tun["iproute2-rule-index"] == 9705
            and tun["route-exclude-address"] == ["192.0.2.0/30"],
            "fixed TUN configuration",
        )
        require(
            config["dns"]["enhanced-mode"] == "fake-ip"
            and config["dns"]["nameserver"] == ["udp://192.0.2.2:5353"]
            and config["sniffer"]["enable"] is False
            and config["interface-name"] == "egress0",
            "fixed DNS/interface configuration",
        )
        require(
            config["proxies"]
            == [
                {
                    "name": name,
                    "type": "socks5",
                    "server": "192.0.2.2",
                    "port": port,
                    "udp": False,
                }
                for name, port in [("NODE_A", 1081), ("NODE_B", 1082)]
            ],
            "closed proxy endpoints",
        )
        require(
            config["rules"][0:2]
            == ["DOMAIN,direct.a705.test,DIRECT", "DOMAIN,reject.a705.test,REJECT"]
            and "DOMAIN,proxy.a705.test,SELECT" in config["rules"]
            and config["rules"][-1] == "MATCH,REJECT",
            "domain rule semantics",
        )
    starts = [x for x in core if x["type"] == "mihomo_started"]
    stops = [x for x in core if x["type"] == "mihomo_stopped"]
    require(len(starts) == len(stops) == 2, "two Mihomo lifetimes")
    for start, stop in zip(starts, stops):
        identity = start["identity"]
        require(
            identity["netns"] == core_ns["net"]
            and identity["binary_sha256"] == PIN
            and identity["pid"] == stop["child_pid"]
            and stop["exit"] == 0
            and start["mono_ns"] < stop["mono_ns"],
            "Mihomo identity and exit",
        )
    versions = [
        json.loads(x["raw"])
        for x in core
        if x["type"] == "api" and x["path"] == "/version"
    ]
    require(
        len(versions) == 2
        and all(x["version"] == "v1.19.33" and x.get("meta") is True for x in versions),
        "runtime version readbacks",
    )
    require(
        all(x["status"] in (200, 204) for x in core if x["type"] == "api"), "API status"
    )

    captures, streams, dns_packets = {}, {}, {}
    files = sorted(evidence.glob("*.pcap"))
    require(
        {p.stem for p in files}
        == {"peer", "core-physical", "core-loopback", "tun-1", "tun-2"},
        "fixed five captures",
    )
    for path in files:
        capture = h.load_pcap(path)
        captures[path.stem] = capture
        streams[path.stem] = h.tcp_streams(capture["packets"])
        dns_packets[path.stem] = h.dns_messages(capture["packets"])
        receipt = (evidence / (path.stem + ".capture.stderr")).read_text()
        count = re.findall(r"(?m)^([1-9][0-9]*) packets captured\s*$", receipt)
        require(
            len(count) == 1
            and int(count[0]) == capture["total_packets"]
            and re.search(r"(?m)^0 packets dropped by kernel\s*$", receipt),
            path.stem + ": complete capture receipt",
        )
    capture_stops = [x for x in core if x["type"] == "capture_stopped"]
    require(
        len(capture_stops) == 5
        and {x["label"] for x in capture_stops} == set(captures)
        and all(x["exit"] == 0 for x in capture_stops),
        "capture normal exits",
    )
    tun_streams = streams["tun-1"] + streams["tun-2"]
    peer_streams = streams["peer"]
    dns_rows = [x for x in core if x["type"] == "dns"]
    require(
        [x["id"] for x in dns_rows] == ["BD01", "BD02", "BD03", "BD04"],
        "fixed four DNS cases",
    )
    by_dns = {x["id"]: x for x in dns_rows}
    for row, name in zip(dns_rows, ["proxy", "reject", "direct", "proxy"]):
        domain = name + ".a705.test"
        require(
            row["domain"] == domain
            and row["transport"] == "udp"
            and row["destination"] == ["127.0.0.1", 1053]
            and row["error"] is None,
            "DNS client identity",
        )
        q, r = h.parse_dns(h.hexbytes(row["query"], "DNS query")), h.parse_dns(
            h.hexbytes(row["response"], "DNS reply")
        )
        require(
            q["domain"] == r["domain"] == domain
            and q["id"] == r["id"]
            and not q["response"]
            and r["response"]
            and r["rcode"] == 0
            and q["qtype"] == r["qtype"] == 1
            and row["answers"] == r["answers"]
            and len(r["answers"]) == 1
            and ipaddress.ip_address(r["answers"][0]) in h.FAKE
            and ipaddress.ip_address(r["answers"][0])
            not in ipaddress.ip_network("198.18.0.0/30"),
            "raw fake allocation",
        )
        for raw, src, dst, sport, dport in [
            (row["query"], row["local"][0], "127.0.0.1", row["local"][1], 1053),
            (row["response"], "127.0.0.1", row["local"][0], 1053, row["local"][1]),
        ]:
            require(
                any(
                    p["wire"] == raw
                    and p["transport"] == "udp"
                    and h.tuple_matches(p, src, dst, sport, dport)
                    and h.in_window(p["timestamp_ns"], row)
                    for p in dns_packets["core-loopback"]
                ),
                "raw client DNS capture",
            )
    upstream_dns = [x for x in peer if x["type"] == "dns_query"]
    for event in upstream_dns:
        require(
            event["listener"] == 5353 and event["transport"] == "udp",
            "upstream DNS scope",
        )
        for field, src, dst, sport, dport in [
            ("query_hex", event["peer"][0], "192.0.2.2", event["peer"][1], 5353),
            ("response_hex", "192.0.2.2", event["peer"][0], 5353, event["peer"][1]),
        ]:
            require(
                any(
                    p["wire"] == event[field]
                    and h.tuple_matches(p, src, dst, sport, dport)
                    for p in dns_packets["peer"]
                ),
                "upstream DNS raw capture",
            )

    plan = tcp_plan()
    tcp = [x for x in core if x["type"] == "tcp"]
    routes = [x for x in core if x["type"] == "route_get"]
    require(
        [x["id"] for x in tcp] == list(plan) == [x["id"] for x in routes],
        "fixed ordered 21 TCP/route cases",
    )
    by_route = {x["id"]: x for x in routes}
    targets = [x for x in peer if x["type"] == "target_request"]
    socks = [x for x in peer if x["type"] == "socks_request"]
    accepted = {
        ident
        for ident, case in plan.items()
        if case["route"] in {"NODE_A", "NODE_B", "DIRECT", "PHYSICAL_DIRECT"}
    }
    require(
        len(targets) == 12
        and {x["case"] for x in targets} == accepted
        and len({x["case"] for x in targets}) == 12,
        "global final target set / no late failed delivery",
    )
    require(len(socks) == 6, "six independent SOCKS flows")
    logs = "\n".join(p.read_text() for p in sorted(evidence.glob("mihomo-*.log")))
    used_socks = set()
    witnesses = []
    for row in tcp:
        ident = row["id"]
        case = plan[ident]
        route = case["route"]
        context = ident + " " + route
        require(
            row["phase"] == case["phase"]
            and row["guard"] is case["guard"]
            and row["generation"] == case["generation"]
            and row["bound_source"] == ("192.0.2.1" if case["bound"] else None)
            and row["domain"] == case["domain"]
            and row["port"] == 9443
            and row["start_ns"] < row["end_ns"],
            context + ": case identity",
        )
        changes_before = [x for x in changes if x["wall_ns"] < row["start_ns"]]
        require(
            (changes_before[-1]["enabled"] if changes_before else False)
            is case["guard"],
            context + ": guard event time",
        )
        selector_calls = [
            x
            for x in core
            if x["type"] == "api"
            and x["method"] == "PUT"
            and x["path"] == "/proxies/SELECT"
            and x["wall_ns"] < row["start_ns"]
        ]
        require(
            (selector_calls[-1]["body"]["name"] if selector_calls else None)
            == case["selector"],
            context + ": live selection state",
        )
        if case["dns"]:
            require(
                row["address"] == by_dns[case["dns"]]["answers"][0],
                context + ": DNS mapping",
            )
        else:
            require(row["address"] == "198.51.100.2", context + ": real target")
        source = row["local"][0]
        require(
            source in (("192.0.2.1",) if case["bound"] else ("0.0.0.0", "198.18.0.1"))
            and 0 < row["local"][1] <= 65535,
            context + ": source tuple",
        )
        rr = by_route[ident]
        require(
            rr["address"] == row["address"]
            and rr["bound_source"] == row["bound_source"]
            and rr["wall_ns"] <= row["start_ns"],
            context + ": route actor/window",
        )
        if route == "PROHIBIT":
            require(
                rr["code"] != 0 and rr["result"] is None and row["errno"] == 13,
                context + ": prohibit code",
            )
        else:
            device = "egress0" if route in {"BYPASS", "PHYSICAL_DIRECT"} else "a705tun"
            require(
                rr["code"] == 0
                and len(rr["result"]) == 1
                and rr["result"][0]["dev"] == device,
                context + ": actual selected device",
            )
        request = h.hexbytes(row["request"], context)
        response = h.hexbytes(row["response"], context)
        require(
            json.loads(request) == {"nonce": nonce, "case": ident}
            and request.endswith(b"\n"),
            context + ": request bytes",
        )
        observed = [x for x in targets if x["case"] == ident]
        if ident in accepted:
            target = observed[0]
            expected_source = {
                "NODE_A": "198.51.100.10",
                "NODE_B": "198.51.100.11",
                "DIRECT": "192.0.2.1",
                "PHYSICAL_DIRECT": "192.0.2.1",
            }[route]
            answer = {
                "nonce": nonce,
                "case": ident,
                "target": "198.51.100.2",
                "source": expected_source,
                "peer_pid": topology["peer_pid"],
            }
            require(
                row["error"] is None
                and row["errno"] is None
                and response
                and json.loads(response) == answer,
                context + ": exact client ACK",
            )
            require(
                target["request"] == json.loads(request)
                and target["response"] == answer
                and target["request_hex"] == row["request"]
                and target["response_hex"] == row["response"]
                and target["nonce"] == nonce
                and target["local"] == ["198.51.100.2", 9443]
                and target["peer"][0] == expected_source
                # A service can write its event after its ACK has already been
                # read. Packet payloads still use the narrower socket window;
                # the log must exist before this completed observation is logged.
                and row["start_ns"] <= target["wall_ns"] <= row["wall_ns"]
                and row["peer_after"]["counts"].get("target_request", 0)
                == row["peer_before"]["counts"].get("target_request", 0) + 1,
                context + ": independent target identity",
            )
            for src, dst, sport, dport, payload in [
                (target["peer"][0], "198.51.100.2", target["peer"][1], 9443, request),
                ("198.51.100.2", target["peer"][0], 9443, target["peer"][1], response),
            ]:
                h.matching_stream(
                    peer_streams,
                    src,
                    dst,
                    sport,
                    dport,
                    payload,
                    row,
                    context + " final capture",
                    exact=True,
                )
            connection = row["connection"]
            if route == "PHYSICAL_DIRECT":
                require(
                    connection is None and target["peer"] == row["local"],
                    context + ": physical bypass tuple",
                )
                h.matching_stream(
                    streams["core-physical"],
                    source,
                    row["address"],
                    row["local"][1],
                    9443,
                    request,
                    row,
                    context + " physical capture",
                    exact=True,
                )
                require(
                    not any(
                        request in bytes.fromhex(s["payload"]) for s in tun_streams
                    ),
                    context + ": physical control appeared on TUN",
                )
            else:
                require(
                    isinstance(connection, dict)
                    and connection["metadata"]["sourceIP"] == source
                    and int(connection["metadata"]["sourcePort"]) == row["local"][1]
                    and int(connection["metadata"]["destinationPort"]) == 9443
                    and connection["metadata"]["host"] == row["domain"]
                    and connection["metadata"]["type"] == "Tun"
                    and route in connection["chains"]
                    and connection["rule"] == "Domain"
                    and connection["rulePayload"] == row["domain"],
                    context + ": live API association",
                )
                api = [
                    json.loads(x["raw"])
                    for x in core
                    if x["type"] == "api"
                    and x["path"] == "/connections"
                    and h.in_window(x["wall_ns"], row)
                ]
                require(
                    sum(connection in (x["connections"] or []) for x in api) == 1,
                    context + ": raw API body",
                )
                h.matching_stream(
                    tun_streams,
                    source,
                    row["address"],
                    row["local"][1],
                    9443,
                    request,
                    row,
                    context + " TUN request",
                    exact=True,
                )
                h.matching_stream(
                    tun_streams,
                    row["address"],
                    source,
                    9443,
                    row["local"][1],
                    response,
                    row,
                    context + " TUN reply",
                    exact=True,
                )
            if route.startswith("NODE_"):
                candidates = [
                    (i, s)
                    for i, s in enumerate(socks)
                    if s["node"] == route
                    and s["upstream_local"] == target["peer"]
                    and s["upstream_peer"] == target["local"]
                    and h.in_window(s["wall_ns"], row)
                ]
                require(
                    len(candidates) == 1 and candidates[0][0] not in used_socks,
                    context + ": unique SOCKS/final association",
                )
                index, node = candidates[0]
                used_socks.add(index)
                port = 1081 if route == "NODE_A" else 1082
                domain = row["domain"].encode()
                connect = (
                    b"\x05\x01\x00\x03"
                    + bytes([len(domain)])
                    + domain
                    + struct.pack("!H", 9443)
                )
                require(
                    node["atyp"] == 3
                    and node["host"] == row["domain"]
                    and node["port"] == 9443
                    and node["request_hex"] == connect.hex()
                    and node["target"] == "198.51.100.2"
                    and node["source"] == expected_source
                    and node["local"] == ["192.0.2.2", port]
                    and node["peer"][0] == "192.0.2.1",
                    context + ": raw SOCKS domain",
                )
                stream = h.matching_stream(
                    peer_streams,
                    node["peer"][0],
                    "192.0.2.2",
                    node["peer"][1],
                    port,
                    request,
                    row,
                    context + " SOCKS request",
                )
                require(
                    connect in bytes.fromhex(stream["payload"]),
                    context + ": captured SOCKS CONNECT",
                )
                h.matching_stream(
                    peer_streams,
                    "192.0.2.2",
                    node["peer"][0],
                    port,
                    node["peer"][1],
                    response,
                    row,
                    context + " SOCKS ACK",
                )
        else:
            require(
                not response and not observed and row["connection"] is None,
                context + ": failed case delivered",
            )
            require(
                not any(
                    request in bytes.fromhex(s["payload"])
                    for s in peer_streams
                    if s["dport"] == 9443
                ),
                context + ": failed payload in final capture",
            )
            if route == "REJECT":
                require(
                    any(
                        "REJECT" in line
                        and f":{row['local'][1]}" in line
                        and row["domain"] in line
                        for line in logs.splitlines()
                    ),
                    context + ": raw REJECT log",
                )
                require(
                    not has_client_syn(captures["core-physical"]["packets"], row, h)
                    and not has_client_syn(captures["peer"]["packets"], row, h),
                    context + ": reject escaped TUN",
                )
            elif route == "BYPASS":
                require(
                    has_client_syn(captures["core-physical"]["packets"], row, h)
                    and has_client_syn(captures["peer"]["packets"], row, h),
                    context + ": bypass SYN missing",
                )
            elif route == "PROHIBIT":
                require(
                    not has_client_syn(captures["core-physical"]["packets"], row, h)
                    and not has_client_syn(captures["peer"]["packets"], row, h),
                    context + ": prohibited SYN reached physical path",
                )
        witnesses.append(
            {
                "id": ident,
                "route": route,
                "ack": ident in accepted,
                "guard": case["guard"],
                "destination": row["address"],
                "source_port": row["local"][1],
            }
        )
    require(len(used_socks) == 6, "unmatched SOCKS flow")
    for path in evidence.glob("core-stopped-*.json"):
        state = h.read_json(path)
        require(
            {x["ifname"] for x in state["links"]} == {"lo", "egress0"}
            and not any(
                str(x.get("table")) == "2705" or x.get("dev") == "a705tun"
                for x in state["routes"]
            )
            and not any(9705 <= x.get("priority", 0) <= 9800 for x in state["rules"]),
            "stopped TUN cleanup",
        )
    result = [x for x in core if x["type"] == "result"]
    require(
        len(result) == 1
        and result[0]["tcp"] == 21
        and result[0]["dns"] == 4
        and result[0]["production"] is False,
        "result totals consistent",
    )
    cleanups = [x for x in core if x["type"] == "cleanup"]
    require(
        len(cleanups) == 1
        and cleanups[0]["errors"] == []
        and cleanups[0]["final_interfaces"] == ["lo"],
        "cleanup receipt",
    )
    stopped = h.read_json(evidence / "peer-stopped.json")
    require(
        stopped["pid"] == topology["peer_pid"]
        and stopped["netns"] == topology["peer_netns"]
        and stopped["listeners_closed"] is True
        and stopped["datagrams_closing"] is True
        and stopped["nodes"] == {"NODE_A": False, "NODE_B": False}
        and any(x["type"] == "peer_stopped" and x["exit"] == 0 for x in core),
        "independent services exit",
    )
    return {
        "schema": "CNG_A705_BOUND_REPLAY_V1",
        "verified": True,
        "nonce": nonce,
        "scope": "closed Linux namespaces; real Mihomo 1.19.33; fake-prefix candidate only",
        "windows_wfp_verified": False,
        "production_authorized": False,
        "real_destination_bound_bypass_remains": True,
        "counts": {
            "tcp": 21,
            "dns": 4,
            "ack": 12,
            "reject": 3,
            "bypass": 4,
            "prohibit": 2,
            "socks_final_pairs": 6,
            "pcap_files": 5,
            "pcap_packets": sum(x["total_packets"] for x in captures.values()),
            "independent_dns_events": len(upstream_dns),
        },
        "route_counts": dict(Counter(x["route"] for x in witnesses)),
        "tcp": witnesses,
        "namespaces": {
            "host": host_ns,
            "core": core_ns,
            "peer": topology["peer_netns"],
        },
        "source_hashes": sources,
        "host_network_unchanged": True,
        "host_files_unchanged": True,
        "cleanup_verified": True,
        "hashes": {
            p.name: h.digest(p)
            for p in sorted(evidence.iterdir())
            if p.is_file() and p.suffix in (".pcap", ".jsonl")
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--base-fixture", type=Path)
    args = parser.parse_args()
    print(
        json.dumps(review(args.evidence, args.base_fixture), indent=2, sort_keys=True)
    )

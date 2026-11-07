"""Recompute the A7-04 TCP and named-pipe verdict from raw fixture stdout."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

PHASES = ("baseline", "original", "experimental", "recovered")
ROLES = ("Target", "Cowork", "Code", "NonTarget")
LANES = ((4, 7898), (4, 7899), (4, 17981), (4, 17982), (6, 17981), (6, 17982))
PIPE_ROLES = ("Cowork", "Code")
CASES_PER_PHASE = len(ROLES) * len(LANES) + 2 * len(PIPE_ROLES)
ADDRESS = {4: "127.0.0.1", 6: "::1"}
MAX_BYTES = 1_048_576
NONCE_PATTERN = re.compile(r"[0-9a-f]{32}")
UINT_PATTERN = re.compile(r"0|[1-9][0-9]*")
TOKEN_PATTERN = re.compile(r"([a-z][a-z_0-9]*)=([^ ]+)")


class EvidenceError(ValueError):
    """Incomplete or inconsistent A7-04 fixture evidence."""


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def uint(value, name, *, minimum=0, maximum=(1 << 64) - 1):
    require(len(value) <= 20 and UINT_PATTERN.fullmatch(value), f"{name}: non-canonical integer")
    result = int(value)
    require(minimum <= result <= maximum, f"{name}: integer out of range")
    return result


def decode_lines(raw):
    require(0 < len(raw) <= MAX_BYTES, "stdout: invalid size")
    require(re.fullmatch(rb"(?:[\x20-\x7e]+\r?\n)+", raw), "stdout: malformed or incomplete line")
    return raw.decode("ascii").splitlines()


def parse_line(line):
    parts = line.split(" ")
    require(len(parts) >= 3 and parts[0] == "A704", "stdout: invalid row prefix")
    fields = {}
    for token in parts[2:]:
        match = TOKEN_PATTERN.fullmatch(token)
        require(match is not None, f"{parts[1]}: malformed field")
        key, value = match.groups()
        require(key not in fields, f"{parts[1]}: duplicate field {key}")
        fields[key] = value
    return parts[1], fields


def require_fields(row, expected, context):
    wanted = set(expected.split())
    actual = set(row)
    require(wanted == actual, f"{context}: fields missing={sorted(wanted - actual)} extra={sorted(actual - wanted)}")


def expected_tcp(phase, role, family, port):
    if phase in ("baseline", "recovered") or role == "NonTarget":
        return True
    if family == 6:
        return False
    return port == 7898 or (
        phase == "experimental" and (role, port) in {("Cowork", 17981), ("Code", 17982)}
    )


def expected_cases():
    for phase_index, phase in enumerate(PHASES):
        for role_index, role in enumerate(ROLES):
            for lane, (family, port) in enumerate(LANES):
                number = phase_index * CASES_PER_PHASE + role_index * len(LANES) + lane
                yield number, phase, role, lane, family, port


def expected_pipes():
    for phase_index, phase in enumerate(PHASES):
        first = phase_index * CASES_PER_PHASE + len(ROLES) * len(LANES)
        for offset, role in enumerate(PIPE_ROLES):
            yield first + 2 * offset, phase, role, False
            yield first + 2 * offset + 1, phase, role, True


LAYERS = {4: 48, 6: 50}
HEX_PATTERN = re.compile(r"(?:[0-9A-F]{2})+")
APP_PATH_PATTERN = re.compile(r"\\device\\harddiskvolume[1-9][0-9]*\\(.+)\\([^\\]+)")
FILTER_FIELDS = "phase role slot kind low high id layer conditions"
CASE_FIELDS = "phase role lane case family local remote pid start end exit native_error server_accept ack filter layer event matches"
PIPE_FIELDS = "phase case role mode pid peer_pid local_only bytes start end exit native_error ack"


def expected_filters():
    common = (
        (0, "ipv4_address_ne", 0, 0, 4, 2),
        (1, "ip_protocol_ne", 0, 0, 4, 2),
        (2, "all_ipv6", 0, 0, 6, 1),
    )
    proxy_only = ((3, "tcp_proxy_port_ne", 7898, 7898, 4, 2),)
    for phase in ("original", "experimental"):
        for role in ROLES[:-1]:
            extra_port = {"Cowork": 17981, "Code": 17982}.get(role)
            if phase == "original" or extra_port is None:
                ports = proxy_only
            else:
                ports = (
                    (3, "ipv4_port_range", 0, 7897, 4, 2),
                    (4, "ipv4_port_range", 7899, extra_port - 1, 4, 2),
                    (5, "ipv4_port_range", extra_port + 1, 65535, 4, 2),
                )
            for slot, kind, low, high, family, conditions in (*common, *ports):
                yield phase, role, slot, kind, low, high, family, conditions


def blocking_rule(filters, phase, role, family, port):
    candidates = [
        item for item in filters
        if item["phase"] == phase and item["role"] == role and item["layer"] == LAYERS[family]
        and (
            item["kind"] == "all_ipv6"
            or (item["kind"] == "tcp_proxy_port_ne" and port != item["low"])
            or (item["kind"] == "ipv4_port_range" and item["low"] <= port <= item["high"])
        )
    ]
    require(len(candidates) == 1, f"{phase}/{role}/{family}/{port}: expected exactly one blocking rule")
    return candidates[0]


def exact(row, expected, context):
    require(row == {key: str(value) for key, value in expected.items()}, f"{context}: unexpected evidence")


def parse_app(row, role, nonce):
    context = f"APP/{role}"
    require_fields(row, "role hex", context)
    require(row["role"] == role, f"{context}: wrong role")
    value = row["hex"]
    require(8 <= len(value) <= 8192 and len(value) % 4 == 0 and HEX_PATTERN.fullmatch(value),
            f"{context}: malformed AppID hex")
    raw = bytes.fromhex(value)
    try:
        path = raw.decode("utf-16-le")
    except UnicodeError as exc:
        raise EvidenceError(f"{context}: malformed AppID string") from exc
    require(path.endswith("\0") and "\0" not in path[:-1], f"{context}: AppID terminator")
    match = APP_PATH_PATTERN.fullmatch(path[:-1].lower())
    require(match and match[1] == f"cng-a704-lab\\{nonce}" and match[2] == f"cng-a704-{role.lower()}.exe",
            f"{context}: AppID path, fixture nonce or role mismatch")
    return {"hex": value, "path": path[:-1], "directory": path[:-1].rsplit("\\", 1)[0].lower()}


def parse_filter(row, expected):
    phase, role, slot, kind, low, high, family, conditions = expected
    context = f"FILTER/{phase}/{role}/{slot}"
    require_fields(row, FILTER_FIELDS, context)
    identifier = uint(row["id"], context + "/id", minimum=1)
    result = dict(phase=phase, role=role, slot=slot, kind=kind, low=low, high=high,
                  id=identifier, layer=LAYERS[family], conditions=conditions)
    exact(row, result, context)
    return result


def parse_case(row, expected, filters):
    number, phase, role, lane, family, port = expected
    context = f"CASE/{number}/{phase}/{role}"
    require_fields(row, CASE_FIELDS, context)
    local = uint(row["local"], context + "/local", minimum=1, maximum=65535)
    pid = uint(row["pid"], context + "/pid", minimum=1, maximum=(1 << 32) - 1)
    start = uint(row["start"], context + "/start", minimum=1)
    end = uint(row["end"], context + "/end", minimum=start)
    allowed = expected_tcp(phase, role, family, port)
    if allowed:
        exit_code, native_error, identifier, layer, event = 0, 0, 0, 0, 0
    else:
        exit_code = uint(row["exit"], context + "/exit", minimum=13, maximum=14)
        native_error = {13: 10013, 14: 10060}[exit_code]
        rule = blocking_rule(filters, phase, role, family, port)
        identifier, layer = rule["id"], rule["layer"]
        event = uint(row["event"], context + "/event", minimum=start, maximum=end)
    result = dict(phase=phase, role=role, lane=lane, case=number, family=family, local=local,
                  remote=port, pid=pid, start=start, end=end, exit=exit_code, native_error=native_error,
                  server_accept=int(allowed), ack=int(allowed), filter=identifier, layer=layer, event=event,
                  matches=int(not allowed))
    exact(row, result, context)
    return result


def parse_pipe(row, expected):
    number, phase, role, wrong = expected
    context = f"PIPE/{number}/{phase}/{role}"
    require_fields(row, PIPE_FIELDS, context)
    pid = uint(row["pid"], context + "/pid", minimum=1, maximum=(1 << 32) - 1)
    start = uint(row["start"], context + "/start", minimum=1)
    end = uint(row["end"], context + "/end", minimum=start)
    native_error = uint(row["native_error"], context + "/native_error")
    require(native_error in ({109, 232, 233} if wrong else {0}), f"{context}: invalid pipe status")
    result = dict(phase=phase, case=number, role=role, mode="wrong_nonce" if wrong else "exact",
                  pid=pid, peer_pid=pid, local_only=1, bytes=51, start=start, end=end,
                  exit=16 if wrong else 0, native_error=native_error, ack=int(not wrong))
    exact(row, result, context)
    return result


EVENT_FIELDS = "phase case filter layer time type flags direction loopback family protocol local remote address app reason"
EVENT_MASK = 0x13F
ABSENT_STAGES = ("preflight", "after_original", "after_experimental", "final")


def parse_event(row, case, app):
    context = f"EVENT/{case['case']}/{case['phase']}/{case['role']}"
    require_fields(row, EVENT_FIELDS, context)
    flags = uint(row["flags"], context + "/flags", minimum=1, maximum=(1 << 32) - 1)
    require(flags & EVENT_MASK == EVENT_MASK, f"{context}: required raw event fields missing")
    result = {
        "phase": case["phase"], "case": case["case"], "filter": case["filter"], "layer": case["layer"],
        "time": case["event"], "type": 3, "flags": flags, "direction": 14593, "loopback": 1,
        "family": case["family"], "protocol": 6, "local": case["local"], "remote": case["remote"],
        "address": ADDRESS[case["family"]], "app": app["hex"], "reason": 0,
    }
    exact(row, result, context)
    return result


def review(raw, stderr, nonce):
    require(isinstance(nonce, str) and NONCE_PATTERN.fullmatch(nonce), "invalid expected run nonce")
    require(stderr == b"", "stderr: native fixture error output")
    rows = {}
    parsed = [parse_line(line) for line in decode_lines(raw)]
    for number, (tag, row) in enumerate(parsed):
        rows.setdefault(tag, []).append((number, row))
    counts = dict(START=1, APP=4, ABSENT=4, LISTENER=6, FILTER=28, CASE=96, PIPE=16, EVENT=28, RESULT=1)
    require({tag: len(group) for tag, group in rows.items()} == counts, "stdout: unexpected or incomplete row counts")
    require(parsed[0][0] == "START" and parsed[-1][0] == "RESULT", "stdout: missing boundary markers")
    exact(rows["START"][0][1], dict(nonce=nonce, schema="A704_IPC_V1"), "START")
    exact(rows["RESULT"][0][1], dict(tcp=96, pipe=16, filters=28, absent=1, production_authorized=0), "RESULT")

    apps = {role: parse_app(row, role, nonce) for (_, row), role in zip(rows["APP"], ROLES)}
    require(len({app["directory"] for app in apps.values()}) == 1, "APP: role directories differ")
    for lane, ((_, row), (family, port)) in enumerate(zip(rows["LISTENER"], LANES)):
        exact(row, dict(lane=lane, family=family, address=ADDRESS[family], port=port), f"LISTENER/{lane}")
    absence = {}
    for (position, row), stage in zip(rows["ABSENT"], ABSENT_STAGES):
        exact(row, dict(stage=stage, sublayer=1, filters=18), f"ABSENT/{stage}")
        absence[stage] = position
    require(absence["final"] == len(parsed) - 2, "ABSENT/final: final absence must directly precede RESULT")

    filters = [parse_filter(row, expected) for (_, row), expected in zip(rows["FILTER"], expected_filters())]
    require(len({row["id"] for row in filters}) == len(filters), "FILTER: runtime ID reuse")
    tcp = [parse_case(row, expected, filters) for (_, row), expected in zip(rows["CASE"], expected_cases())]
    pipes = [parse_pipe(row, expected) for (_, row), expected in zip(rows["PIPE"], expected_pipes())]
    windows = {
        "baseline": (absence["preflight"], absence["after_original"]),
        "original": (absence["preflight"], absence["after_original"]),
        "experimental": (absence["after_original"], absence["after_experimental"]),
        "recovered": (absence["after_experimental"], absence["final"]),
    }
    for tag in ("FILTER", "CASE", "PIPE", "EVENT"):
        for position, row in rows[tag]:
            lo, hi = windows[row["phase"]]
            require(lo < position < hi, f"{tag}/{row['phase']}: outside expected policy lifetime")
    original_first = rows["FILTER"][0][0]
    require(max(position for tag in ("CASE", "PIPE") for position, row in rows[tag] if row["phase"] == "baseline")
            < original_first, "baseline: policy readback precedes baseline completion")
    require(max(position for position, _ in rows["APP"] + rows["LISTENER"]) < rows["CASE"][0][0],
            "fixture identities or listeners appeared after first TCP result")
    for phase in ("original", "experimental"):
        require(max(position for position, row in rows["FILTER"] if row["phase"] == phase)
                < min(position for tag in ("CASE", "PIPE", "EVENT") for position, row in rows[tag]
                      if row["phase"] == phase), f"{phase}: incomplete filter readback before case output")

    by_case = {case["case"]: case for case in tcp}
    ordered = sorted(tcp + pipes, key=lambda case: case["case"])
    for left, right in zip(ordered, ordered[1:]):
        require(left["end"] <= right["start"], f"CASE/{right['case']}: execution intervals overlap")
    deny_cases = {case["case"] for case in tcp if not case["ack"]}
    events = {}
    for _, row in rows["EVENT"]:
        require("case" in row, "EVENT: missing case")
        number = uint(row["case"], "EVENT/case", maximum=CASES_PER_PHASE * len(PHASES) - 1)
        require(number in deny_cases and number not in events, f"EVENT/{number}: unexpected or duplicate witness")
        case = by_case[number]
        events[number] = parse_event(row, case, apps[case["role"]])
    require(set(events) == deny_cases, "EVENT: incomplete deny witnesses")

    phases = {}
    for phase in PHASES:
        phase_tcp = [case for case in tcp if case["phase"] == phase]
        phase_pipes = [case for case in pipes if case["phase"] == phase]
        tcp_ack = sum(case["ack"] for case in phase_tcp)
        pipe_ack = sum(case["ack"] for case in phase_pipes)
        phases[phase] = {
            "tcp": {"ack": tcp_ack, "wfp_drop": len(phase_tcp) - tcp_ack},
            "named_pipe": {"ack": pipe_ack, "wrong_nonce_rejected": len(phase_pipes) - pipe_ack},
        }
    return {
        "schema": "A704_INDEPENDENT_REPLAY_V1",
        "nonce": nonce,
        "stdout_sha256": hashlib.sha256(raw).hexdigest().upper(),
        "stderr_sha256": hashlib.sha256(stderr).hexdigest().upper(),
        "counts": {"tcp": len(tcp), "tcp_ack": len(tcp) - len(events), "tcp_wfp_drop": len(events),
                   "named_pipe": len(pipes), "filter_readbacks": len(filters), "absence_snapshots": len(absence)},
        "phase_counts": phases,
        "verified": True,
        "production_authorized": False,
        "fixture_app_id_sha256": {role: hashlib.sha256(bytes.fromhex(app["hex"])).hexdigest().upper()
                                  for role, app in apps.items()},
        "filters": filters,
        "tcp": tcp,
        "named_pipe": pipes,
        "drop_witnesses": list(events.values()),
    }


def read_bounded(path):
    with path.open("rb") as stream:
        return stream.read(MAX_BYTES + 1)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdout", type=Path, required=True)
    parser.add_argument("--stderr", type=Path, required=True)
    parser.add_argument("--nonce", required=True)
    args = parser.parse_args(argv)
    try:
        result = review(read_bounded(args.stdout), read_bounded(args.stderr), args.nonce)
    except (EvidenceError, OSError) as exc:
        parser.exit(1, f"A7-04 evidence rejected: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

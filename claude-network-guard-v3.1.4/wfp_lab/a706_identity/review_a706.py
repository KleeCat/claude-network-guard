"""Independently replay the fixed, fictional A7-06 IPv4-loopback WFP capture.

Pure offline code: no native API, process launch, compiler, socket or Git call.
Actual native evidence is required for any successful complete replay.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from io import BytesIO
import re
import struct
from pathlib import Path
from zipfile import BadZipFile, ZipFile
import argparse
import json


MAX_BYTES = 4 * 1024 * 1024
NONCE = re.compile(r"[0-9a-f]{32}")
UINT = re.compile(r"0|[1-9][0-9]*")
TOKEN = re.compile(r"([a-z][a-z_0-9]*)=([^ ]+)")
HEX = re.compile(r"(?:[0-9A-F]{2})+")
PHASES = ("baseline", "a_only", "a_updated", "ab_both", "recovered")
ROLES = ("A", "B", "C")
PORT = 17806
LAYER = 48
EVENT_MASK = 0x13F
SOURCE_SHA256 = "FC806D86863B2C6C22CEA0CF96516C138A3153E587F0F346EDEB9D1C73C3329D"
IMAGE_SHA256 = {
    1: "DF7B76DFD55D53598532ADC213D1762BC9CBE0184D118AA999B51E2A217F2DE6",
    2: "506859FC5A50CD7E00B76A0A2332B7AFB8C47159C2F92BA03C6E8DDE08F4E63B",
}


class EvidenceError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def integer(value, label, minimum=0, maximum=(1 << 64) - 1):
    require(isinstance(value, str) and len(value) <= 20 and UINT.fullmatch(value), label + ": non-canonical integer")
    result = int(value)
    require(minimum <= result <= maximum, label + ": integer out of range")
    return result


def lines(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES, "stdout size/type")
    require(re.fullmatch(rb"(?:[\x20-\x7e]+\r?\n)+", raw), "incomplete or non-ASCII stdout")
    return raw.decode("ascii").splitlines()


def parse_line(line):
    parts = line.split(" ")
    require(len(parts) >= 3 and parts[0] == "A706", "native row prefix")
    fields = {}
    for token in parts[2:]:
        match = TOKEN.fullmatch(token)
        require(match is not None, parts[1] + ": malformed token")
        key, value = match.groups()
        require(key not in fields, parts[1] + ": duplicate field " + key)
        fields[key] = value
    return parts[1], fields


def fields(row, names, label):
    wanted = set(names.split())
    require(set(row) == wanted, label + ": exact field set")


def exact(row, expected, label):
    require(row == {key: str(value) for key, value in expected.items()}, label + ": evidence mismatch")


def sha256(raw):
    return hashlib.sha256(raw).hexdigest().upper()


@dataclass(frozen=True)
class CasePlan:
    number: int
    phase: str
    role: str
    mode: str
    version: int
    root: int
    parent: int | None
    allowed: bool


def plan():
    """The 24 flows are fixed independently of native summary declarations."""
    result = []
    number = 0
    for phase in PHASES:
        roles = ("B", "C") if phase == "ab_both" else ROLES
        a_version = 2 if phase in ("a_updated", "ab_both", "recovered") else 1
        for role in roles:
            allowed = phase in ("baseline", "recovered") or role == "C" or (role == "B" and phase != "ab_both")
            result.append(CasePlan(number, phase, role, "single", a_version if role == "A" else 1, number, None, allowed))
            number += 1
        root = number
        result.append(CasePlan(number, phase, "A", "parent", a_version, root, None, phase in ("baseline", "recovered")))
        number += 1
        result.append(CasePlan(number, phase, "B", "child", 1, root, root, phase != "ab_both"))
        number += 1
    require(len(result) == 24 and sum(item.allowed for item in result) == 17, "independent fixed matrix bug")
    return tuple(result)


def app_id(value, nonce, role):
    require(8 <= len(value) <= 8192 and len(value) % 4 == 0 and HEX.fullmatch(value), "AppID raw hex")
    raw = bytes.fromhex(value)
    try:
        path = raw.decode("utf-16-le", errors="strict")
    except UnicodeError as exc:
        raise EvidenceError("AppID UTF-16") from exc
    require(path.endswith("\0") and "\0" not in path[:-1], "AppID terminator")
    match = re.fullmatch(r"\\device\\harddiskvolume[1-9][0-9]*\\cng-a706\\([0-9a-f]{32})\\cng-a706-([abc])\.exe", path[:-1].lower())
    require(match and match[1] == nonce and match[2] == role.lower(), "AppID actual fixture path/nonce/role")
    return {"hex": value, "sha256": sha256(raw), "path": path[:-1]}


RESULT_LAYOUT = struct.Struct("<7I2H4Q32s32s")
GRAPH_LAYOUT = struct.Struct("<8I3Q32s32s2I")


def receipt(raw, nonce, expected_magic):
    require(len(raw) == RESULT_LAYOUT.size == 128, "native result fixed size")
    unpacked = RESULT_LAYOUT.unpack(raw)
    keys = ("magic", "number", "pid", "parent_pid", "version", "exit_code", "native_error",
            "local", "remote", "created", "start", "end", "finish", "image_sha256", "nonce")
    row = dict(zip(keys, unpacked))
    require(row["magic"] == expected_magic, "native result magic")
    require(row["nonce"] == nonce.encode("ascii"), "native result nonce")
    require(row["pid"] > 0 and row["parent_pid"] > 0 and row["version"] in (1, 2), "native result identity")
    require(0 < row["created"] <= row["start"] <= row["end"] <= row["finish"], "native result chronology")
    require(0 < row["local"] <= 65535 and 0 < row["remote"] <= 65535, "native result ports")
    row["image_sha256"] = row["image_sha256"].hex().upper()
    row["nonce"] = nonce
    return row


def graph(raw, nonce, expected_magic):
    require(len(raw) == GRAPH_LAYOUT.size == 128, "native graph fixed size")
    unpacked = GRAPH_LAYOUT.unpack(raw)
    keys = ("magic", "parent_case", "child_case", "parent_pid", "child_pid", "child_exit",
            "parent_version", "child_version", "parent_created", "child_created", "child_exit_utc",
            "child_sha256", "nonce", "child_job_member", "child_path_verified")
    row = dict(zip(keys, unpacked))
    require(row["magic"] == expected_magic and row["nonce"] == nonce.encode("ascii"), "native graph binding")
    require(row["parent_pid"] > 0 and row["child_pid"] > 0 and row["parent_pid"] != row["child_pid"], "native graph pids")
    require(0 < row["parent_created"] <= row["child_created"] <= row["child_exit_utc"], "native graph chronology")
    require(row["parent_version"] in (1, 2) and row["child_version"] == 1, "native graph versions")
    require(row["child_job_member"] == row["child_path_verified"] == 1, "native graph owned child checks")
    row["child_sha256"] = row["child_sha256"].hex().upper()
    row["nonce"] = nonce
    return row


def pe_image(raw):
    require(256 <= len(raw) <= MAX_BYTES and raw[:2] == b"MZ", "PE DOS header")
    offset = struct.unpack_from("<I", raw, 60)[0]
    require(offset + 264 <= len(raw) and raw[offset:offset + 4] == b"PE\0\0", "PE header")
    machine, sections, _, _, _, optional_size, flags = struct.unpack_from("<HHIIIHH", raw, offset + 4)
    optional = offset + 24
    magic = struct.unpack_from("<H", raw, optional)[0]
    require(machine == 0x8664 and 0 < sections <= 32 and magic == 0x20B and optional_size >= 240,
            "PE AMD64/PE32+ layout")
    require(flags & 0x2 and not flags & 0x2000, "PE executable/non-DLL")
    subsystem = struct.unpack_from("<H", raw, optional + 68)[0]
    require(subsystem == 2, "PE GUI subsystem")
    directories = struct.unpack_from("<I", raw, optional + 108)[0]
    require(directories >= 5, "PE certificate directory layout")
    certificate_offset, certificate_size = struct.unpack_from("<II", raw, optional + 112 + 32)
    require(certificate_offset == certificate_size == 0, "unexpected embedded certificate table")
    return {"bytes": len(raw), "sha256": sha256(raw), "machine": machine,
            "optional_magic": magic, "subsystem": subsystem, "dll": False,
            "embedded_certificate_table_present": False, "signature_trust_verified": False}


CASE_FIELDS = "case phase role version pid ppid created start end finish group_start group_end local remote exit native_error server_accept ack filter layer event matches hash request response"
EVENT_FIELDS = "phase case filter layer time type flags direction loopback family protocol local remote address app reason"


def frame(prefix, nonce, number):
    return (prefix + nonce + " " + str(number).zfill(3) + "\n").encode("ascii")


def parse_case(row, expected, nonce, native, images, active_filters):
    label = "CASE/" + str(expected.number)
    fields(row, CASE_FIELDS, label)
    require(native["number"] == expected.number and native["version"] == expected.version, label + ": native plan/version")
    require(native["image_sha256"] == images[expected.version]["sha256"], label + ": executed image hash")
    start = native["start"]
    end = native["end"]
    lo = integer(row["group_start"], label + "/group_start", minimum=1)
    hi = integer(row["group_end"], label + "/group_end", minimum=lo)
    require(lo <= native["created"] <= start <= end <= native["finish"] <= hi, label + ": group/native chronology")
    allowed = expected.allowed
    identifier = 0 if allowed else active_filters[expected.role]["id"]
    # Match the independently bracketed supervised group, as in the validated
    # A704 fixture. WFP header clock precision is not assumed identical to the
    # helper's precise clock; AppID, local port and tuple still identify a flow.
    event_time = 0 if allowed else integer(row["event"], label + "/event", minimum=lo, maximum=hi)
    wanted = {"case": expected.number, "phase": expected.phase, "role": expected.role, "version": expected.version,
              "pid": native["pid"], "ppid": native["parent_pid"], "created": native["created"],
              "start": start, "end": end, "finish": native["finish"], "group_start": lo, "group_end": hi,
              "local": native["local"], "remote": PORT, "exit": 0 if allowed else 13,
              "native_error": 0 if allowed else 10013, "server_accept": int(allowed), "ack": int(allowed),
              "filter": identifier, "layer": 0 if allowed else LAYER, "event": event_time,
              "matches": int(not allowed), "hash": native["image_sha256"],
              "request": frame("CNG_A706_REQ1 ", nonce, expected.number).hex().upper() if allowed else "-",
              "response": frame("CNG_A706_ACK1 ", nonce, expected.number).hex().upper() if allowed else "-"}
    require(native["remote"] == PORT and native["exit_code"] == wanted["exit"] and
            native["native_error"] == wanted["native_error"], label + ": raw native outcome")
    exact(row, wanted, label)
    return wanted


def parse_event(row, case, app):
    label = "EVENT/" + str(case["case"])
    fields(row, EVENT_FIELDS, label)
    flags = integer(row["flags"], label + "/flags", minimum=1, maximum=(1 << 32) - 1)
    require(flags & EVENT_MASK == EVENT_MASK, label + ": actual required event fields")
    result = {"phase": case["phase"], "case": case["case"], "filter": case["filter"], "layer": LAYER,
              "time": case["event"], "type": 3, "flags": flags, "direction": 14593, "loopback": 1,
              "family": 4, "protocol": 6, "local": case["local"], "remote": PORT,
              "address": "127.0.0.1", "app": app["hex"], "reason": 0}
    exact(row, result, label)
    return result


def raw_archive(raw, nonce):
    """Never extract paths; accept exactly the 24 results and five graph records."""
    roots = [item.number for item in plan() if item.mode == "parent"]
    wanted = {"case-" + str(i) + ".bin" for i in range(24)} | {"branch-" + str(i) + ".bin" for i in roots}
    results = {}
    graphs = {}
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES, "raw archive input size/type")
    with ZipFile(BytesIO(raw)) as archive:
        entries = archive.infolist()
        require(len(entries) == len(wanted) == 29 and len({item.filename for item in entries}) == 29,
                "raw archive entry count/duplicates")
        require({item.filename for item in entries} == wanted, "raw archive exact filenames")
        for item in entries:
            require(not item.is_dir() and item.file_size == 128 and not item.flag_bits & 1,
                    "raw archive fixed entry type/size")
            raw = archive.read(item)
            if item.filename.startswith("case-"):
                number = int(item.filename[5:-4])
                row = receipt(raw, nonce, 0xA7060001)
                require(row["number"] == number, "raw archive filename/case")
                results[number] = row
            else:
                number = int(item.filename[7:-4])
                row = graph(raw, nonce, 0xA7060002)
                require(row["parent_case"] == number and row["child_case"] == number + 1,
                        "raw archive filename/branch")
                graphs[number] = row
    return results, graphs


def read_bounded(path):
    require(path.is_file() and 0 <= path.stat().st_size <= MAX_BYTES, "input missing/oversized: " + path.name)
    return path.read_bytes()


def key(nonce, slot):
    raw = bytearray.fromhex(nonce)
    raw[-1] ^= slot
    return raw.hex().upper()


def review_capture(raw, stderr, nonce, archive_path, writer_path, upgrade_path, source_path):
    require(isinstance(nonce, str) and NONCE.fullmatch(nonce), "expected run nonce")
    require(stderr == b"", "native stderr")
    parsed = [parse_line(value) for value in lines(raw)]
    rows = {}
    for position, (tag, row) in enumerate(parsed):
        rows.setdefault(tag, []).append((position, row))
    wanted_counts = {"START": 1, "APP": 5, "SESSION": 4, "FILTER": 5, "ABSENT": 3,
                     "LISTENER": 1, "ROOT": 19, "BRANCH": 5, "CASE": 24, "EVENT": 7,
                     "UPDATE": 1, "ENUM": 5, "RESULT": 1}
    require({tag: len(items) for tag, items in rows.items()} == wanted_counts, "fixed native row cardinality")
    require(parsed[0][0] == "START" and parsed[-1][0] == "RESULT", "native boundaries")
    images = {1: pe_image(read_bounded(writer_path)), 2: pe_image(read_bounded(upgrade_path))}
    require(sha256(read_bounded(source_path)) == SOURCE_SHA256, "frozen reviewed native source hash")
    require({version: image["sha256"] for version, image in images.items()} == IMAGE_SHA256, "frozen actual PE hashes")
    require(images[1]["sha256"] != images[2]["sha256"], "update must change actual PE bytes")
    start = rows["START"][0][1]
    fields(start, "nonce schema writer_pid writer_created version writer_hash upgrade_hash", "START")
    writer_pid = integer(start["writer_pid"], "writer pid", minimum=1, maximum=(1 << 32) - 1)
    writer_created = integer(start["writer_created"], "writer created", minimum=1)
    # This literal is checked against the reviewed native source when frozen.
    exact(start, {"nonce": nonce, "schema": "A706_POLICY_V1", "writer_pid": writer_pid,
                  "writer_created": writer_created, "version": 1,
                  "writer_hash": images[1]["sha256"], "upgrade_hash": images[2]["sha256"]}, "START")
    exact(rows["RESULT"][0][1], {"flows": 24, "ack": 17, "drop": 7, "roots": 19,
                                "branches": 5, "production_authorized": 0}, "RESULT")
    exact(rows["LISTENER"][0][1], {"family": 4, "address": "127.0.0.1", "port": PORT}, "LISTENER")

    apps = {}
    app_plan = (("initial", "A", 1), ("initial", "B", 1), ("initial", "C", 1),
                ("before_update", "A", 1), ("updated", "A", 2))
    for (_, row), (stage, role, version) in zip(rows["APP"], app_plan):
        fields(row, "stage role version sha256 app bytes app_bytes", "APP/" + stage + "/" + role)
        value = app_id(row["app"], nonce, role)
        exact(row, {"stage": stage, "role": role, "version": version, "sha256": images[version]["sha256"],
                    "app": value["hex"], "bytes": images[version]["bytes"], "app_bytes": len(bytes.fromhex(value["hex"]))},
              "APP/" + stage + "/" + role)
        if role in apps:
            require(apps[role] == value, "same A path AppID changed across update")
        else:
            apps[role] = value
    require(len({item["hex"] for item in apps.values()}) == 3, "distinct file paths must retain distinct AppIDs in this capture")

    session_stages = ("after_a", "before_update", "after_update", "after_b")
    for (_, row), stage in zip(rows["SESSION"], session_stages):
        exact(row, {"stage": stage, "key": key(nonce, 240), "pid": writer_pid, "flags": 1, "kernel": 0}, "SESSION/" + stage)
    filter_plan = (("after_a", "A"), ("before_update", "A"), ("after_update", "A"),
                   ("after_b_a", "A"), ("after_b_b", "B"))
    filters_by_role = {}
    for (_, row), (stage, role) in zip(rows["FILTER"], filter_plan):
        fields(row, "stage role id key layer block conditions app address port protocol", "FILTER/" + stage)
        identifier = integer(row["id"], "FILTER/" + stage + "/id", minimum=1)
        if role in filters_by_role:
            require(identifier == filters_by_role[role]["id"], "A filter was replaced while update was supposed to retain it")
        else:
            filters_by_role[role] = {"id": identifier, "key": key(nonce, 1 if role == "A" else 2)}
        exact(row, {"stage": stage, "role": role, "id": identifier,
                    "key": filters_by_role[role]["key"], "layer": LAYER, "block": 1, "conditions": 4,
                    "app": apps[role]["hex"], "address": "127.0.0.1", "port": PORT, "protocol": 6}, "FILTER/" + stage)
    require(filters_by_role["A"]["id"] != filters_by_role["B"]["id"], "A/B runtime filter identity collision")
    absence = {}
    for (position, row), stage in zip(rows["ABSENT"], ("preflight", "after_close", "final")):
        exact(row, {"stage": stage, "sublayer": 1, "filters": 2, "session": 1}, "ABSENT/" + stage)
        absence[stage] = position
    require(absence["final"] == len(parsed) - 2, "final absence directly precedes complete result")

    archive_raw = read_bounded(archive_path)
    raw_results, raw_graphs = raw_archive(archive_raw, nonce)
    fixed = plan()
    cases = [parse_case(row, expected, nonce, raw_results[expected.number], images, filters_by_role)
             for (_, row), expected in zip(rows["CASE"], fixed)]
    instances = {(item["pid"], item["created"]) for item in cases}
    require(len(instances) == 24 and all(item["pid"] != writer_pid and item["created"] >= writer_created for item in cases),
            "actual process instance cardinality/writer exclusion")
    by_case = {item["case"]: item for item in cases}
    roots = {}
    expected_roots = [item for item in fixed if item.mode != "child"]
    for (position, row), expected in zip(rows["ROOT"], expected_roots):
        own = by_case[expected.number]
        count = 2 if expected.mode == "parent" else 1
        wanted = {"first": expected.number, "count": count, "role": expected.role,
                  "pid": own["pid"], "created": own["created"], "exit": own["exit"],
                  "job_total": count, "job_active": 0, "job_terminated": 0, "job_closed": 1, "exact_job": 1, "image_verified": 1,
                  "hash": own["hash"], "group_start": own["group_start"], "group_end": own["group_end"]}
        exact(row, wanted, "ROOT/" + str(expected.number))
        require(own["ppid"] == writer_pid, "root actual parent PID")
        roots[expected.number] = (position, wanted)
        if count == 2:
            child = by_case[expected.number + 1]
            require(child["group_start"] == own["group_start"] and child["group_end"] == own["group_end"] and
                    child["ppid"] == own["pid"] and own["finish"] <= child["created"], "actual child relation/group chronology")
    ordered_roots = [value for _, value in roots.values()]
    require(all(left["group_end"] <= right["group_start"] for left, right in zip(ordered_roots, ordered_roots[1:])),
            "supervised groups overlap")
    branch_cases = [item for item in fixed if item.mode == "parent"]
    for (position, row), expected in zip(rows["BRANCH"], branch_cases):
        own = by_case[expected.number]
        child = by_case[expected.number + 1]
        native = raw_graphs[expected.number]
        require(position + 1 == roots[expected.number][0], "branch output must directly precede its supervised root")
        require(native["parent_pid"] == own["pid"] and native["child_pid"] == child["pid"] and
                native["parent_created"] == own["created"] and native["child_created"] == child["created"] and
                native["parent_version"] == own["version"] and native["child_version"] == child["version"] and
                native["child_exit"] == child["exit"] and native["child_sha256"] == child["hash"] and
                child["finish"] <= native["child_exit_utc"] <= own["group_end"], "raw branch/result cross-binding")
        exact(row, {"first": own["case"], "child": child["case"], "parent_pid": own["pid"], "child_pid": child["pid"],
                    "parent_created": own["created"], "child_created": child["created"], "child_exited": native["child_exit_utc"],
                    "child_exit": child["exit"], "parent_version": own["version"], "child_version": child["version"],
                    "member": 1, "path_verified": 1, "hash": child["hash"]}, "BRANCH/" + str(own["case"]))

    denied = {item.number for item in fixed if not item.allowed}
    events = {}
    signatures = set()
    for _, row in rows["EVENT"]:
        number = integer(row.get("case"), "EVENT/case", maximum=23)
        require(number in denied and number not in events, "missing/duplicate/unexpected event case")
        case = by_case[number]
        event = parse_event(row, case, apps[case["role"]])
        signature = tuple(event[name] for name in ("filter", "layer", "time", "local", "remote", "app"))
        require(signature not in signatures, "one classify drop reused for multiple flows")
        signatures.add(signature)
        events[number] = event
    require(set(events) == denied, "all seven denials require actual unique drop witnesses")
    enumerations = []
    for (_, row), phase in zip(rows["ENUM"], PHASES):
        fields(row, "phase pages examined exhausted api", "ENUM/" + phase)
        pages = integer(row["pages"], "ENUM/pages", minimum=1, maximum=8)
        examined = integer(row["examined"], "ENUM/examined", minimum=sum(item.phase == phase and not item.allowed for item in fixed), maximum=pages * 32)
        require((pages - 1) * 32 <= examined < pages * 32,
                "ENUM/exhaustion requires full earlier pages and a partial final page")
        wanted = {"phase": phase, "pages": pages, "examined": examined, "exhausted": 1, "api": 2}
        exact(row, wanted, "ENUM/" + phase)
        enumerations.append(wanted)

    position_update, update = rows["UPDATE"][0]
    fields(update, "writer_pid writer_created session a_filter before after app_before app_after start end", "UPDATE")
    update_start = integer(update["start"], "UPDATE/start", minimum=by_case[9]["group_end"])
    update_end = integer(update["end"], "UPDATE/end", minimum=update_start, maximum=by_case[10]["group_start"])
    exact(update, {"writer_pid": writer_pid, "writer_created": writer_created, "session": key(nonce, 240),
                   "a_filter": filters_by_role["A"]["id"], "before": images[1]["sha256"], "after": images[2]["sha256"],
                   "app_before": apps["A"]["hex"], "app_after": apps["A"]["hex"], "start": update_start, "end": update_end}, "UPDATE")

    # Verify stage boundaries from original output positions, rather than trusting
    # phase labels or a declared policy transition summary.
    filter_positions = {row["stage"]: position for position, row in rows["FILTER"]}
    session_positions = {row["stage"]: position for position, row in rows["SESSION"]}
    case_positions = {int(row["case"]): position for position, row in rows["CASE"]}
    require(max(position for position, _ in rows["APP"][:3]) < absence["preflight"] < rows["LISTENER"][0][0] < roots[0][0],
            "initial identities/listener before native flow groups")
    require(absence["preflight"] < roots[0][0] < case_positions[4] < filter_positions["after_a"] < session_positions["after_a"] < roots[5][0],
            "baseline before A policy activation")
    require(case_positions[9] < session_positions["before_update"] <= filter_positions["before_update"] < position_update < roots[10][0],
            "A-only V1 complete before actual update")
    require(filter_positions["before_update"] < position_update < filter_positions["after_update"] < session_positions["after_update"] < roots[10][0],
            "same A filter/session read after update before V2 flows")
    require(case_positions[14] < filter_positions["after_b_a"] < filter_positions["after_b_b"] < session_positions["after_b"] < roots[15][0],
            "B filter introduced only after A-updated phase")
    require(case_positions[18] < absence["after_close"] < roots[19][0] and case_positions[23] < absence["final"],
            "fresh recovered flows after exact session/object absence")
    require(filter_positions["before_update"] < rows["APP"][3][0] < rows["APP"][4][0] < position_update,
            "before/after native AppID and file snapshots bracket update")
    for phase, (lo, hi) in zip(PHASES, ((absence["preflight"], filter_positions["after_a"]),
                                       (session_positions["after_a"], session_positions["before_update"]),
                                       (session_positions["after_update"], filter_positions["after_b_a"]),
                                       (session_positions["after_b"], absence["after_close"]),
                                       (absence["after_close"], absence["final"]))):
        for tag in ("CASE", "EVENT", "ENUM"):
            require(all(lo < position < hi for position, row in rows[tag] if row["phase"] == phase), "native row outside policy lifetime: " + phase + "/" + tag)
        require(all(lo < position < hi for position, row in rows["ROOT"] if fixed[int(row["first"])].phase == phase), "root outside policy lifetime")
        phase_roots = [position for position, row in rows["ROOT"] if fixed[int(row["first"])].phase == phase]
        phase_events = [position for position, row in rows["EVENT"] if row["phase"] == phase]
        phase_enum = next(position for position, row in rows["ENUM"] if row["phase"] == phase)
        phase_cases = [position for position, row in rows["CASE"] if row["phase"] == phase]
        require(max(phase_roots) < min(phase_events + [phase_enum]) and
                all(position < phase_enum for position in phase_events) and phase_enum < min(phase_cases),
                "supervised execution, exhaustive observation and result output order")

    return {"schema": "CNG_A706_WFP_INDEPENDENT_REPLAY_V1", "nonce": nonce, "verified": True,
            "production_authorized": False, "signature_trust_verified": False,
            "scope": "fictional files, exact-AppID IPv4 loopback TCP in separately verified isolated guest",
            "writer_pid": writer_pid, "writer_created": writer_created, "stdout_sha256": sha256(raw), "stderr_sha256": sha256(stderr),
            "receipt_archive_sha256": sha256(archive_raw), "images": images,
            "native_source_sha256": SOURCE_SHA256,
            "counts": {"flows": 24, "ack": 17, "wfp_drop": 7, "root_jobs": 19, "branches": 5,
                       "helper_process_instances": 24, "raw_receipts": 29, "filter_readbacks": 5, "session_readbacks": 4},
            "fixture_appids": apps, "filters": filters_by_role, "update": update, "cases": cases,
            "drop_witnesses": list(events.values()), "enumerations": enumerations,
            "semantics": {"same_bytes_different_paths_are_distinct": True,
                          "same_path_changed_bytes_keeps_appid_and_filter": True,
                          "A_only_filter_does_not_block_B_child": True,
                          "explicit_B_filter_blocks_B_self_and_child": True,
                          "fresh_recovery_with_non_target_control": True}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdout", required=True, type=Path)
    parser.add_argument("--stderr", required=True, type=Path)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--receipts", required=True, type=Path)
    parser.add_argument("--writer", required=True, type=Path)
    parser.add_argument("--upgrade", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        result = review_capture(read_bounded(args.stdout), read_bounded(args.stderr), args.nonce,
                                args.receipts, args.writer, args.upgrade, args.source)
    except (EvidenceError, OSError, KeyError, struct.error, BadZipFile, RuntimeError, NotImplementedError) as exc:
        parser.exit(1, "A7-06 WFP evidence rejected: " + str(exc) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

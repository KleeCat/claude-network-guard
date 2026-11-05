"""Read-only review of independent UDP-tail sources, images and raw evidence.

No import-time work, Guest access, executable loading or socket operation.
Python's strict V2 parser is a documented port of the frozen Parse/Assess/Format;
portable C++ differential fixtures test it against the authoritative frozen core.
A receipt authenticates consistency of copied bytes and reported identities only.
It cannot independently requery a Guest, prove WFP causation or grant execution.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib
import json
from pathlib import Path, PureWindowsPath
import posixpath
import re
import stat
import struct

ROOT = Path(__file__).absolute().parent
BUILD_SCHEMA = "CNG_A750P0_UDP_TAIL_BUILD_REVIEW_V1"
CAPTURE_SCHEMA = "CNG_A750P0_UDP_TAIL_CAPTURE_REVIEW_V1"
RESULT_SCHEMA = "CNG_A750P0_UDP_TAIL_DIAGNOSTIC_V1_GUEST_OPERATION_RESULT_V1"
REQUEST_SCHEMA = "CNG_A750P0_UDP_TAIL_DIAGNOSTIC_V1_GUEST_REQUEST_V1"
EXPORT_SCHEMA = "CNG_A750P0_UDP_TAIL_STATIC_EXPORT_V1"
PROBE = "wfp_lab/CNG-LabProbe-UdpTail-Diagnostic-V1.cpp"
TAIL_HEADER = "a750p0_udp_tail_v1.hpp"
WRITER = "wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp"
BINDINGS = "a750p0_diagnostic_guest_bindings.hpp"
TOOL_SOURCES = (PROBE, TAIL_HEADER, "wfp_lab/CNG-LabProbe-Diagnostic-V2.cpp",
                "a750p0_probe_diagnostics_v2.hpp", "wfp_lab/CNG-EndpointSnapshot-Diagnostic-V1.cpp",
                "a750p0_endpoint_snapshot_v1.hpp", "a750p0_endpoint_snapshot_v1_windows.hpp")
UDP_INVOCATIONS = (4, 5, 8, 9, 14, 15, 18, 19, 24, 25, 28, 29)
ENDPOINTS = ("TCP4_PROXY_7898", "TCP4_OTHERPORT_7899", "UDP4_7898", "TCP6_7898", "UDP6_7898")
STAGES = ("STARTUP", "SOCKET", "IPV6_ONLY", "RECEIVE_TIMEOUT", "NONBLOCKING", "CONNECT",
          "WAIT_WRITABLE", "SO_ERROR", "LOCAL_NAME", "SEND", "RECV", "SOCKET_CLOSE", "WSA_CLEANUP")
TAIL_FIELDS = ("schema", "execution_nonce", "process_id", "process_created_filetime", "identity", "endpoint", "socket_raw",
               "canonical_packet_lf_bytes", "canonical_packet_lf_hex", "exchange_attempted", "exchange_started_tick",
               "exchange_finished_tick", "exchange_started_filetime", "exchange_finished_filetime", "tail_attempted",
               "tail_query_count", "tail_api_return", "tail_api_wsa_error", "tail_value_initial", "tail_value_raw",
               "tail_optlen_input", "tail_optlen_output", "tail_value_available", "tail_started_tick", "tail_finished_tick",
               "tail_started_filetime", "tail_finished_filetime", "close_reached", "close_before_tick", "close_before_filetime",
               "strict_verdict_changed", "production_authorized")
BOOL_TAIL = frozenset(("exchange_attempted", "tail_attempted", "tail_value_available", "close_reached", "strict_verdict_changed", "production_authorized"))
SIGNED_TAIL = frozenset(("tail_api_return", "tail_value_initial", "tail_value_raw", "tail_optlen_input", "tail_optlen_output"))
HELPER_SHA256 = {
    "a750p0_diagnostic_coff_review.py": "F40938C1D4BADA46F0C76CFD7E521434BFE42731972E319839AA3F30629AEA94",
    "a750p0_diagnostic_v4_stack_review.py": "D751D70A7DB21BFEE43F4BF04541E6F070476FAB8ED5D6371267518768179FDE",
    "a750p0_v3_link_review.py": "622FA3E1F672528FFDFFB9A5F223B78E8B4193902F935A9F56D85562755D8683",
    "a750p0_v3_compile_review.py": "B7DC98DC009F75F5D1CC52B79A978CCC3AAB82F7E8FD54458432BC00F097A6B4",
}


def fail(label):
    raise ValueError("UDP_TAIL_" + label)


def require(condition, label):
    if not condition:
        fail(label)


def digest(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def shape(value, keys, label):
    require(type(value) is dict and set(value) == set(keys), label + "_SHAPE")


def integer(value, lower=0, upper=0xFFFFFFFFFFFFFFFF):
    return type(value) is int and lower <= value <= upper


def hash_value(value):
    return type(value) is str and re.fullmatch(r"[A-F0-9]{64}", value) is not None


def nonce_value(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def read_json(raw, maximum=8388608):
    require(type(raw) is bytes and 0 < len(raw) <= maximum, "JSON_SIZE")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    def nonfinite(_):
        fail("NONFINITE_JSON")
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique, parse_constant=nonfinite)
    require(type(value) is dict, "JSON_OBJECT")
    return value


def ordinary(path, *, directory=False):
    path = Path(path)
    for component in (path, *path.parents):
        info = component.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400, "REPARSE")
    info = path.stat()
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode), "ORDINARY_PATH")
    if not directory:
        require(info.st_nlink == 1, "HARDLINK_FILE")
    return path


def read(path, maximum=8388608):
    path = ordinary(path)
    require(path.stat().st_size <= maximum, "FILE_SIZE")
    raw = path.read_bytes()
    require(len(raw) <= maximum, "FILE_SIZE")
    return raw


def decode64(text, maximum):
    require(type(text) is str and len(text) <= ((maximum + 2) // 3) * 4, "BASE64_SIZE")
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError("UDP_TAIL_BASE64") from error
    require(len(raw) <= maximum and base64.b64encode(raw).decode("ascii") == text, "BASE64_CANONICAL")
    return raw


def uint(text, upper=0xFFFFFFFFFFFFFFFF):
    require(type(text) is str and re.fullmatch(r"0|[1-9][0-9]*", text) is not None and len(text) <= 20, "UNSIGNED_DECIMAL")
    value = int(text)
    require(value <= upper, "UNSIGNED_RANGE")
    return value


def sint(text):
    require(type(text) is str and re.fullmatch(r"0|[1-9][0-9]*|-[1-9][0-9]*", text) is not None and len(text) <= 11, "SIGNED_DECIMAL")
    value = int(text)
    require(-2147483648 <= value <= 2147483647, "SIGNED_RANGE")
    return value


def unhex(text, maximum):
    require(type(text) is str and len(text) % 2 == 0 and len(text) <= 2 * maximum
            and re.fullmatch(r"[A-F0-9]*", text) is not None, "HEX_CANONICAL")
    return bytes.fromhex(text)


def lf_packet(raw):
    """Only frozen Parse's exact CRLF allowance; reject bare CR/control bytes."""
    require(type(raw) is bytes and 0 < len(raw) <= 4096, "PACKET_SIZE")
    output = bytearray()
    for index, byte in enumerate(raw):
        if byte == 13:
            require(index + 1 < len(raw) and raw[index + 1] == 10, "PACKET_BARE_CR")
            continue
        require(byte == 10 or 32 <= byte <= 126, "PACKET_ASCII")
        output.append(byte)
    require(output and output[-1] == 10, "PACKET_FINAL_LF")
    return bytes(output)


def fields(line, names):
    parts = line.split(" ")
    require(len(parts) == len(names), "PACKET_FIELD_COUNT")
    result = {}
    for part, name in zip(parts, names):
        require(part.startswith(name + "="), "PACKET_FIELD_ORDER")
        result[name] = part[len(name) + 1:]
    return result


def assess_packet(p):
    """Port of frozen probe_v2::Assess; cross-checked with actual C++ fixtures."""
    endpoint = p["endpoint"]
    udp = endpoint in (2, 4)
    family = 6 if endpoint >= 3 else 4
    s = p["stages"]
    total = p["elapsed_ms"]
    require(total <= 60000 and p["local_port"] <= 65535 and p["local_scope"] == 0, "PACKET_RANGE")
    for index, stage in enumerate(STAGES):
        r = s[stage]
        require(r["elapsed_ms"] <= 60000 and r["wsa_error"] <= 65535, "PACKET_STAGE_RANGE")
        if not r["attempted"]:
            require(not any(r.values()), "PACKET_UNUSED_STAGE")
            continue
        returned, error = r["return"], r["wsa_error"]
        if index == 0:
            require(0 <= returned <= 65535 and error == returned, "PACKET_STARTUP")
        else:
            maximum = 16 if stage == "SEND" else 128 if stage == "RECV" else 2 if stage == "WAIT_WRITABLE" else 0
            require(-1 <= returned <= maximum and (returned == -1) == (error != 0), "PACKET_API_SHAPE")
    require(sum(r["elapsed_ms"] for r in s.values()) <= total, "PACKET_STAGE_ELAPSED")
    expected = {"STARTUP"}
    kind, failure, error, origin = "API_ERROR", "NONE", 0, "NONE"
    def api(stage):
        return "API_ERROR", stage, s[stage]["wsa_error"], "STARTUP_RETURN" if stage == "STARTUP" else "WSA_LAST_ERROR"
    winsock = s["STARTUP"]["return"] == 0
    socket = False
    if not winsock:
        kind, failure, error, origin = api("STARTUP")
        require(p["socket_raw"] == 0, "PACKET_NO_STARTUP_SOCKET")
    else:
        expected |= {"SOCKET", "WSA_CLEANUP"}
        socket = s["SOCKET"]["return"] == 0
        if socket:
            require(p["socket_raw"] != 0xFFFFFFFFFFFFFFFF, "PACKET_SOCKET_BITS")
            expected |= {"LOCAL_NAME", "SOCKET_CLOSE"}
        else:
            require(p["socket_raw"] == 0xFFFFFFFFFFFFFFFF, "PACKET_INVALID_SOCKET_BITS")
            kind, failure, error, origin = api("SOCKET")
    progress = socket
    for stage in (("IPV6_ONLY",) if family == 6 else ()) + (("RECEIVE_TIMEOUT",) if udp else ("NONBLOCKING",)):
        if progress:
            expected.add(stage)
            if s[stage]["return"]:
                kind, failure, error, origin = api(stage)
                progress = False
    if progress:
        expected.add("CONNECT")
        if s["CONNECT"]["return"]:
            if not udp and s["CONNECT"]["wsa_error"] in (10035, 10036, 10037):
                expected.add("WAIT_WRITABLE")
                wait = s["WAIT_WRITABLE"]["return"]
                if wait == -1:
                    kind, failure, error, origin = api("WAIT_WRITABLE")
                    progress = False
                elif wait == 0:
                    kind, failure, error, origin = "WAIT_TIMEOUT", "WAIT_WRITABLE", 10060, "SELECT_TIMEOUT"
                    progress = False
                else:
                    expected.add("SO_ERROR")
                    if s["SO_ERROR"]["return"] == -1:
                        kind, failure, error, origin = api("SO_ERROR")
                        progress = False
                    elif p["socket_error"]:
                        kind, failure, error, origin = "API_ERROR", "SO_ERROR", p["socket_error"], "SO_ERROR_VALUE"
                        progress = False
            else:
                kind, failure, error, origin = api("CONNECT")
                progress = False
    if progress and udp:
        expected.add("SEND")
        returned = s["SEND"]["return"]
        if returned == -1:
            kind, failure, error, origin = api("SEND")
            progress = False
        elif returned != 16:
            kind, failure, error, origin = "SHORT_SEND", "SEND", 0, "NONE"
            progress = False
        if progress:
            expected.add("RECV")
            if s["RECV"]["return"] == -1:
                kind, failure, error, origin = api("RECV")
                progress = False
            elif not p["ack_match"]:
                kind, failure, error, origin = "ACK_MISMATCH", "RECV", 0, "NONE"
                progress = False
    if progress:
        kind, failure, error, origin = "SUCCESS", "NONE", 0, "NONE"
    require({stage for stage in STAGES if s[stage]["attempted"]} == expected, "PACKET_STAGE_SET")
    require(p["socket_error"] <= 65535 and (not p["socket_error"] or
            s["SO_ERROR"]["attempted"] and s["SO_ERROR"]["return"] == 0), "PACKET_SO_ERROR")
    require(not p["ack_match"] or udp and s["RECV"]["attempted"] and s["RECV"]["return"] == 15, "PACKET_ACK")
    if socket and s["LOCAL_NAME"]["return"] == 0:
        require(p["local_family"] == family, "PACKET_LOCAL_FAMILY")
        require(p["local_address"] in (("127.0.0.1", "0.0.0.0") if family == 4 else ("::1", "::")), "PACKET_LOCAL_ADDRESS")
        c, w, so = s["CONNECT"], s["WAIT_WRITABLE"], s["SO_ERROR"]
        pending = c["wsa_error"] in (10035, 10036, 10037)
        denied = not udp and c["attempted"] and c["return"] == -1 and pending and w["attempted"] and w["return"] > 0 and so["attempted"] and so["return"] == 0 and p["socket_error"] == 10013 and (kind, failure, origin, error) == ("API_ERROR", "SO_ERROR", "SO_ERROR_VALUE", 10013)
        require(p["local_address"] not in ("0.0.0.0", "::") or not p["local_port"] or denied, "PACKET_WILDCARD")
        connected = c["attempted"] and (c["return"] == 0 or not udp and pending and w["attempted"] and w["return"] > 0 and so["attempted"] and so["return"] == 0 and not p["socket_error"])
        require(not connected or p["local_port"] != 0, "PACKET_CONNECTED_ZERO_PORT")
    else:
        require(not p["local_family"] and not p["local_port"] and p["local_address"] == "NONE", "PACKET_MISSING_LOCAL")
    complete = (not socket or s["LOCAL_NAME"]["return"] == 0) and (not socket or s["SOCKET_CLOSE"]["return"] == 0) and (not winsock or s["WSA_CLEANUP"]["return"] == 0)
    return {"kind": kind, "stage": failure, "wsa_error": error, "error_source": origin,
            "diagnostics_complete": complete, "exit_code": 3 if not complete else 0 if kind == "SUCCESS" else 1,
            "expected_block": complete and kind == "API_ERROR" and error == 10013 and
            (failure in ("CONNECT", "SEND", "RECV") and origin == "WSA_LAST_ERROR" or failure == "SO_ERROR" and origin == "SO_ERROR_VALUE")}


def format_packet(p, a):
    lines = ["CNG_PROBE_DIAGNOSTICS=V2 identity=" + p["identity"], "endpoint=" + ENDPOINTS[p["endpoint"]],
             "result={kind} stage={stage} wsa_error={wsa_error} error_source={error_source} exit_code={exit_code}".format(**a),
             f'socket_raw={p["socket_raw"]:016X}',
             "local_family={local_family} local_address={local_address} local_port={local_port} local_scope={local_scope}".format(**p),
             f'so_error={p["socket_error"]} ack_match={int(p["ack_match"])} elapsed_ms={p["elapsed_ms"]} diagnostic_complete={int(a["diagnostics_complete"])}']
    for stage in STAGES:
        r = p["stages"][stage]
        lines.append(f'stage={stage} attempted={int(r["attempted"])} return={r["return"]} wsa_error={r["wsa_error"]} elapsed_ms={r["elapsed_ms"]}')
    return ("\n".join(lines) + "\nattribution_proved=0 production_authorized=0\n").encode("ascii")


def parse_packet(raw):
    normalized = lf_packet(raw)
    lines = normalized.decode("ascii").splitlines()
    require(len(lines) == 20, "PACKET_LINES")
    first = fields(lines[0], ("CNG_PROBE_DIAGNOSTICS", "identity"))
    require(first["CNG_PROBE_DIAGNOSTICS"] == "V2" and first["identity"] in ("TARGET", "NONTARGET"), "PACKET_VERSION_IDENTITY")
    ep = fields(lines[1], ("endpoint",))["endpoint"]
    require(ep in ENDPOINTS, "PACKET_ENDPOINT")
    socket = fields(lines[3], ("socket_raw",))["socket_raw"]
    require(re.fullmatch(r"[A-F0-9]{16}", socket) is not None, "PACKET_SOCKET_HEX")
    local = fields(lines[4], ("local_family", "local_address", "local_port", "local_scope"))
    summary = fields(lines[5], ("so_error", "ack_match", "elapsed_ms", "diagnostic_complete"))
    p = {"identity": first["identity"], "endpoint": ENDPOINTS.index(ep), "socket_raw": int(socket, 16),
         "local_family": uint(local["local_family"], 6), "local_address": local["local_address"],
         "local_port": uint(local["local_port"], 65535), "local_scope": uint(local["local_scope"], 0xFFFFFFFF),
         "socket_error": uint(summary["so_error"], 65535), "ack_match": bool(uint(summary["ack_match"], 1)),
         "elapsed_ms": uint(summary["elapsed_ms"]), "stages": {}}
    require(len(p["local_address"]) <= 9, "PACKET_ADDRESS_SIZE")
    for stage, line in zip(STAGES, lines[6:19]):
        values = fields(line, ("stage", "attempted", "return", "wsa_error", "elapsed_ms"))
        require(values["stage"] == stage, "PACKET_STAGE_ORDER")
        returned = -1 if values["return"] == "-1" else uint(values["return"], 65535)
        p["stages"][stage] = {"attempted": bool(uint(values["attempted"], 1)), "return": returned,
                               "wsa_error": uint(values["wsa_error"], 65535), "elapsed_ms": uint(values["elapsed_ms"])}
    a = assess_packet(p)
    require(format_packet(p, a) == normalized, "PACKET_PARSE_FORMAT_MISMATCH")
    return p, a, normalized


def parse_tail(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 12288 and raw.endswith(b"\n") and
            all(byte == 10 or 32 <= byte <= 126 for byte in raw), "TAIL_ASCII_LF")
    lines = raw.decode("ascii").splitlines()
    require(len(lines) == len(TAIL_FIELDS), "TAIL_LINE_COUNT")
    values = {}
    for key, line in zip(TAIL_FIELDS, lines):
        require(line.startswith(key + "="), "TAIL_FIELD_ORDER")
        value = line[len(key) + 1:]
        if key in BOOL_TAIL:
            value = bool(uint(value, 1))
        elif key in SIGNED_TAIL:
            value = sint(value)
        elif key not in ("schema", "execution_nonce", "identity", "endpoint", "socket_raw", "canonical_packet_lf_hex"):
            value = uint(value, 0xFFFFFFFF if key in ("process_id", "tail_query_count", "tail_api_wsa_error") else 0xFFFFFFFFFFFFFFFF)
        values[key] = value
    require(values["schema"] == "CNG_UDP_TAIL_V1" and nonce_value(values["execution_nonce"]), "TAIL_SCHEMA_NONCE")
    require(values["process_id"] > 0 and values["process_created_filetime"] > 0 and
            values["identity"] in ("TARGET", "NONTARGET") and values["endpoint"] in (ENDPOINTS[2], ENDPOINTS[4]) and
            re.fullmatch(r"[A-F0-9]{16}", values["socket_raw"]) is not None, "TAIL_IDENTITY")
    nested = unhex(values["canonical_packet_lf_hex"], 4096)
    require(len(nested) == values["canonical_packet_lf_bytes"] and b"\r" not in nested, "TAIL_CANONICAL_PACKET")
    p, a, canonical_lf = parse_packet(nested)
    require(canonical_lf == nested and p["identity"] == values["identity"] and
            ENDPOINTS[p["endpoint"]] == values["endpoint"] and f'{p["socket_raw"]:016X}' == values["socket_raw"], "TAIL_PACKET_IDENTITY")
    require(values["strict_verdict_changed"] is False and values["production_authorized"] is False, "TAIL_FALSE_CLAIMS")
    return values, p, a, nested


def assess_tail(t, p, a):
    available = t["tail_attempted"] and t["tail_api_return"] == 0 and t["tail_optlen_output"] == 4
    shape_ok = (t["tail_api_return"] == 0 and t["tail_api_wsa_error"] == 0 or
                t["tail_api_return"] == -1 and 1 <= t["tail_api_wsa_error"] <= 65535)
    ticks = [t[key] for key in ("exchange_started_tick", "exchange_finished_tick", "tail_started_tick", "tail_finished_tick", "close_before_tick")]
    utc = [t[key] for key in ("exchange_started_filetime", "exchange_finished_filetime", "tail_started_filetime", "tail_finished_filetime", "close_before_filetime")]
    clocks = ticks == sorted(ticks) and utc == sorted(utc) and all(value >= t["process_created_filetime"] and value > 0 for value in utc) and ticks[-1] - ticks[0] <= p["elapsed_ms"]
    capture = (t["exchange_attempted"] and t["close_reached"] and t["tail_attempted"] and t["tail_query_count"] == 1 and
               t["tail_value_initial"] == -2147483647 and t["tail_optlen_input"] == 4 and
               t["tail_optlen_output"] == 4 and shape_ok and t["tail_value_available"] == available and clocks and
               p["stages"]["SOCKET"]["attempted"] and p["stages"]["SOCKET"]["return"] == 0 and
               p["stages"]["SOCKET_CLOSE"]["attempted"]  )
    valid = capture and available and 0 <= t["tail_value_raw"] <= 65535
    return {"capture_complete": bool(capture), "value_available": bool(available), "value_valid": bool(valid),
            "api_failure": t["tail_attempted"] and t["tail_api_return"] == -1,
            "socket_option_value": t["tail_value_raw"] if valid else None, "raw_value": t["tail_value_raw"],
            "api_return": t["tail_api_return"], "api_wsa_error": t["tail_api_wsa_error"],
            "original_primary": dict(a), "strict_verdict_changed": False}


PROBE_RECORD_FIELDS = ("phase", "invocation", "pid", "creation_filetime", "started_filetime", "finished_filetime", "exit", "output_bytes", "output_length_valid", "output_complete", "output_truncated", "output_partial", "process_timed_out", "primary_error", "cleanup_error", "primary_label_hex", "output_hex")


def parse_native_records(stdout):
    require(type(stdout) is bytes and 0 < len(stdout) <= 1048576, "NATIVE_STDOUT_SIZE")
    require(not re.search(rb"\r(?!\n)", stdout), "NATIVE_BARE_CR")
    lines = [line for line in stdout.splitlines() if line.startswith(b"A750P0_DIAGNOSTIC_V4_PROBE ")]
    require(len(lines) == 30, "NATIVE_EXACT_30_RECORDS")
    result, identities = {}, set()
    for expected_index, raw in enumerate(lines):
        line = raw.decode("ascii")
        values = fields(line[len("A750P0_DIAGNOSTIC_V4_PROBE "):], PROBE_RECORD_FIELDS)
        row = {key: uint(value) for key, value in values.items() if key not in ("primary_label_hex", "output_hex")}
        index = row["invocation"]
        require(index == expected_index and index not in result and row["phase"] == index // 10, "NATIVE_INVOCATION")
        packet_raw = unhex(values["output_hex"], 4096)
        label = unhex(values["primary_label_hex"], 127)
        require(row["output_bytes"] == len(packet_raw) > 0 and row["output_length_valid"] == 1 and row["output_complete"] == 1 and
                row["output_truncated"] == row["output_partial"] == row["process_timed_out"] == 0, "NATIVE_PACKET_EOF")
        require(row["primary_error"] == row["cleanup_error"] == 0 and label == b"", "NATIVE_PRIMARY_CLEANUP")
        pid, created = row["pid"], row["creation_filetime"]
        require(0 < pid <= 0xFFFFFFFF and created > 0 and created <= row["started_filetime"] <= row["finished_filetime"] and
                (pid, created) not in identities, "NATIVE_PROCESS_WINDOW")
        identities.add((pid, created))
        p, a, packet_lf = parse_packet(packet_raw)
        require(p["identity"] == ("TARGET" if index % 2 == 0 else "NONTARGET") and p["endpoint"] == (index % 10) // 2, "NATIVE_PLANNED_IDENTITY")
        require(row["exit"] == a["exit_code"] and a["diagnostics_complete"], "NATIVE_EXIT_DIAGNOSTICS")
        expected_success = index // 10 != 1 or index % 2 == 1 or (index % 10) // 2 == 0
        matched = a["kind"] == "SUCCESS" if expected_success else a["expected_block"]
        result[index] = {"record": row, "packet": p, "assessment": a, "raw_packet": packet_raw,
                         "canonical_packet": packet_lf, "strict_matched": bool(matched)}
    require(set(result) == set(range(30)), "NATIVE_INVOCATION_SET")
    return result


def captured_files(container, *, schema, nonce, maximum, expected_names=None, request_hash=None, tail=False):
    keys = {"Schema", "ExecutionNonce", "PerFileLimitBytes", "TotalLimitBytes", "TotalCapturedBytes", "Files", "Complete", "Error", "ReadAttempted", "PacketEvidence"} if tail else {"Schema", "RequestSha256", "OperationNonce", "PerFileLimitBytes", "TotalLimitBytes", "TotalCapturedBytes", "Files", "Complete"}
    shape(container, keys, "RAW_CONTAINER")
    require(container["Schema"] == schema and container["Complete"] is True and
            container["ExecutionNonce" if tail else "OperationNonce"] == nonce, "RAW_BINDING")
    if tail:
        require(container["ReadAttempted"] is True and container["Error"] is None, "RAW_READ_COMPLETE")
    elif request_hash is not None:
        require(container["RequestSha256"] == request_hash, "RAW_REQUEST_BINDING")
    require(integer(container["PerFileLimitBytes"], 1, maximum) and type(container["Files"]) is list, "RAW_LIMITS")
    rows = container["Files"]
    limit = container["PerFileLimitBytes"]
    require(integer(container["TotalLimitBytes"]) and container["TotalLimitBytes"] == len(rows) * limit, "RAW_TOTAL_LIMIT")
    result, total = {}, 0
    for row in rows:
        keys = {"Name", "State", "ObservedBytes", "CapturedBytes", "CapturedSha256", "ContentBase64", "Partial", "Truncated", "Error"}
        if not tail:
            keys.add("ObservedBytesAfter")
        shape(row, keys, "RAW_FILE")
        name = row["Name"]
        require(type(name) is str and re.fullmatch(r"(?:build\\)?[A-Za-z0-9_.-]+", name) is not None and name not in result, "RAW_FILE_NAME")
        raw = decode64(row["ContentBase64"], limit)
        require(row["State"] == "Captured" and row["Partial"] is False and row["Truncated"] is False and row["Error"] is None and
                integer(row["CapturedBytes"]) and row["CapturedBytes"] == len(raw) and integer(row["ObservedBytes"]) and
                row["ObservedBytes"] == len(raw) and row["CapturedSha256"] == digest(raw), "RAW_FILE_BYTES")
        if not tail:
            require(integer(row["ObservedBytesAfter"]) and row["ObservedBytesAfter"] == len(raw), "RAW_CHANGED_LENGTH")
        result[name] = raw
        total += len(raw)
    require(integer(container["TotalCapturedBytes"]) and container["TotalCapturedBytes"] == total, "RAW_TOTAL_BYTES")
    if expected_names is not None:
        require(set(result) == set(expected_names), "RAW_EXACT_FILE_SET")
    if tail:
        require(limit == 12288 and len(result) == 12 and container["TotalLimitBytes"] == 147456 and list(result) == sorted(result), "TAIL_RAW_EXACT_LIMITS_ORDER")
    return result


def validate_containment(command, *, build=False):
    shape(command, {"Started", "ProcessId", "CreationFileTime", "ExitCode", "TimedOut", "ContainmentVerified", "PrimaryError", "CleanupErrors", "ResidualProcesses"}, "COMMAND")
    require(command["Started"] is True and command["ContainmentVerified"] is True and command["TimedOut"] is False and
            command["PrimaryError"] is None and command["CleanupErrors"] == [] and command["ResidualProcesses"] is None and
            integer(command["ProcessId"], 1, 0xFFFFFFFF) and integer(command["CreationFileTime"], 1) and
            integer(command["ExitCode"], 0, 0xFFFFFFFF), "COMMAND_CONTAINMENT_EOF")
    if build:
        require(command["ExitCode"] == 0, "BUILD_EXIT")


def file_identity(row):
    shape(row, {"Role", "Kind", "Path", "Bytes", "Sha256"}, "FILE_IDENTITY")
    require(type(row["Role"]) is str and type(row["Kind"]) is str and integer(row["Bytes"], 1, 33554432) and
            hash_value(row["Sha256"]) and type(row["Path"]) is str, "FILE_IDENTITY_FIELDS")
    p = PureWindowsPath(row["Path"])
    require(p.drive == "C:" and p.is_absolute() and str(p) == row["Path"] and ".." not in p.parts and
            ":" not in row["Path"][2:] and not re.search(r"[\x00-\x1f]", row["Path"]), "FILE_IDENTITY_PATH")
    return p



def verify_native_safety(stdout, records, native_exit):
    lines = stdout.decode("ascii").splitlines()
    primary = [line for line in lines if line.startswith("A750P0_DIAGNOSTIC_V4_PRIMARY=")]
    require(len(primary) == 1, "NATIVE_SAFETY_SUMMARY")
    names = ("A750P0_DIAGNOSTIC_V4_PRIMARY", "CLEANUP_FLAGS", "observation_safety_flags", "active_attempted", "final_observer_attempted", "recovery_admissible", "active_elapsed_verified")
    values = {key: uint(value) for key, value in fields(primary[0], names).items()}
    require(values["CLEANUP_FLAGS"] == values["observation_safety_flags"] == 0 and all(values[key] == 1 for key in names[3:]), "NATIVE_SAFETY_FLAGS")
    phase_names = ("A750P0_DIAGNOSTIC_V4_PHASE", "count", "completed", "observations_complete", "worker_error", "supervisor_error", "cleanup_error", "close_attempted", "close_completed", "close_error", "transaction_abort_error", "primary", "observation_stop_label_hex")
    phases = [line for line in lines if line.startswith("A750P0_DIAGNOSTIC_V4_PHASE=")]
    require(len(phases) == 3, "NATIVE_PHASE_COUNT")
    phase_matches = []
    for index, line in enumerate(phases):
        row = fields(line, phase_names)
        require(uint(row[phase_names[0]]) == index and row["count"] == "10" and row["observations_complete"] == "1" and row["completed"] in ("0", "1") and row["observation_stop_label_hex"] == "" and all(row[key] == "0" for key in ("worker_error", "supervisor_error", "cleanup_error", "close_error", "transaction_abort_error")), "NATIVE_PHASE_SAFETY")
        if index == 1:
            require(row["close_attempted"] == row["close_completed"] == "1", "NATIVE_EXPLICIT_CLOSE")
        matched = all(record["strict_matched"] for invocation, record in records.items() if invocation // 10 == index)
        phase_matches.append(matched)
        require(row["completed"] == str(int(matched)) and row["primary"] ==
                ("" if matched else "A750P0_OBSERVATION_BEHAVIOR_MISMATCH"), "NATIVE_PHASE_BEHAVIOR")
    # The frozen pipeline cannot start the active phase after a baseline
    # mismatch. With all three complete, safe phases, its first latched error
    # is Active (4), Recovered (8), or None (0).
    require(phase_matches[0], "NATIVE_BASELINE_BEHAVIOR")
    expected_primary = 4 if not phase_matches[1] else 8 if not phase_matches[2] else 0
    require(values["A750P0_DIAGNOSTIC_V4_PRIMARY"] == expected_primary, "NATIVE_PRIMARY_BEHAVIOR")
    matched = all(record["strict_matched"] for record in records.values())
    behavior = [line for line in lines if line.startswith("A750P0_DIAGNOSTIC_V4_BEHAVIOR_MATRIX_MATCHED=")]
    require(behavior == ["A750P0_DIAGNOSTIC_V4_BEHAVIOR_MATRIX_MATCHED=" + str(int(matched))], "NATIVE_BEHAVIOR_SUMMARY")
    require(native_exit != 3 or matched, "NATIVE_EXIT_BEHAVIOR")
    # These observed gates are checked as raw text. This is not a new proof of
    # six-key correctness, listener authenticity or a runtime OS deadline.
    return values


TRANSPORT_KEYS = {"PSComputerName", "RunspaceId", "PSShowComputerName"}


def read_return(raw):
    original = read_json(raw)
    present = set(original) & TRANSPORT_KEYS
    transport = None
    if present:
        require(present == TRANSPORT_KEYS and set(original) == COMMON_RESULT_KEYS | TRANSPORT_KEYS, "REMOTING_EXACT_FIELDS")
        transport = {key: original[key] for key in sorted(TRANSPORT_KEYS)}
        require(transport["PSComputerName"] == "CNG-A7-Disposable-Offline-20261028" and transport["PSShowComputerName"] is True and
                type(transport["RunspaceId"]) is str and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", transport["RunspaceId"]) is not None and
                transport["RunspaceId"] != "00000000-0000-0000-0000-000000000000", "REMOTING_IDENTITY")
    projected = {key: value for key, value in original.items() if key not in TRANSPORT_KEYS}
    shape(projected, COMMON_RESULT_KEYS, "RETURN_GUEST_FIELDS")
    projection = {"schema": "CNG_A750P0_UDP_TAIL_REMOTING_PROJECTION_V1", "transport_present": transport is not None,
                  "transport_fields": transport, "raw_return_sha256": digest(raw), "raw_return_bytes": len(raw),
                  "guest_projection_canonical_sha256": digest(canonical(projected)),
                  "native_canonical_sha256": digest(canonical(projected["Native"])), "native_modified": False,
                  "guest_saved_bytes_read": False}
    return projected, projection

def verify_capture_bytes(raw_result, nonce):
    require(nonce_value(nonce), "EXECUTION_NONCE")
    result, projection = read_return(raw_result)
    shape(result, COMMON_RESULT_KEYS, "EXECUTE_RESULT")
    file_identity(result["ResultFileIdentity"])
    require(result.get("Schema") == RESULT_SCHEMA and result.get("Mode") == "Execute" and result.get("ExecutionNonce") == nonce and
            result.get("AuditPolicyChanged") is False and result.get("ProductionAuthorized") is False and
            result.get("StrictVerdictChanged") is False and result.get("AutomaticRetryCount") == 0 and
            type(result.get("AutomaticRetryCount")) is int and result.get("RequiresExactVmEmergencyOff") is False and
            result.get("PostGuestGuardPassed") is True and result["PrimaryError"] is None and result["CleanupErrors"] == [], "EXECUTE_ENVELOPE")
    # Guest syntax/capture booleans are prerequisites; no association verdict is
    # accepted from them. This reviewer reconstructs every original record.
    require(result.get("TailRawCaptureComplete") is True and result.get("TailCaptureComplete") is False and
            result.get("TailAssociationComplete") is False and result.get("TailValuesAvailable") is None and
            result.get("NeedsOfflineReview") is True, "GUEST_RAW_ONLY_BOUNDARY")
    native = result.get("Native")
    validate_native_envelope(native, "Execute")
    require(result["ExecutionRequested"] is True and result["ExecutionCommandStarted"] is True and result["ToolExecutionCount"] is None, "EXECUTION_FLAGS_COUNTS")
    require(result["ToolsBuildOnlyCompleted"] is False and result["BuildOnlyCompleted"] is False, "EXECUTE_BUILD_FLAGS")
    require(type(native) is dict and native.get("Schema") == "CNG_A750P0_DIAGNOSTIC_V4_GUEST_OPERATION_RESULT_V1" and
            native.get("Mode") == "Execute" and native.get("ExecutionNonce") == nonce and
            native.get("RequiresExactVmEmergencyOff") is False and native.get("ProductionAuthorized") is False and
            native.get("AuditPolicyChanged") is False and native.get("PostGuestGuardPassed") is True and
            native.get("PrimaryError") is None and native.get("CleanupErrors") == [], "NATIVE_ENVELOPE")
    validate_containment(native.get("Command"))
    require(canonical(result.get("Command")) == canonical(native["Command"]) and result.get("Classification") == native.get("Classification") and canonical(result["RawTextEvidence"]) == canonical(native["RawTextEvidence"]) and canonical(result["Artifacts"]) == canonical(native["Artifacts"]), "NATIVE_NOT_PROJECTED_AWAY")
    expected_classification = {2: "DIAGNOSTIC_FAILED_CONTAINED", 3: "BEHAVIOR_MATCHED_INCONCLUSIVE"}.get(native["Command"]["ExitCode"])
    require(expected_classification is not None and native.get("Classification") == expected_classification, "NATIVE_CLASSIFICATION")
    original = captured_files(native.get("RawTextEvidence"), schema="CNG_A750P0_DIAGNOSTIC_V4_INLINE_TEXT_V1", nonce=nonce,
                              maximum=2097152, request_hash=native.get("RequestSha256"))
    require("candidate.stdout.txt" in original and "candidate.stderr.txt" in original and original["candidate.stderr.txt"] == b"", "NATIVE_STDOUT_STDERR")
    records = parse_native_records(original["candidate.stdout.txt"])
    verify_native_safety(original["candidate.stdout.txt"], records, native["Command"]["ExitCode"])
    tails = captured_files(result.get("TailRawEvidence"), schema="CNG_A750P0_UDP_TAIL_INLINE_RAW_V1", nonce=nonce, maximum=12288, tail=True)
    by_identity = {(row["record"]["pid"], row["record"]["creation_filetime"]): index for index, row in records.items()}
    associated, reports, projections = set(), [], {}
    require(type(result["TailPacketEvidence"]) is list and len(result["TailPacketEvidence"]) == 12 and canonical(result["TailPacketEvidence"]) == canonical(result["TailRawEvidence"]["PacketEvidence"]), "TAIL_GUEST_PROJECTION_SET")
    for row in result["TailPacketEvidence"]:
        shape(row, {"Name", "ProcessId", "ProcessCreatedFileTime", "Identity", "Endpoint", "CanonicalPacketLfBytes", "CanonicalPacketLfSha256", "RawPacketCapturedBytes", "RawPacketCapturedSha256"}, "TAIL_GUEST_PROJECTION")
        require(type(row["Name"]) is str and row["Name"] not in projections, "TAIL_GUEST_PROJECTION_NAME")
        projections[row["Name"]] = row
    for name, raw in tails.items():
        t, packet, a, nested = parse_tail(raw)
        identity = (t["process_id"], t["process_created_filetime"])
        require(t["execution_nonce"] == nonce and name == f"udp-tail-{identity[0]}-{identity[1]}.txt", "TAIL_FILENAME_NONCE")
        require(identity in by_identity, "TAIL_UNKNOWN_PROCESS")
        index = by_identity[identity]
        require(index in UDP_INVOCATIONS and index not in associated, "TAIL_UNIQUE_UDP_ASSOCIATION")
        associated.add(index)
        old = records[index]
        r = old["record"]
        require(nested == old["canonical_packet"] and packet == old["packet"], "TAIL_ORIGINAL_PACKET_BINDING")
        times = [t[key] for key in ("exchange_started_filetime", "exchange_finished_filetime", "tail_started_filetime", "tail_finished_filetime", "close_before_filetime")]
        require(all(r["started_filetime"] <= stamp <= r["finished_filetime"] for stamp in times), "TAIL_OWN_PROCESS_WINDOW")
        expected_projection = {"Name": name, "ProcessId": str(identity[0]), "ProcessCreatedFileTime": str(identity[1]), "Identity": t["identity"], "Endpoint": t["endpoint"], "CanonicalPacketLfBytes": len(nested), "CanonicalPacketLfSha256": digest(nested), "RawPacketCapturedBytes": len(old["raw_packet"]), "RawPacketCapturedSha256": digest(old["raw_packet"])}
        require(name in projections and canonical(projections[name]) == canonical(expected_projection), "TAIL_GUEST_PROJECTION_BYTES")
        assessment = assess_tail(t, packet, a)
        require(assessment["capture_complete"], "TAIL_CAPTURE_INCOMPLETE")
        reports.append({"invocation": index, "name": name, "process_id": identity[0], "process_created_filetime": identity[1],
                        "identity": t["identity"], "endpoint": t["endpoint"], "socket_raw": t["socket_raw"],
                        "sidecar_bytes": len(raw), "sidecar_sha256": digest(raw),
                        "raw_packet_captured_bytes": len(old["raw_packet"]), "raw_packet_captured_sha256": digest(old["raw_packet"]),
                        "canonical_packet_lf_bytes": len(nested), "canonical_packet_lf_sha256": digest(nested),
                        "original_strict_matched": old["strict_matched"], **assessment})
    require(associated == set(UDP_INVOCATIONS), "TAIL_EXACT_12_MAPPING")
    strict = sum(row["strict_matched"] for row in records.values())
    failed = [index for index, row in sorted(records.items()) if not row["strict_matched"]]
    # Evidence acceptance does not entail strict success, and never assumes the
    # new run reproduced historical 28/30 or any particular tail value.
    return {"schema": CAPTURE_SCHEMA, "execution_nonce": nonce, "host_return_bytes": len(raw_result), "host_return_sha256": digest(raw_result),
            "actual_guest_saved_identity": result.get("ResultFileIdentity"), "original_native": native,
            "transport_projection": projection,
            "guest_outer_primary_error": result["PrimaryError"], "guest_outer_cleanup_errors": result["CleanupErrors"],
            "native_stdout_sha256": digest(original["candidate.stdout.txt"]), "native_exit": native["Command"]["ExitCode"],
            "native_classification": native["Classification"], "original_probe_count": 30,
            "original_strict_matched": strict, "original_strict_failed_invocations": failed,
            "original_strict_phase_counts": [sum(row["strict_matched"] for index, row in records.items() if index // 10 == phase) for phase in range(3)],
            "tail_capture_complete": True, "tail_association_complete": True, "tail_count": 12,
            "tail_values_available": sum(row["value_available"] for row in reports), "tail_values_valid": sum(row["value_valid"] for row in reports),
            "tails": sorted(reports, key=lambda row: row["invocation"]), "strict_verdict_changed": False,
            "parser_authority": "PYTHON_PORT_DIFFERENTIALLY_TESTED_AGAINST_FROZEN_CPP_PARSE_ASSESS_FORMAT",
            "guest_persisted_bytes_independently_read": False, "process_creation_wfp_attribution_proved": False,
            "production_authorized": False, "reviewer_executed_images": False, "reviewer_accessed_guest": False,
            "scope": "COPIED_RAW_CAPTURE_BINDING_ONLY_SEPARATE_BUILD_AND_HOST_RECOVERY_REVIEW_REQUIRED"}


def load_helpers():
    # Check helpers and their complete Python dependency closure before import.
    # No mutable allowlist or SOURCE_MANIFEST is edited/monkeypatched.
    for name, pin in HELPER_SHA256.items():
        require(digest(read(ROOT / name, 262144)) == pin, "HELPER_PIN:" + name)
    return (importlib.import_module("a750p0_diagnostic_coff_review"),
            importlib.import_module("a750p0_diagnostic_v4_stack_review"),
            importlib.import_module("a750p0_v3_link_review"))


INJECTION_FORBIDDEN = re.compile(r"^(?:VirtualAllocEx|VirtualProtectEx|WriteProcessMemory|ReadProcessMemory|SetThreadContext|GetThreadContext|QueueUserAPC|NtQueueApcThread|NtMapViewOfSection|NtWriteVirtualMemory|NtAllocateVirtualMemory|NtProtectVirtualMemory)", re.I)
PROCESS_FORBIDDEN = re.compile(r"^(?:Fwpm|Fwps|Audit|Reg|WinHttp|Internet|URLDownload|ShellExecute|WinExec|CreateProcess|CreateService|OpenSCManager|OpenService|StartService|ControlService|DeleteService|ChangeServiceConfig|TerminateProcess|OpenProcess|CreateRemoteThread|NtCreateThreadEx|RtlCreateUserThread)", re.I)
NATIVE_FILE_API = "NtSetInformationFile"
NATIVE_API_PATTERN = re.compile(r"^(?:Nt|Zw)[A-Z]")
DYNAMIC_LOADER_PATTERN = re.compile(r"^(?:LoadLibrary(?:Ex)?[AW]?|GetProcAddress|LdrLoadDll|LdrGetProcedureAddress)$", re.I)
FILE_API_ALLOWED = frozenset(("CreateFileW", "WriteFile", "FlushFileBuffers", "GetFileInformationByHandle", "GetFileInformationByHandleEx", "GetFileType", "GetFileAttributesW", "GetDriveTypeW", "GetFullPathNameW", "GetEnvironmentVariableW", "DuplicateHandle", "CloseHandle", "GetCurrentProcess", "GetCurrentProcessId", "GetProcessTimes"))
FILE_API_PATTERN = re.compile(r"^(?:CreateFile|ReadFile|WriteFile|DeleteFile|CopyFile|MoveFile|ReplaceFile|SetFile|GetFile|FlushFile|FindFirst|FindNext|CreateDirectory|RemoveDirectory|GetDriveType|GetFullPathName|GetEnvironmentVariable|SetEnvironmentVariable|DuplicateHandle|GetCurrentProcess|GetProcessTimes|CloseHandle)")
REQUIRED_PROBE = frozenset(("WSAStartup", "WSACleanup", "WSASocketW", "WSAGetLastError", "connect", "send", "recv", "getsockopt", "getsockname", "setsockopt", "closesocket", "ioctlsocket", "select", "GetCurrentProcessId", "GetProcessTimes", "GetCurrentProcess", "CreateFileW", "WriteFile", "FlushFileBuffers", "DuplicateHandle", NATIVE_FILE_API, "GetFileInformationByHandle", "GetDriveTypeW", "GetEnvironmentVariableW"))


def normalize_symbol(name):
    name = re.sub(r"^_+imp_", "", name.lstrip("@"), flags=re.I).lstrip("_@")
    return re.sub(r"@\d+$", "", name)


def coff_symbols(raw):
    """Own ordinary AMD64 structural/symbol gate permits exact new file APIs.

    The frozen old payload parser deliberately rejects DuplicateHandle. This
    independent decoder validates names/auxiliary records/regions/relocations;
    the pinned CompiledFrames decoder provides independent stack interpretation.
    No modified bytes are passed to the old parser and no allowlist is changed.
    """
    require(type(raw) is bytes and 20 <= len(raw) <= 134217728 and not raw.startswith(b"MZ"), "COFF_BYTES")
    machine, count, _, pointer, symbols, optional, flags = struct.unpack_from("<HHIIIHH", raw)
    require(machine == 0x8664 and 0 < count < 0x8000 and optional == 0 and not flags & 0x200A, "COFF_CONTAINER")
    header_end, symbol_end = 20 + 40 * count, pointer + 18 * symbols
    require(symbols > 0 and header_end <= pointer and symbol_end + 4 <= len(raw), "COFF_SYMBOL_BOUNDS")
    string_size = struct.unpack_from("<I", raw, symbol_end)[0]
    require(string_size >= 4 and symbol_end + string_size == len(raw) and (string_size == 4 or raw[-1] == 0), "COFF_STRING_BOUNDS")
    strings = raw[symbol_end:]
    def ascii_name(data):
        require(data and all(33 <= byte <= 126 for byte in data), "COFF_ASCII_NAME")
        return data.decode("ascii")
    def short(data):
        name, sep, rest = data.partition(b"\0")
        require(not sep or not rest.strip(b"\0"), "COFF_NAME_PADDING")
        return ascii_name(name)
    def long(offset):
        require(4 <= offset < len(strings), "COFF_LONG_NAME_OFFSET")
        end = strings.find(b"\0", offset)
        require(end >= 0, "COFF_LONG_NAME_END")
        return ascii_name(strings[offset:end])
    def name(data):
        return long(struct.unpack_from("<I", data, 4)[0]) if data[:4] == b"\0" * 4 else short(data)
    ranges, sections = [(0, header_end), (pointer, len(raw))], []
    def region(start, length):
        require(length > 0 and header_end <= start < start + length <= pointer, "COFF_REGION_BOUNDS")
        ranges.append((start, start + length))
    for i in range(count):
        encoded, virtual, address, size, data, reloc, line, reloc_count, line_count, characteristics = struct.unpack_from("<8sIIIIIIHHI", raw, 20 + i * 40)
        section_name = short(encoded)
        if section_name.startswith("/"):
            require(re.fullmatch(r"[1-9][0-9]*", section_name[1:]) is not None, "COFF_SECTION_NAME")
            section_name = long(int(section_name[1:]))
        require(virtual == address == 0 and not characteristics & 0x01000000, "COFF_SECTION_SHAPE")
        if size and data:
            region(data, size)
        elif size:
            require(bool(characteristics & 0x80), "COFF_MISSING_DATA")
        elif data:
            require(header_end <= data <= pointer, "COFF_EMPTY_DATA")
        if reloc_count:
            region(reloc, reloc_count * 10)
        else:
            require(reloc == 0, "COFF_EMPTY_RELOCS")
        if line_count:
            region(line, line_count * 6)
        else:
            require(line == 0, "COFF_EMPTY_LINES")
        sections.append((section_name, size, reloc, reloc_count, line, line_count))
    ranges.sort()
    require(all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:])), "COFF_OVERLAP")
    primary, names, aux_names, references = {}, [], [], []
    i = 0
    while i < symbols:
        offset = pointer + i * 18
        encoded, value, section, typ, storage, auxiliaries = struct.unpack_from("<8sIhHBB", raw, offset)
        symbol = name(encoded)
        require(-2 <= section <= count and i + auxiliaries < symbols and storage in (set(range(19)) | {100,101,102,103,104,105,107,255}), "COFF_SYMBOL_SHAPE")
        primary[i] = (symbol, section, typ, storage)
        names.append(symbol)
        auxiliary = raw[offset + 18:offset + 18 * (1 + auxiliaries)]
        # Screen all bounded printable runs to reject a capability hidden in an
        # auxiliary slot, including forged records skipped by auxiliary count.
        aux_names.extend(run.decode("ascii") for run in re.findall(rb"[\x21-\x7e]+", auxiliary))
        for aux_offset in range(0, len(auxiliary), 18):
            try:
                aux_names.append(name(auxiliary[aux_offset:aux_offset + 8]))
            except ValueError:
                pass
        if auxiliaries:
            if storage == 103:
                require(symbol == ".file" and section == -2 and value == typ == 0 and auxiliaries > 0, "COFF_FILE_AUX")
                filename, sep, padding = auxiliary.partition(b"\0")
                require(filename and (not sep or not padding.strip(b"\0")) and all(byte >= 32 for byte in filename), "COFF_FILE_AUX_PADDING")
            elif storage == 105:
                require(auxiliaries == 1 and section == value == 0 and typ in (0,32), "COFF_WEAK_AUX")
                target, search = struct.unpack_from("<II", auxiliary)
                require(search in (1,2,3,4) and auxiliary[8:] == b"\0" * 10, "COFF_WEAK_AUX_SHAPE")
                references.append(target)
            elif storage == 3 and section > 0 and value == typ == 0:
                require(auxiliaries == 1, "COFF_SECTION_AUX_COUNT")
                length, relocs, lines, _, associated, selection, reserved, high = struct.unpack("<IHHIHBBH", auxiliary)
                target = sections[section - 1]
                require(symbol == target[0] and length == target[1] and relocs == target[3] and lines == target[5] and selection <= 7 and not reserved and not high and associated <= count and (selection != 5 or associated > 0), "COFF_SECTION_AUX_SHAPE")
            elif storage == 2 and section > 0 and typ & 0x30 == 0x20:
                require(auxiliaries == 1, "COFF_FUNCTION_AUX_COUNT")
                tag, size, lines, following, unused = struct.unpack("<IIIIH", auxiliary)
                require(unused == 0 and value + size <= sections[section - 1][1], "COFF_FUNCTION_AUX_SHAPE")
                references.extend(x for x in (tag, following) if x)
                if lines:
                    target = sections[section - 1]
                    require(target[4] <= lines < target[4] + target[5] * 6 and (lines - target[4]) % 6 == 0, "COFF_FUNCTION_LINE")
            elif storage == 101 and symbol in (".bf", ".ef") and section > 0:
                require(auxiliaries == 1 and auxiliary[:4] == b"\0" * 4 and auxiliary[6:12] == b"\0" * 6 and auxiliary[16:] == b"\0" * 2, "COFF_FUNCTION_MARKER")
                following = struct.unpack_from("<I", auxiliary, 12)[0]
                if following:
                    references.append(following)
            else:
                fail("COFF_AUX_UNSUPPORTED")
        i += 1 + auxiliaries
    require(all(ref in primary for ref in references), "COFF_AUX_REFERENCE")
    for _, size, reloc, reloc_count, line, line_count in sections:
        for i in range(reloc_count):
            address, target, _ = struct.unpack_from("<IIH", raw, reloc + i * 10)
            require(address < size and target in primary, "COFF_RELOCATION_REFERENCE")
        for i in range(line_count):
            address, number = struct.unpack_from("<IH", raw, line + i * 6)
            require(number != 0 or address in primary, "COFF_LINE_REFERENCE")
    return names, aux_names, primary


IMAGE_ROLES = {
    "CNG-LabProbe-Diagnostic-V2-Target.exe": ("Target", "probe"),
    "CNG-LabProbe-Diagnostic-V2-NonTarget.exe": ("NonTarget", "probe"),
    "CNG-EndpointSnapshot-Diagnostic-V1.exe": ("Endpoint", "endpoint"),
    "CNG-A750P0-Diagnostic-V4.exe": ("Writer", "writer"),
    "udp-tail-fixture.exe": ("Fixture", "fixture"),
}


def parse_imports(raw, exports, expected_name, linked):
    require(type(raw) is bytes and len(raw) <= 1048576, "IMPORT_SIZE")
    text = raw.decode("utf-8-sig")
    require("Section contains the following imports:" in text, "IMPORT_SHAPE")
    targets = re.findall(r"^Dump of file (.+)$", text, re.M)
    require(len(targets) == 1 and PureWindowsPath(targets[0].strip()).name == expected_name, "IMPORT_TARGET")
    exported = linked.winsock_exports(exports.decode("utf-8-sig"))
    dlls, origins, current = set(), {}, None
    for line in text.splitlines():
        if line.strip().casefold().endswith(".dll"):
            entry = re.fullmatch(r"\s+([A-Za-z0-9_.-]+\.dll)\s*", line, re.I)
            require(entry is not None, "IMPORT_DLL_LINE")
            current = entry.group(1).casefold()
            dlls.add(current)
        named = re.fullmatch(r"\s+[0-9A-Fa-f]+\s+([A-Za-z_?][A-Za-z0-9_?@$]*)\s*", line)
        ordinal = re.fullmatch(r"\s+Ordinal\s+(\d+)\s*", line)
        symbol = named.group(1) if named else None
        if ordinal:
            names = exported.get(int(ordinal.group(1)), set())
            require(current == "ws2_32.dll" and len(names) == 1, "IMPORT_UNRESOLVED_ORDINAL")
            symbol = next(iter(names))
        elif line.strip().casefold().startswith("ordinal"):
            fail("IMPORT_MALFORMED_ORDINAL")
        if symbol:
            require(current is not None, "IMPORT_WITHOUT_DLL")
            origins.setdefault(symbol, set()).add(current)
    require(bool(dlls) and bool(origins), "IMPORTS_MISSING")
    return dlls, origins


def verify_compiled_image(image_raw, object_raw, imports_raw, exports_raw, *, name, kind, expected_import_path=None):
    require(name in IMAGE_ROLES and IMAGE_ROLES[name][1] == kind, "IMAGE_NAME_ROLE")
    coff, stack, linked = load_helpers()
    names, auxiliary, primary = coff_symbols(object_raw)
    parsed = stack.CompiledFrames(object_raw)
    for symbol in names + auxiliary:
        normalized = normalize_symbol(symbol)
        require(not INJECTION_FORBIDDEN.match(normalized), "COFF_INJECTION_SYMBOL:" + symbol)
        if NATIVE_API_PATTERN.match(normalized):
            require(kind == "probe" and normalized == NATIVE_FILE_API, "COFF_NATIVE_API:" + symbol)
        if kind == "probe":
            require(not DYNAMIC_LOADER_PATTERN.fullmatch(normalized), "COFF_DYNAMIC_LOADER:" + symbol)
        if kind != "writer":
            require(not PROCESS_FORBIDDEN.match(normalized), "COFF_FORBIDDEN_SYMBOL:" + symbol)
            if FILE_API_PATTERN.match(normalized):
                require(kind == "probe" and normalized in FILE_API_ALLOWED, "COFF_FILE_API:" + symbol)
            if kind in ("endpoint", "fixture"):
                require(not re.match(r"^(?:WSA|socket$|connect$|send|recv|getsock|setsock|select$|bind$|listen$|accept$|closesocket$)", normalized, re.I), "COFF_ROLE_SOCKET_API")
            if kind == "fixture":
                require(not re.match(r"^(?:GetExtended|GetAdapters|Sleep|WaitFor|CreateEvent|CreateFileMapping|MapViewOfFile)", normalized, re.I), "COFF_FIXTURE_API")
    if kind == "probe":
        native_imports = [(symbol, section, storage) for symbol, section, _, storage in primary.values()
                          if normalize_symbol(symbol) == NATIVE_FILE_API]
        require(native_imports and all(section == 0 and storage == 2 for _, section, storage in native_imports),
                "COFF_REQUIRED_NATIVE_IMPORT")
    # Endpoint has no new file capability and must also pass the unchanged old
    # complete payload decoder. Probe uses this independently scoped decoder.
    if kind in ("endpoint", "fixture"):
        coff.verify_payload_object(object_raw)
    linked.verify_pe(image_raw)
    dlls, origins = parse_imports(imports_raw, exports_raw, name, linked)
    if expected_import_path is not None:
        targets = re.findall(r"^Dump of file (.+)$", imports_raw.decode("utf-8-sig"), re.M)
        require(len(targets) == 1 and targets[0].strip() == expected_import_path, "IMPORT_GUEST_FULL_PATH")
    base = {"kernel32.dll", "kernelbase.dll", "advapi32.dll", "ucrtbase.dll", "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll"}
    allowed = linked.ALLOWED_DLLS if kind == "writer" else base | ({"ws2_32.dll", "ntdll.dll"} if kind == "probe" else {"iphlpapi.dll"} if kind == "endpoint" else set())
    require(all(dll in allowed or re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+-l1-1-0\.dll", dll) for dll in dlls), "IMPORT_DLL_ALLOWLIST")
    for symbol, modules in origins.items():
        normalized = normalize_symbol(symbol)
        require(not INJECTION_FORBIDDEN.match(normalized), "IMPORT_INJECTION")
        if NATIVE_API_PATTERN.match(normalized) or "ntdll.dll" in modules:
            require(kind == "probe" and normalized == NATIVE_FILE_API and modules == {"ntdll.dll"},
                    "IMAGE_NATIVE_API:" + symbol)
        if kind == "probe":
            require(not DYNAMIC_LOADER_PATTERN.fullmatch(normalized), "IMAGE_DYNAMIC_LOADER:" + symbol)
        if kind == "writer":
            require(not linked.FORBIDDEN_IMPORT.fullmatch(symbol), "WRITER_FORBIDDEN_IMPORT")
        elif PROCESS_FORBIDDEN.match(normalized):
            permitted_crt = (symbol == "TerminateProcess" and modules <= {"kernel32.dll", "kernelbase.dll"} or
                             symbol in ("_register_onexit_function", "_register_thread_local_exe_atexit_callback") and modules == {"api-ms-win-crt-runtime-l1-1-0.dll"})
            require(permitted_crt, "IMAGE_FORBIDDEN_IMPORT:" + symbol)
        if kind != "writer" and FILE_API_PATTERN.match(normalized):
            require((kind == "probe" and normalized in FILE_API_ALLOWED or normalized in {"GetCurrentProcessId", "GetCurrentProcess", "CloseHandle", "GetFileType"}) and modules <= {"kernel32.dll", "kernelbase.dll"}, "IMAGE_FILE_API")
    required = (REQUIRED_PROBE if kind == "probe" else frozenset(("GetExtendedTcpTable", "GetExtendedUdpTable")) if kind == "endpoint" else linked.REQUIRED_IMPORTS if kind == "writer" else frozenset())
    require(required <= set(origins), "IMAGE_REQUIRED_IMPORT:" + ",".join(sorted(required - set(origins))))
    for symbol in required:
        module = {"ntdll.dll"} if symbol == NATIVE_FILE_API else {"ws2_32.dll"} if symbol in REQUIRED_PROBE and (symbol.startswith("WSA") or symbol in ("connect", "send", "recv", "getsockopt", "getsockname", "setsockopt", "closesocket", "ioctlsocket", "select")) else {"fwpuclnt.dll"} if symbol.startswith("Fwpm") else {"iphlpapi.dll"} if symbol.startswith("GetExtended") else {"kernel32.dll", "kernelbase.dll"}
        require(origins[symbol] <= module, "IMAGE_IMPORT_ORIGIN:" + symbol)
    if kind == "writer":
        stack_report = stack.verify_v4_stack_budget(object_raw, image_raw)
    else:
        root_name = "wmain" if kind in ("probe", "endpoint") else "main"
        roots = [key for symbol, key in parsed.functions.items() if symbol == root_name]
        require(len(roots) == 1 and roots[0] in parsed.frames, "COMPILED_ENTRY_FRAME")
        pending, reached = list(roots), set()
        while pending:
            key = pending.pop()
            if key not in reached:
                reached.add(key)
                pending.extend(parsed.graph[key])
        if kind == "probe":
            legacy = [key for symbol, key in parsed.functions.items() if "CngUnusedLegacyProbeEntry" in symbol]
            require(not any(key in reached for key in legacy), "LEGACY_PROBE_ENTRY_REACHABLE")
            # The new tail/query publication must be retained in the compiled
            # translation unit; /O2 may inline these functions into wmain.
            require(any("RunUdpWithTail" in symbol or "CaptureTailSocketError" in symbol or "WriteTailSilently" in symbol for symbol in names), "NEW_PROBE_COMPILED_ROLE")
        reserve = stack.stack_reserve(image_raw)
        maximum, chain = parsed.longest_chain(roots[0])
        require(maximum + stack.UNMODELED_HEADROOM <= reserve, "COMPILED_STACK_BUDGET")
        stack_report = {"maximum_compiled_frame_chain": maximum, "chain": chain, "reserve": reserve,
                        "unmodeled_headroom": stack.UNMODELED_HEADROOM, "runtime_bound_proved": False}
    return {"name": name, "kind": kind, "bytes": len(image_raw), "sha256": digest(image_raw),
            "object_bytes": len(object_raw), "object_sha256": digest(object_raw), "symbol_count": len(primary),
            "fixed_stack_review": stack_report, "object_passed": True, "imports_passed": True,
            "pe_protections_passed": True, "images_executed": False,
            "linked_termination_capability_absent_proved": False, "specific_crt_caller_proved": False}


def verify_compiled_set(directory, manifest):
    shape(manifest, {"Schema", "Images"}, "COMPILED_SET")
    require(manifest["Schema"] == "CNG_A750P0_UDP_TAIL_COMPILED_SET_V1" and type(manifest["Images"]) is list and len(manifest["Images"]) == 5, "COMPILED_SET_SCHEMA")
    ordinary(directory, directory=True)
    exports = read(Path(directory) / "winsock-exports.txt", 1048576)
    images, seen, files = [], set(), set()
    for row in manifest["Images"]:
        shape(row, {"Role", "Name", "Object", "Imports", "Kind"}, "COMPILED_ROW")
        name = row["Name"]
        require(type(name) is str and name in IMAGE_ROLES and (row["Role"], row["Kind"]) == IMAGE_ROLES[name] and name not in seen, "COMPILED_ROLE_BINDING")
        seen.add(name)
        require(row["Object"] == name[:-4] + ".obj" and row["Imports"] == {"Target":"target-imports.txt", "NonTarget":"nontarget-imports.txt", "Endpoint":"endpoint-imports.txt", "Writer":"writer-imports.txt", "Fixture":"fixture-imports.txt"}[row["Role"]], "COMPILED_FILENAMES")
        require(not files.intersection((name, row["Object"], row["Imports"])), "COMPILED_SHARED_FILES")
        files.update((name, row["Object"], row["Imports"]))
        images.append(verify_compiled_image(read(Path(directory) / name, 33554432), read(Path(directory) / row["Object"], 134217728), read(Path(directory) / row["Imports"], 1048576), exports, name=name, kind=row["Kind"]))
    return {"schema": "CNG_A750P0_UDP_TAIL_COMPILED_REVIEW_V1", "images": images, "images_executed": False, "production_authorized": False}


def include_dependencies(name, raw):
    result = []
    for token in re.findall(rb'^\s*#\s*include\s+"([^"\r\n]+)"', raw, re.M):
        include = token.decode("ascii")
        require(not re.search(r"[\\:]", include) and not include.startswith("/"), "SOURCE_INCLUDE_ESCAPE")
        dependency = posixpath.normpath(posixpath.join(posixpath.dirname(name), include))
        require(not dependency.startswith("../") and dependency != "..", "SOURCE_INCLUDE_ESCAPE")
        result.append(dependency)
    return result


def verify_publication_source(probe, header):
    """Guard the reviewed native capability and ownership shape before compile.

    Literal source pins and compiled PE/COFF gates remain separate authorities;
    these finite checks reject substitutions that broaden this publication role.
    """
    compact = lambda raw: re.sub(rb"\s+", b"", re.sub(rb"/\*.*?\*/|//[^\r\n]*", b"", raw, flags=re.S))
    p, h = compact(probe), compact(header)
    require(p.count(b"NtSetInformationFile(") == 2 and
            b'extern"C"__declspec(dllimport)std::int32_tNTAPINtSetInformationFile(' in p and
            b"returnNtSetInformationFile(owned.pin.value,&owned.request.io,owned.request.bytes.data(),owned.request.length,native_publication::kFileRenameInformation);" in p,
            "SOURCE_STATIC_NATIVE_RENAME")
    require(not re.search(rb"\b(?:SetFileInformationByHandle|LoadLibrary(?:Ex)?[AW]?|GetProcAddress|LdrLoadDll|LdrGetProcedureAddress)\b", probe) and
            set(re.findall(rb"\b(?:Nt|Zw)[A-Z][A-Za-z0-9_]*\s*\(", probe)) == {b"NtSetInformationFile("},
            "SOURCE_NATIVE_CAPABILITY")
    require(b"FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr" in p and
            b"GENERIC_WRITE|DELETE|FILE_READ_ATTRIBUTES,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr" in p and
            b"DELETE|FILE_READ_ATTRIBUTES,FALSE,0" in p and
            b"FILE_SHARE_WRITE" not in p and b"FILE_SHARE_DELETE" not in p,
            "SOURCE_PUBLICATION_SHARING")
    require(b"sizeof(wchar_t)==2&&sizeof(HANDLE)==8" in p and
            b"sizeof(RenameInformationAmd64)==24" in h and
            b"offsetof(RenameInformationAmd64,ReplaceIfExists)==0" in h and
            b"offsetof(RenameInformationAmd64,RootDirectory)==8" in h and
            b"offsetof(RenameInformationAmd64,FileNameLength)==16" in h and
            b"offsetof(RenameInformationAmd64,FileName)==20" in h and
            b"sizeof(IoStatusBlockAmd64)==16" in h and
            b"kFileRenameInformation=10;" in h and b"kStatusSuccess=0;" in h and b"kStatusPending=0x103;" in h,
            "SOURCE_NATIVE_ABI")
    require(b"if(!CanonicalLeaf(leaf))returnfalse;" in h and
            b"bytes.fill(0);io=IoStatusBlockAmd64{};length=0;" in h and
            b"length=static_cast<std::uint32_t>(sizeof(RenameInformationAmd64))+nameBytes;" in h and
            b"if(!owner->request.Prepare(leaf))returnfalse;" in p,
            "SOURCE_NATIVE_LEAF_REQUEST")
    require(b"owner->directories=std::move(directories);owner->pin=std::move(pin);returnnative_publication::PublishOnce(std::move(owner)," in p and
            b"conststd::int32_tstatus=call(*owner);if(status==kStatusPending){(void)owner.release();returnfalse;}restore(*owner);returnstatus==kStatusSuccess;" in h,
            "SOURCE_NATIVE_PENDING_OWNERSHIP")


def source_manifest(source_root=ROOT, *, outer_pins):
    scope = importlib.import_module("a750p0_udp_tail_scope")
    checked = scope.report(check_source=True, root=source_root, outer_pins=outer_pins)
    require(checked["passed"] is True, "SOURCE_SCOPE_UNPASSED:" + ";".join(checked["findings"]))
    names = set(scope.FROZEN_SHA256) | set(scope.SUPPORT_SHA256) | set(scope.NEW_SHA256) | set(scope.OUTER_PIN_FILES)
    content = {name: read(Path(source_root) / name, 1048576) for name in names}
    # Fixed compilation include closure: writer 13, new Probe four, endpoint 3.
    production = {WRITER, *TOOL_SOURCES}
    pending, closure, binding_count = list(production), set(), 0
    while pending:
        name = pending.pop()
        if name in closure:
            continue
        require(name in content, "SOURCE_INCLUDE_UNMANIFESTED:" + name)
        closure.add(name)
        for dependency in include_dependencies(name, content[name]):
            if dependency == BINDINGS:
                require(name == WRITER, "SOURCE_BINDINGS_OWNER")
                binding_count += 1
            else:
                pending.append(dependency)
    require(binding_count == 1, "SOURCE_BINDINGS_INCLUDE_COUNT")
    require(set(TOOL_SOURCES) <= closure, "SOURCE_TOOL_CLOSURE")
    # These are exact reviewed source bytes. Guard the old entry macro and the
    # TCP dispatch independently of a misleading output filename.
    probe = content[PROBE]
    compact = re.sub(rb"\s+", b"", probe)
    require(b"#definewmainCngUnusedLegacyProbeEntry" in compact and b'#include"CNG-LabProbe-Diagnostic-V2.cpp"' in compact and
            b"#undefwmain" in compact and compact.count(b"CngUnusedLegacyProbeEntry") == 1 and
            b"if(udp)RunUdpWithTail(packet,capture);elseRun(packet);" in compact and
            probe.count(b"getsockopt(") == 1, "SOURCE_NEW_PROBE_ROLE")
    verify_publication_source(probe, content[TAIL_HEADER])
    records = {name: {"bytes": len(raw), "sha256": digest(raw)} for name, raw in sorted(content.items())}
    manifest = {"schema": "CNG_A750P0_UDP_TAIL_SOURCE_MANIFEST_V1", "sources": records,
                "compilation_closure": sorted(closure), "tool_source_names": list(TOOL_SOURCES),
                "writer_bindings": "NEW_ACTUAL_GUEST_TOOL_BYTES_HASH_AND_API_APPID", "legacy_packet_mutated": False}
    return manifest, content


def binding_bytes(tools):
    require(type(tools) is list and len(tools) == 3, "TOOL_BINDINGS_COUNT")
    lines = ["#pragma once", "// Exact offline Guest UDP tail diagnostic V1 bindings.", "namespace cng::p0::diagnostic_binding {"]
    for row, role in zip(tools[:2], ("Target", "NonTarget")):
        require(row["Role"] == role and hash_value(row["Sha256"]) and hash_value(row["AppIdSha256"]) and integer(row["AppIdBytes"], 2, 8192) and row["AppIdBytes"] % 2 == 0, "BINDING_VALUES")
        require(type(row["Path"]) is str and re.fullmatch(r"[A-Za-z0-9_.:\\-]+", row["Path"]) is not None, "BINDING_ASCII_PATH")
        path = row["Path"].replace("\\", "\\\\")
        lines.append(f'inline constexpr wchar_t k{role}Path[]=L"{path}";')
    for key, label in (("Sha256", "Sha256"), ("AppIdSha256", "AppIdSha256")):
        for row, role in zip(tools[:2], ("Target", "NonTarget")):
            lines.append(f'inline constexpr char k{role}{label}[]="{row[key]}";')
    for row, role in zip(tools[:2], ("Target", "NonTarget")):
        lines.append(f'inline constexpr unsigned int k{role}AppIdBytes={row["AppIdBytes"]};')
    return ("\r\n".join(lines + ["}"]) + "\r\n").encode("ascii")


NATIVE_RESULT_KEYS = {"Schema", "Mode", "RequestSha256", "BuildNonce", "ExecutionNonce", "ApprovalReference", "RequestRoot", "Before", "After", "PostGuestGuardPassed", "WinsockBefore", "WinsockAfter", "Utc", "PrimaryError", "CleanupErrors", "Command", "RawTextEvidence", "EvidenceDirectory", "ResultFileIdentity", "BuildOnlyCompleted", "ExecutionRequested", "ExecutionCommandStarted", "Classification", "RequiresExactVmEmergencyOff", "AutomaticRetryCount", "AuditPolicyChanged", "ProductionAuthorized", "WfpAttributionProved", "HardDeadlineProved", "Artifacts", "Toolchain"}
COMMON_RESULT_KEYS = {"Schema", "Mode", "BuildNonce", "ExecutionNonce", "RequestSha256", "RequestRoot", "ApprovalReference", "Sources", "Before", "After", "PostGuestGuardPassed", "Toolchain", "Artifacts", "ToolBindings", "AppIdQueries", "GeneratedBindings", "ToolsBuildOnlyCompleted", "BuildOnlyCompleted", "ExecutionRequested", "ExecutionCommandStarted", "ToolExecutionCount", "Command", "RawTextEvidence", "Native", "PrimaryError", "CleanupErrors", "Classification", "RequiresExactVmEmergencyOff", "EvidenceDirectory", "ResultFileIdentity", "TailRawEvidence", "TailPacketEvidence", "TailRawCaptureComplete", "TailCaptureComplete", "TailAssociationComplete", "TailValuesAvailable", "NeedsOfflineReview", "AutomaticRetryCount", "AuditPolicyChanged", "ProductionAuthorized", "StrictVerdictChanged"}
GUEST_LOCAL = r"C:\Users\Kleecat\AppData\Local"
FROZEN_WRITER_SOURCES = (WRITER, "a750p0_diagnostic_experiment.hpp", "a750p0_endpoint_drain.hpp", "a750p0_matrix.hpp", "a750p0_probe_diagnostics_v2.hpp", "a750p0_sixkey_recovery.hpp", "a750p0_endpoint_snapshot_v1_windows.hpp", "a750p0_endpoint_snapshot_v1.hpp", "a750p0_sixkey_recovery_windows.hpp", "a750p0_supervised_worker_windows.hpp", "a750p0_owned_listener_windows.hpp", "a750p0_event_attribution_windows.hpp", "a750p0_event_attribution.hpp")


def validate_native_envelope(native, mode):
    shape(native, NATIVE_RESULT_KEYS, "NATIVE_RESULT")
    require(mode in ("BuildOnly", "Execute") and native["Schema"] == "CNG_A750P0_DIAGNOSTIC_V4_GUEST_OPERATION_RESULT_V1" and
            native["Mode"] == mode, "NATIVE_MODE_SCHEMA")
    for key in ("RequiresExactVmEmergencyOff", "AuditPolicyChanged", "ProductionAuthorized", "WfpAttributionProved", "HardDeadlineProved"):
        require(native[key] is False, "NATIVE_FALSE_FLAG:" + key)
    require(native["PostGuestGuardPassed"] is True and native["PrimaryError"] is None and native["CleanupErrors"] == [] and
            integer(native["AutomaticRetryCount"]) and native["AutomaticRetryCount"] == 0, "NATIVE_ERRORS_COUNTS")
    require(native["BuildOnlyCompleted"] is (mode == "BuildOnly") and native["ExecutionRequested"] is (mode == "Execute") and
            native["ExecutionCommandStarted"] is (mode == "Execute"), "NATIVE_OPERATION_FLAGS")


def guest_facts(row):
    expected = {"Manufacturer": "Microsoft Corporation", "Model": "Virtual Machine", "ComputerName": "DESKTOP-PKUS0NG", "Build": "26300", "Sid": "S-1-5-21-3004590264-1843702673-2202981626-1001", "TimeZone": "China Standard Time"}
    shape(row, {*expected, "PhysicalNICs", "IsAdministrator", "Utc", "LocalTime"}, "GUEST_FACTS")
    require(all(row[key] == value and type(row[key]) is str for key, value in expected.items()) and integer(row["PhysicalNICs"]) and row["PhysicalNICs"] == 0 and row["IsAdministrator"] is True and type(row["Utc"]) is str and type(row["LocalTime"]) is str, "GUEST_FACTS_BINDING")


def validate_request(request, nonce, sources):
    shape(request, {"Schema", "BuildNonce", "ApprovalReference", "Sources", "V4Package", "ToolsReceipt"}, "REQUEST")
    require(request["Schema"] == REQUEST_SCHEMA and request["BuildNonce"] == nonce and type(request["ApprovalReference"]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._:/#-]{0,159}", request["ApprovalReference"]) is not None, "REQUEST_BINDING")
    expected = [{"Name": name, "Bytes": len(sources[name]), "Sha256": digest(sources[name])} for name in TOOL_SOURCES]
    require(canonical(request["Sources"]) == canonical(expected), "REQUEST_NEW_SOURCE_IDENTITY")


def tool_bindings(tools, artifacts=None):
    require(type(tools) is list and len(tools) == 3, "TOOL_COUNT")
    roots = set()
    for index, (row, (name, (role, _))) in enumerate(zip(tools, list(IMAGE_ROLES.items())[:3])):
        keys = {"Role", "Path", "Bytes", "Sha256"} | ({"AppIdBytes", "AppIdSha256"} if index < 2 else set())
        shape(row, keys, "TOOL")
        require(row["Role"] == role and type(row["Path"]) is str and integer(row["Bytes"], 1, 8388608) and hash_value(row["Sha256"]), "TOOL_IDENTITY")
        path = PureWindowsPath(row["Path"])
        require(len(path.parts) == 8 and str(path) == row["Path"] and str(path.parent.parent.parent) == GUEST_LOCAL and path.parts[-2] == "build" and path.name == name and path.parts[-3].startswith("CNG-A750P0-Diagnostic-Preparation-") and nonce_value(path.parts[-3][-32:]), "TOOL_GUEST_PATH")
        roots.add(str(path.parent))
        if index < 2:
            require(integer(row["AppIdBytes"], 2, 8192) and row["AppIdBytes"] % 2 == 0 and hash_value(row["AppIdSha256"]), "TOOL_APPID")
        if artifacts is not None:
            actual = artifacts[role + "Exe"]
            require(all(actual[key] == row[key] and type(actual[key]) is type(row[key]) for key in ("Path", "Bytes", "Sha256")), "TOOL_EXPORTED_IMAGE")
    require(len(roots) == 1 and tools[0]["Sha256"] != tools[1]["Sha256"] and tools[0]["AppIdSha256"] != tools[1]["AppIdSha256"], "TOOL_DISTINCT_IDENTITIES")
    return next(iter(roots))


def validate_generated(value, tools):
    shape(value, {"Bytes", "Sha256", "ContentBase64"}, "GENERATED_BINDINGS")
    raw = binding_bytes(tools)
    require(integer(value["Bytes"]) and value["Bytes"] == len(raw) and value["Sha256"] == digest(raw) and decode64(value["ContentBase64"], 16384) == raw, "GENERATED_BINDING_BYTES")
    return raw


def build_file_map(mode):
    if mode == "ToolsBuildOnly":
        expected = {}
        for name, (role, _) in list(IMAGE_ROLES.items())[:3]:
            expected.update({role + "Exe": (name, "build\\" + name), role + "Object": (name[:-4] + ".obj", "build\\" + name[:-4] + ".obj"), role + "Imports": (role.lower() + "-imports.txt", "build\\" + role.lower() + "-imports.txt")})
        expected["WinsockExports"] = ("winsock-exports.txt", "winsock-exports.txt")
        return expected
    return {"Exe": ("CNG-A750P0-Diagnostic-V4.exe", r"build\CNG-A750P0-Diagnostic-V4.exe"), "Object": ("CNG-A750P0-Diagnostic-V4.obj", r"build\CNG-A750P0-Diagnostic-V4.obj"), "Imports": ("writer-imports.txt", "writer-imports.txt"), "WinsockExports": ("winsock-exports.txt", "winsock-exports.txt")}


def verify_build(result_path, request_path, evidence_root, nonce, *, source_root=ROOT, outer_pins, tools_receipt_path=None, v4_request_path=None):
    require(nonce_value(nonce), "BUILD_NONCE")
    source_report, sources = source_manifest(source_root, outer_pins=outer_pins)
    source_hash = digest(canonical(source_report))
    request_raw, result_raw = read(request_path, 65536), read(result_path)
    request = read_json(request_raw)
    result, projection = read_return(result_raw)
    validate_request(request, nonce, sources)
    shape(result, COMMON_RESULT_KEYS, "BUILD_RESULT")
    mode = result["Mode"]
    require(mode in ("ToolsBuildOnly", "BuildOnly") and result["Schema"] == RESULT_SCHEMA and result["BuildNonce"] == nonce and result["ExecutionNonce"] == "" and
            result["RequestSha256"] == digest(request_raw) and result["RequestRoot"] == GUEST_LOCAL + "\\CNG-A750P0-UdpTail-Diagnostic-V1-Package-" + nonce and
            result["ApprovalReference"] == request["ApprovalReference"] and canonical(result["Sources"]) == canonical(request["Sources"]), "BUILD_RESULT_BINDING")
    for key in ("ExecutionRequested", "ExecutionCommandStarted", "RequiresExactVmEmergencyOff", "TailRawCaptureComplete", "TailCaptureComplete", "TailAssociationComplete", "NeedsOfflineReview", "AuditPolicyChanged", "ProductionAuthorized", "StrictVerdictChanged"):
        require(result[key] is False, "BUILD_FALSE_FLAG:" + key)
    require(result["PostGuestGuardPassed"] is True and result["PrimaryError"] is None and result["CleanupErrors"] == [] and
            result["TailRawEvidence"] is None and result["TailPacketEvidence"] == [] and result["TailValuesAvailable"] is None and
            integer(result["AutomaticRetryCount"]) and result["AutomaticRetryCount"] == 0 and integer(result["ToolExecutionCount"]) and result["ToolExecutionCount"] == 0, "BUILD_ERRORS_COUNTS")
    require(result["ToolsBuildOnlyCompleted"] is (mode == "ToolsBuildOnly") and result["BuildOnlyCompleted"] is (mode == "BuildOnly"), "BUILD_MODE_FLAGS")
    require(result["Classification"] == ("TOOLS_BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW" if mode == "ToolsBuildOnly" else "BUILD_ONLY_REQUIRES_HOST_IMPORT_REVIEW"), "BUILD_CLASSIFICATION")
    validate_containment(result["Command"], build=True)
    guest_facts(result["Before"])
    guest_facts(result["After"])
    saved = file_identity(result["ResultFileIdentity"])
    require(str(saved) == result["EvidenceDirectory"] + "\\result.json" and result["ResultFileIdentity"]["Role"] == "PersistedResult" and result["ResultFileIdentity"]["Kind"] == "Evidence", "GUEST_SAVED_RESULT")
    expected_outer = GUEST_LOCAL + ("\\CNG-A750P0-Diagnostic-Preparation-" if mode == "ToolsBuildOnly" else "\\CNG-A750P0-UdpTail-Diagnostic-V1-Build-") + nonce
    require(result["EvidenceDirectory"] == expected_outer, "BUILD_FRESH_STAGE")
    native = result if mode == "ToolsBuildOnly" else result["Native"]
    artifact_root = expected_outer if mode == "ToolsBuildOnly" else GUEST_LOCAL + "\\CNG-A750P0-Diagnostic-V4-Build-" + nonce
    if mode == "ToolsBuildOnly":
        require(request["V4Package"] is None and request["ToolsReceipt"] is None and native["Native"] is None and tools_receipt_path is None and v4_request_path is None, "TOOLS_DELEGATE_ABSENT")
    else:
        validate_native_envelope(native, mode)
        shape(request["V4Package"], {"Root", "RequestSha256"}, "V4_PACKAGE")
        guest_facts(native["Before"])
        guest_facts(native["After"])
        native_saved = file_identity(native["ResultFileIdentity"])
        require(str(native_saved) == artifact_root + "\\result.json" and native["EvidenceDirectory"] == artifact_root and
                native["ResultFileIdentity"]["Role"] == "PersistedResult" and native["ResultFileIdentity"]["Kind"] == "Evidence" and
                native["ExecutionNonce"] == "" and native["RequestRoot"] == request["V4Package"]["Root"] and
                native["ApprovalReference"] == request["ApprovalReference"], "NATIVE_BUILD_IDENTITY")
        require(type(native) is dict and native.get("Schema") == "CNG_A750P0_DIAGNOSTIC_V4_GUEST_OPERATION_RESULT_V1" and native.get("Mode") == mode and native.get("BuildNonce") == nonce and native.get("Command") == result["Command"] and native.get("Artifacts") == result["Artifacts"] and native.get("RawTextEvidence") == result["RawTextEvidence"] and native.get("Classification") == result["Classification"] and native.get("PrimaryError") is None and native.get("CleanupErrors") == [], "NATIVE_BUILD_UNCHANGED")
    expected_artifacts = build_file_map(mode)
    require(type(result["Artifacts"]) is list and len(result["Artifacts"]) == len(expected_artifacts), "BUILD_ARTIFACT_COUNT")
    artifacts = {}
    for row in result["Artifacts"]:
        file_identity(row)
        role = row["Role"]
        require(role in expected_artifacts and role not in artifacts and row["Kind"] == "BuildArtifact" and row["Path"] == artifact_root + "\\" + expected_artifacts[role][1], "ARTIFACT_ROLE_PATH")
        artifacts[role] = row
    raw_names = ("build.stdout.txt", "build.stderr.txt", r"build\target-imports.txt", r"build\nontarget-imports.txt", r"build\endpoint-imports.txt", "winsock-exports.txt") if mode == "ToolsBuildOnly" else ("build.stdout.txt", "build.stderr.txt", "writer-imports.txt", "winsock-exports.txt")
    raw_files = captured_files(result["RawTextEvidence"], schema="CNG_A750P0_DIAGNOSTIC_V4_INLINE_TEXT_V1", nonce=nonce, maximum=262144, expected_names=raw_names, request_hash=result["RequestSha256"] if mode == "ToolsBuildOnly" else native.get("RequestSha256"))
    directory = ordinary(evidence_root, directory=True)
    manifest_raw = read(Path(directory) / "export-manifest.json", 65536)
    export = read_json(manifest_raw)
    shape(export, {"Schema", "BuildNonce", "Mode", "RequestSha256", "SourceManifestSha256", "Files", "TotalBytes"}, "EXPORT_MANIFEST")
    require(export["Schema"] == EXPORT_SCHEMA and export["BuildNonce"] == nonce and export["Mode"] == mode and export["RequestSha256"] == digest(request_raw) and export["SourceManifestSha256"] == source_hash and type(export["Files"]) is list, "EXPORT_BINDING")
    expected = dict(expected_artifacts)
    expected.update({"BuildStdout": ("build.stdout.txt", "build.stdout.txt"), "BuildStderr": ("build.stderr.txt", "build.stderr.txt")})
    require(len(export["Files"]) == len(expected), "EXPORT_FILE_COUNT")
    entries = list(Path(directory).iterdir())
    require({entry.name for entry in entries} == {name for name, _ in expected.values()} | {"export-manifest.json"}, "EXPORT_EXACT_FILE_SET")
    for entry in entries:
        ordinary(entry)
    content, seen, total = {}, set(), 0
    for row in export["Files"]:
        shape(row, {"Role", "Name", "GuestPath", "Bytes", "Sha256"}, "EXPORT_FILE")
        role = row["Role"]
        require(type(role) is str and role in expected and role not in seen, "EXPORT_ROLE")
        seen.add(role)
        name, relative = expected[role]
        require(row["Name"] == name and row["GuestPath"] == artifact_root + "\\" + relative and integer(row["Bytes"], 0, 8388608) and hash_value(row["Sha256"]), "EXPORT_IDENTITY")
        data = read(Path(directory) / name, 8388608)
        require(len(data) == row["Bytes"] and digest(data) == row["Sha256"], "EXPORT_BYTES")
        if role in artifacts:
            require(all(artifacts[role][left] == row[right] for left, right in (("Path", "GuestPath"), ("Bytes", "Bytes"), ("Sha256", "Sha256"))), "EXPORT_REPORTED_ARTIFACT")
        content[role] = data
        total += len(data)
    require(integer(export["TotalBytes"], 1, 16777216) and export["TotalBytes"] == total, "EXPORT_TOTAL")
    for raw_name, raw in raw_files.items():
        local_name = PureWindowsPath(raw_name).name
        require(read(Path(directory) / local_name, 262144) == raw, "INLINE_EXPORTED_BYTES")
    tools = result["ToolBindings"]
    tool_bindings(tools, artifacts if mode == "ToolsBuildOnly" else None)
    generated = validate_generated(result["GeneratedBindings"], tools)
    prior = None
    if mode == "ToolsBuildOnly":
        require(type(result["AppIdQueries"]) is list and len(result["AppIdQueries"]) == 2, "APPID_COUNT")
        for row, tool in zip(result["AppIdQueries"], tools):
            shape(row, {"Role", "ApiStatus", "Bytes", "Sha256"}, "APPID_ROW")
            require(row["Role"] == tool["Role"] and integer(row["ApiStatus"]) and row["ApiStatus"] == 0 and type(row["Bytes"]) is int and row["Bytes"] == tool["AppIdBytes"] and row["Sha256"] == tool["AppIdSha256"], "APPID_ACTUAL_BINDING")
        image_rows = (("TargetExe", "TargetObject", "TargetImports", "probe"), ("NonTargetExe", "NonTargetObject", "NonTargetImports", "probe"), ("EndpointExe", "EndpointObject", "EndpointImports", "endpoint"))
    else:
        require(tools_receipt_path is not None and v4_request_path is not None, "WRITER_PRIOR_INPUTS_REQUIRED")
        prior_raw = read(tools_receipt_path)
        prior = read_json(prior_raw)
        require(prior.get("schema") == BUILD_SCHEMA and prior.get("mode") == "ToolsBuildOnly", "PRIOR_TOOLS_SCHEMA")
        inputs = prior.get("input_files")
        shape(inputs, {"result", "request", "evidence", "v4_request", "tools_receipt"}, "PRIOR_TOOLS_INPUTS")
        require(inputs["v4_request"] is None and inputs["tools_receipt"] is None and all(type(inputs[k]) is str and Path(inputs[k]).is_absolute() for k in ("result", "request", "evidence")), "PRIOR_TOOLS_PATHS")
        recomputed = verify_build(inputs["result"], inputs["request"], inputs["evidence"], prior["build_nonce"], source_root=source_root, outer_pins=outer_pins)
        require(canonical(prior) == canonical(recomputed) and prior["tool_bindings"] == tools and prior["generated_bindings"] == result["GeneratedBindings"], "PRIOR_TOOLS_RECOMPUTATION")
        receipt = request["ToolsReceipt"]
        shape(receipt, {"Path", "Sha256"}, "GUEST_TOOLS_RECEIPT")
        require(receipt["Path"] == prior["actual_guest_saved_identity"]["Path"] and receipt["Sha256"] == prior["actual_guest_saved_identity"]["Sha256"], "GUEST_TOOLS_SAVED_IDENTITY")
        v4_raw = read(v4_request_path, 65536)
        v4 = read_json(v4_raw)
        shape(v4, {"Schema", "BuildNonce", "ApprovalReference", "Sources", "Bindings", "Tools"}, "V4_REQUEST")
        shape(request["V4Package"], {"Root", "RequestSha256"}, "V4_PACKAGE")
        require(request["V4Package"]["Root"] == GUEST_LOCAL + "\\CNG-A750P0-Diagnostic-V4-Package-" + nonce and request["V4Package"]["RequestSha256"] == digest(v4_raw) and native.get("RequestSha256") == digest(v4_raw) and v4["Schema"] == "CNG_A750P0_DIAGNOSTIC_V4_GUEST_REQUEST_V1" and v4["BuildNonce"] == nonce and v4["ApprovalReference"] == request["ApprovalReference"] and v4["Tools"] == tools, "V4_REQUEST_NEW_TOOL_BINDING")
        source_rows = [{"Name": name, "Bytes": len(sources[name]), "Sha256": digest(sources[name])} for name in FROZEN_WRITER_SOURCES]
        require(canonical(v4["Sources"]) == canonical(source_rows), "V4_THIRTEEN_FROZEN_SOURCES")
        shape(v4["Bindings"], {"Bytes", "Sha256"}, "V4_BINDINGS")
        require(v4["Bindings"] == {"Bytes": len(generated), "Sha256": digest(generated)} and result["AppIdQueries"] == [], "V4_BINDING_BYTES")
        image_rows = (("Exe", "Object", "Imports", "writer"),)
    images = [verify_compiled_image(content[exe], content[obj], content[imports], content["WinsockExports"], name=expected_artifacts[exe][0], kind=kind, expected_import_path=artifacts[exe]["Path"]) for exe, obj, imports, kind in image_rows]
    return {"schema": BUILD_SCHEMA, "mode": mode, "build_nonce": nonce, "request_sha256": digest(request_raw),
            "source_manifest_sha256": source_hash, "source_manifest": source_report,
            "export_manifest_sha256": digest(manifest_raw), "host_return_bytes": len(result_raw), "host_return_sha256": digest(result_raw),
            "actual_guest_saved_identity": result["ResultFileIdentity"], "transport_projection": projection, "tool_bindings": tools, "generated_bindings": result["GeneratedBindings"],
            "images": images, "prior_tools_receipt_sha256": digest(prior_raw) if prior is not None else None,
            "input_files": {"result": str(Path(result_path).absolute()), "request": str(Path(request_path).absolute()), "evidence": str(Path(evidence_root).absolute()),
                            "v4_request": str(Path(v4_request_path).absolute()) if v4_request_path else None, "tools_receipt": str(Path(tools_receipt_path).absolute()) if tools_receipt_path else None},
            "outer_pins": outer_pins, "guest_persisted_bytes_independently_read": False, "guest_api_observations_independently_requeried": False,
            "tools_executed_by_reviewer": False, "guest_accessed_by_reviewer": False, "wfp_or_audit_changed_by_reviewer": False, "production_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    capture = commands.add_parser("capture")
    capture.add_argument("--result", type=Path, required=True)
    capture.add_argument("--nonce", required=True)
    compiled = commands.add_parser("compiled")
    compiled.add_argument("--directory", type=Path, required=True)
    compiled.add_argument("--manifest", type=Path, required=True)
    build = commands.add_parser("build")
    for name in ("result", "request", "evidence", "outer-pins"):
        build.add_argument("--" + name, type=Path, required=True)
    build.add_argument("--nonce", required=True)
    build.add_argument("--source-root", type=Path, default=ROOT)
    build.add_argument("--tools-receipt", type=Path)
    build.add_argument("--v4-request", type=Path)
    for command in (capture, compiled, build):
        command.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    if args.command == "capture":
        report = verify_capture_bytes(read(args.result), args.nonce)
    elif args.command == "compiled":
        report = verify_compiled_set(args.directory, read_json(read(args.manifest, 65536)))
    else:
        report = verify_build(args.result, args.request, args.evidence, args.nonce, source_root=args.source_root,
                              outer_pins=read_json(read(args.outer_pins, 16384)), tools_receipt_path=args.tools_receipt, v4_request_path=args.v4_request)
    if args.receipt:
        ordinary(args.receipt.parent, directory=True)
        require(not args.receipt.exists() and not args.receipt.is_symlink(), "RECEIPT_ALREADY_EXISTS")
        with args.receipt.open("xb") as stream:
            stream.write(canonical(report) + b"\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()

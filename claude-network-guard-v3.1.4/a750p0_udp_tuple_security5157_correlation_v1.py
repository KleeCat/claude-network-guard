"""Pure metadata correlation for the two Active UDP tuple V1 invocations.

Input JSON has guest_result and expected. Expected contains the independently
accepted nonce, stdout_sha256, target_app_id_sha256 and reader_adapter_sha256.
The caller owns Host capture authenticity and restoration receipt review.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
import re
import sys

from a750p0_security5157_correlation import (
    EvidenceError, MAX_FILETIME, MAX_XML_BYTES, _unique_json, app_id_path,
    filetime_utc, guard, integer, parse_event, unsigned,
)

MAX_INPUT = 4 * 1024 * 1024
MAX_STDOUT = 262144
MAX_WINDOW = 600000000
MAX_UINT32 = (1 << 32) - 1
CORE_SHA256 = "8589DC80DA007F625C46B5EAD9FFB8F5C85601A80FBA7777191D86B51EA2AD9E"
GUEST_SID = "S-1-5-21-3004590264-1843702673-2202981626-1001"
PREFIX = "CNG_UDP_TUPLE_V1_"
PROBE_SCHEMA = "CNG_UDP_TUPLE_PROBE_V1"
WINDOW_SOURCE = "UdpTupleV1BoundNativeActiveWindowFILETIME"
ADDRESSES = {4: "127.0.0.1", 6: "::1"}
ADDR_HEX = {4: "7F000001" + "00" * 12, 6: "00" * 15 + "01"}
ZERO_TUPLE = (0, "00" * 16, 0, 0)
TARGETS = (4, 6)
EXPECTED_KEYS = {"nonce", "stdout_sha256", "target_app_id_sha256", "reader_adapter_sha256"}


def require(condition, reason):
    if not condition:
        raise EvidenceError("UDP_TUPLE_SECURITY5157_" + reason)


def mapping(value, reason):
    require(type(value) is dict, reason)
    return value


def canonical(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def digest(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def b64(value, length):
    require(type(value) is str and len(value) == 4 * ((length + 2) // 3), "BASE64_LENGTH")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        require(False, "BASE64_ENCODING")
    require(len(raw) == length and base64.b64encode(raw).decode("ascii") == value, "BASE64_CANONICAL")
    return raw


def json_bytes(raw):
    try:
        return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_json,
                          parse_constant=lambda _: require(False, "JSON_CONSTANT"))
    except (UnicodeError, ValueError, RecursionError) as error:
        if isinstance(error, EvidenceError):
            raise
        raise EvidenceError("UDP_TUPLE_SECURITY5157_JSON") from error


def checked_flags(row, *, true=(), false=(), null=(), empty=()):
    for key in true:
        require(row.get(key) is True, key.upper())
    for key in false:
        require(row.get(key) is False, key.upper())
    for key in null:
        require(key in row and row[key] is None, key.upper())
    for key in empty:
        require(type(row.get(key)) is list and not row[key], key.upper())


def fields(line, label, names):
    words = line.split(" ")
    require(words[0] == label and len(words) == len(names) + 1, "FRAMING_" + label)
    values = []
    for word, name in zip(words[1:], names):
        key, sep, value = word.partition("=")
        require(key == name and sep and value, "FIELD_" + name.upper())
        values.append(value)
    return values


def require_scope(guest, nonce):
    require(guest.get("Schema") == "CNG_UDP_TUPLE_AUDIT_GUEST_RESULT_V1" and
            guest.get("Mode") == "Execute" and guest.get("Nonce") == nonce and
            guest.get("NativeCompletion") == "Verified" and
            canonical(guest.get("OperationSha256"), r"[A-F0-9]{64}"), "COORDINATOR_BINDING")
    checked_flags(guest, true=("NativeAttempted", "PolicyObservedOriginal", "WatchdogCompletionVerified",
                               "PolicyRestored", "PacketDropUnchanged"), false=("CancellationRequested",))
    finished = mapping(guest.get("WatchdogFinished"), "WATCHDOG_BINDING")
    require(finished.get("Schema") == "CNG_CFA1_WATCHDOG_FINISHED_V1" and
            finished.get("Nonce") == nonce and finished.get("OperationSha256") == guest["OperationSha256"] and
            finished.get("Reason") == "NormalStop" and finished.get("NativeCompletion") == "Verified",
            "WATCHDOG_BINDING")
    checked_flags(finished, true=("PolicyRestored", "PacketDropUnchanged", "Success"),
                  null=("PrimaryError",), empty=("CleanupErrors",))
    runner = mapping(guest.get("NativeRunner"), "RUNNER_BINDING")
    native = mapping(guest.get("Native"), "NATIVE_BINDING")
    checked_flags(native, true=("ExecutionCommandStarted", "PostGuestGuardPassed"),
                  false=("RequiresExactVmEmergencyOff",), null=("PrimaryError",), empty=("CleanupErrors",))
    command = mapping(native.get("Command"), "NATIVE_COMMAND_BINDING")
    checked_flags(runner, true=("WatchdogIdentityHeld", "WatchdogOutsideJobBeforeResume",
                                "WatchdogOutsideJobAfterEmpty"), false=("WatchdogLost", "Cancelled"))
    for row in (runner, command):
        checked_flags(row, true=("Started", "ContainmentVerified"), false=("TimedOut",),
                      null=("PrimaryError",), empty=("CleanupErrors",))
        integer(row.get("ProcessId"), 1, MAX_UINT32)
        integer(row.get("CreationFileTime"), 1, MAX_FILETIME)
        integer(row.get("ExitCode"), 2, 3)
    require(all(command[key] == runner[key] for key in ("ProcessId", "CreationFileTime", "ExitCode")),
            "RUNNER_COMMAND_IDENTITY")
    return mapping(native.get("RawTextEvidence"), "RAW_EVIDENCE")


def stdout_text(evidence, expected):
    require(evidence.get("Schema") == "CNG_A750P0_UDP_TUPLE_DIAGNOSTIC_V1_INLINE_TEXT_V1" and
            evidence.get("OperationNonce") == expected["nonce"] and evidence.get("Complete") is True,
            "RAW_EVIDENCE_BINDING")
    rows = evidence.get("Files")
    require(type(rows) is list and len(rows) <= 8, "RAW_EVIDENCE_FILES")
    for row in rows:
        require(type(row) is dict and type(row.get("Name")) is str, "RAW_EVIDENCE_ROW")
    matches = [row for row in rows if row["Name"].lower() == "candidate.stdout.txt"]
    require(len(matches) == 1, "STDOUT_UNIQUE")
    row = matches[0]
    require(row["Name"] == "candidate.stdout.txt" and row.get("State") == "Captured", "STDOUT_CAPTURE")
    checked_flags(row, false=("Partial", "Truncated"), null=("Error",))
    length = integer(row.get("CapturedBytes"), 1, MAX_STDOUT)
    for key in ("ObservedBytes", "ObservedBytesAfter"):
        integer(row.get(key), length, length)
    raw = b64(row.get("ContentBase64"), length)
    require(digest(raw) == row.get("CapturedSha256") == expected["stdout_sha256"], "STDOUT_HASH")
    text = raw.decode("utf-8", errors="strict")
    require("\0" not in text and "\ufeff" not in text and text.endswith("\n"), "STDOUT_TEXT")
    if "\r" in text:
        require(not re.search(r"(?<!\r)\n|\r(?!\n)", text), "STDOUT_LINE_ENDINGS")
        text = text.replace("\r\n", "\n")
    return text


def read_tuple(line, label):
    family, address, scope, port = fields(line, label, ("family", "address_hex", "scope", "port"))
    require(canonical(address, r"[A-F0-9]{32}"), "PACKET_ADDRESS_BYTES")
    return unsigned(family, MAX_UINT32), address, unsigned(scope, MAX_UINT32), unsigned(port, MAX_UINT32)


def s32(raw):
    require(canonical(raw, r"(?:0|-?[1-9][0-9]{0,9})"), "PACKET_SIGNED")
    return integer(int(raw), -(1 << 31), (1 << 31) - 1)


def packet_calls(lines, carrier):
    calls = []
    previous_tick, previous_time = 0, carrier["start"]
    for index, line in enumerate(lines):
        idx, stage, returned, wsa, begin_tick, end_tick, begin_time, end_time = fields(
            line, "CALL", ("index", "stage", "return", "wsa_error", "started_tick", "finished_tick",
                           "started_filetime", "finished_filetime"))
        require(unsigned(idx, 12) == index, "CALL_INDEX")
        returned, wsa = s32(returned), s32(wsa)
        if stage == "STARTUP":
            require(wsa == 0, "CALL_STARTUP_ERROR_SOURCE")
        elif stage != "SO_ERROR":
            maximum = {"SEND": 50, "RECV": 51}.get(stage, 0)
            require(returned == -1 or 0 <= returned <= maximum and wsa == 0, "CALL_API_SHAPE")
        begin_tick, end_tick = unsigned(begin_tick), unsigned(end_tick)
        begin_time, end_time = unsigned(begin_time, MAX_FILETIME), unsigned(end_time, MAX_FILETIME)
        require(previous_tick <= begin_tick <= end_tick and
                previous_time <= begin_time <= end_time <= carrier["end"], "CALL_CLOCK_OR_CARRIER")
        previous_tick, previous_time = end_tick, end_time
        calls.append({"stage": stage, "return": returned, "wsa_error": wsa,
                      "started_filetime": begin_time, "finished_filetime": end_time})
    return calls


def parse_packet(carrier, nonce):
    invocation = carrier["invocation"]
    family = 4 if invocation < 6 else 6
    raw = carrier["packet"]
    require(raw.endswith(b"\n") and all(value == 10 or 32 <= value <= 126 for value in raw), "PACKET_TEXT")
    lines = raw.decode("ascii")[:-1].split("\n")
    identity, destination, phase, protocol, raw_nonce, raw_invocation, count = fields(
        lines[0], PROBE_SCHEMA, ("identity", "destination", "phase", "raw_protocol", "run_nonce", "invocation", "calls"))
    count = integer(unsigned(count, 13), 1, 13)
    require(identity == ("TARGET" if invocation in TARGETS else "NONTARGET") and destination == f"UDP{family}" and
            phase == "ACTIVE" and protocol == "17" and raw_nonce == nonce and raw_invocation == str(invocation)
            and len(lines) in (8 + count, 9 + count) and lines[-1] == "END " + PROBE_SCHEMA, "PACKET_BINDING")
    socket_raw = unsigned(fields(lines[1], "SOCKET", ("raw",))[0])
    bind, before, peer, after = (read_tuple(lines[index], label) for index, label in enumerate(
        ("BIND_TUPLE", "PRE_TUPLE", "PEER_TUPLE", "POST_TUPLE"), start=2))
    rx_count, rx_hex = fields(lines[6], "RECEIVED", ("count", "hex"))
    rx_count = unsigned(rx_count, 51)
    require(rx_hex == "-" if rx_count == 0 else canonical(rx_hex, r"[A-F0-9]{" + str(2 * rx_count) + "}"),
            "PACKET_RECEIVED_BYTES")
    calls = packet_calls(lines[7:7 + count], carrier)
    tail = None
    if len(lines) == 9 + count:
        tail = tuple(s32(value) for value in fields(lines[-2], "TAIL_OPTION",
                     ("value_initial", "value_raw", "optlen_input", "optlen_output")))

    cursor = 0

    def take(stage):
        nonlocal cursor
        require(cursor < count and calls[cursor]["stage"] == stage, "PACKET_STAGE_" + stage)
        call = calls[cursor]
        cursor += 1
        return call

    def succeeded(stage):
        return take(stage)["return"] == 0

    def concrete(tuple_):
        return tuple_[:3] == (family, ADDR_HEX[family], 0) and 1 <= tuple_[3] <= 65535

    bound = got_before = got_after = ack = closed = cleaned = tail_valid = False
    received = 0
    exchange = []
    tail_call = None
    if succeeded("STARTUP"):
        opened = succeeded("SOCKET")
        require(opened == (socket_raw != (1 << 64) - 1), "PACKET_SOCKET")
        if opened:
            bound = (family == 4 or succeeded("IPV6_ONLY")) and succeeded("RECEIVE_TIMEOUT")
            got_before = bound and succeeded("BIND") and succeeded("PRE_LOCAL")
            if got_before and concrete(before):
                begin = cursor
                if succeeded("CONNECT") and take("SEND")["return"] == 50:
                    received = max(take("RECV")["return"], 0)
                    ack = received == 50 and rx_hex == f"CNG_UDP1_ACK1 {nonce} {invocation:02d}\n".encode("ascii").hex().upper()
                exchange = calls[begin:cursor]
                tail_call = take("SO_ERROR")
            got_after = succeeded("POST_LOCAL")
            closed = succeeded("SOCKET_CLOSE")
        cleaned = succeeded("WSA_CLEANUP")
    else:
        require(socket_raw == 0, "PACKET_STARTUP_SOCKET")

    require(cursor == count and rx_count == received and
            bind == ((family, ADDR_HEX[family], 0, 0) if bound else ZERO_TUPLE) and
            peer == ((family, ADDR_HEX[family], 0, 7898) if exchange else ZERO_TUPLE) and
            (got_before or before == ZERO_TUPLE) and (got_after or after == ZERO_TUPLE) and
            (tail is None) == (tail_call is None), "PACKET_STRUCTURE")
    exit_code = 1
    if tail_call:
        initial, raw_value, in_len, out_len = tail
        returned, error = tail_call["return"], tail_call["wsa_error"]
        tail_shape = (returned == 0 and error == 0 or returned == -1 and 1 <= error <= 65535)
        tail_complete = tail_shape and initial == -2147483647 and in_len == out_len == 4
        tail_valid = tail_complete and returned == 0 and 0 <= raw_value <= 65535
        if not tail_complete or returned == 0 and not tail_valid:
            exit_code = 3
    source_agrees = got_after and concrete(before) and after == before
    if exit_code != 3 and ack and source_agrees and closed and cleaned and tail_valid:
        exit_code = 0
    require(carrier["exit"] == exit_code, "PACKET_EXIT")

    failure = next((call for call in calls if call["stage"] != "SO_ERROR" and
                    (call["return"] != 0 if call["stage"] == "STARTUP" else call["return"] == -1)), None)
    observation = {"probe_exit": exit_code, "ack_matched": ack, "received_bytes": received,
                   "first_original_api_failure": failure, "so_error_call": tail_call,
                   "so_error_raw": tail[1] if tail else None, "so_error_value_valid": tail_valid,
                   "so_error_option": dict(zip(("value_initial", "value_raw", "optlen_input", "optlen_output"), tail))
                   if tail else None}
    binding = None
    if exchange and source_agrees:
        binding = {"local_address": ADDRESSES[family], "local_port": before[3],
                   "remote_address": ADDRESSES[family], "remote_port": peer[3], "protocol": 17,
                   "pid": carrier["pid"], "created_filetime": carrier["created"],
                   "started_filetime": exchange[0]["started_filetime"],
                   "finished_filetime": exchange[-1]["finished_filetime"]}
    return binding, observation


def active_stdout(text, expected):
    nonce = expected["nonce"]
    recognized = ("RUN", "PROBE", "FILTER", "ACTIVE_WINDOW", "EVENT_OBSERVATION", "EVENT_LAYERS",
                  "PREFLIGHT_TARGET_APPID", "EVENT_TARGET_APPID")
    leaders = re.compile(r"^\s*(?:>\s*)?(" + PREFIX + "(?:" + "|".join(recognized) + r"))\b", re.IGNORECASE)
    groups = {name: [] for name in recognized}
    for line in text.split("\n"):
        match = leaders.match(line)
        if match:
            label = match[1].upper()
            # Redirected stdin leaves the Writer's prompt on the RUN record.
            if label == PREFIX + "RUN" and line.startswith("> "):
                line = line[2:]
            require(line.startswith(label + " "), "STDOUT_RECORD_LABEL")
            groups[label[len(PREFIX):]].append(line)

    def take(name, keys):
        rows = groups[name]
        require(len(rows) == 1, "STDOUT_RECORD_UNIQUE_" + name)
        return fields(rows[0], PREFIX + name, keys)

    require(take("RUN", ("nonce",)) == [nonce], "RUN_NONCE")
    carriers, identities = [], set()
    for line in groups["PROBE"]:
        invocation_field = line.split(" ", 2)[1]
        require(canonical(invocation_field, r"invocation=(?:[0-9]|1[01])"), "PROBE_INVOCATION")
        invocation = int(invocation_field.split("=")[1])
        if not 4 <= invocation <= 7:
            continue
        require(invocation == 4 + len(carriers), "ACTIVE_PROBE_ORDER")
        _, pid, created, start, end, exit_code, size, complete, truncated, timed_out, primary, cleanup, hex_ = fields(
            line, PREFIX + "PROBE", ("invocation", "process_id", "process_created", "started_filetime",
                                    "finished_filetime", "exit", "output_bytes", "complete", "truncated",
                                    "timed_out", "primary_error", "cleanup_error", "output_hex"))
        require((complete, truncated, timed_out, primary, cleanup) == ("1", "0", "0", "0", "0"),
                "ACTIVE_PROBE_DELIVERY")
        pid = integer(unsigned(pid, MAX_UINT32), 1, MAX_UINT32)
        created, start, end = (integer(unsigned(value, MAX_FILETIME), 1, MAX_FILETIME) for value in (created, start, end))
        require(created <= start <= end and (pid, created) not in identities and
                (not carriers or carriers[-1]["end"] < start), "ACTIVE_PROBE_IDENTITY_OR_CLOCK")
        identities.add((pid, created))
        size = integer(unsigned(size, 4096), 1, 4096)
        require(canonical(hex_, r"[A-F0-9]{" + str(size * 2) + "}"), "ACTIVE_PROBE_BYTES")
        carriers.append({"invocation": invocation, "pid": pid, "created": created, "start": start, "end": end,
                         "exit": unsigned(exit_code, 3), "packet": bytes.fromhex(hex_)})
    require(len(carriers) == 4, "ACTIVE_PROBE_COUNT")
    start, end = carriers[0]["start"], carriers[-1]["end"]
    require(0 < end - start <= MAX_WINDOW and
            take("ACTIVE_WINDOW", ("valid", "start_filetime", "end_filetime")) == ["1", str(start), str(end)],
            "ACTIVE_WINDOW")
    count, complete, truncated, timed_out, malformed, enabled, mask, typed, unchanged, observed_start, observed_end = take(
        "EVENT_OBSERVATION", ("count", "complete", "truncated", "timed_out", "malformed", "collection_enabled",
                              "keyword_mask", "options_typed", "options_unchanged", "window_start", "window_end"))
    unsigned(count, 64)
    unsigned(mask, MAX_UINT32)
    require((complete, truncated, timed_out, malformed, enabled, typed, unchanged) == ("1", "0", "0", "0", "1", "1", "1")
            and (observed_start, observed_end) == (str(start), str(end)), "EVENT_WINDOW_BINDING")

    filters = {}
    for line in groups["FILTER"]:
        phase, slot, id_ = fields(line, PREFIX + "FILTER", ("phase", "slot", "id"))
        phase, slot, id_ = unsigned(phase, 2), unsigned(slot, 3), unsigned(id_)
        if phase == 1:
            require(slot not in filters and id_ != 0, "ACTIVE_FILTER_UNIQUE")
            filters[slot] = id_
        else:
            require(id_ == 0, "NONACTIVE_FILTER_ID")
    require(len(filters) == len(set(filters.values())) == 4, "ACTIVE_FILTER_SET")
    layer4, layer6, same = take("EVENT_LAYERS", ("ipv4", "ipv6", "same_enumeration"))
    layer4, layer6 = unsigned(layer4, 65535), unsigned(layer6, 65535)
    require(same == "1" and layer4 and layer6 and layer4 != layer6, "EVENT_LAYERS")
    app_ids = []
    for name in ("PREFLIGHT_TARGET_APPID", "EVENT_TARGET_APPID"):
        length, hex_ = take(name, ("bytes", "hex"))
        length = integer(unsigned(length, 512), 2, 512)
        require(canonical(hex_, r"[A-F0-9]{" + str(2 * length) + "}") and
                digest(bytes.fromhex(hex_)) == expected["target_app_id_sha256"], "APP_ID_PIN")
        app_ids.append(hex_)
    require(app_ids[0] == app_ids[1], "APP_ID_ROWS")
    application = app_id_path(app_ids[0])

    cases = {}
    for carrier in carriers:
        binding, observation = parse_packet(carrier, nonce)
        invocation = carrier["invocation"]
        if invocation in TARGETS:
            if binding:
                slot, layer = (2, layer4) if invocation == 4 else (3, layer6)
                binding.update(application=application, filter_slot=slot, filter_id=filters[slot], layer_id=layer)
            cases[invocation] = (binding, observation)
    window = {"StartFileTime": str(start), "EndFileTime": str(end), "Source": WINDOW_SOURCE,
              "RawStdoutSha256": expected["stdout_sha256"], "Nonce": nonce}
    return window, cases


def read_security(reader, window, expected):
    require(reader.get("Schema") == "CNG_UDP_TUPLE_AUDIT_SECURITY5157_V1" and reader.get("Nonce") == window["Nonce"]
            and reader.get("SourceSha256") == expected["reader_adapter_sha256"]
            and reader.get("CoreSourceSha256") == CORE_SHA256, "READER_SOURCE_BINDING")
    checked_flags(reader, true=("Complete", "PostGuestGuardPassed", "SourcesUnchanged"),
                  false=("HardDeadline", "ProcessIdentityProved", "ProductionAuthorized"), null=("ExportError",))
    start, end = (int(window[key]) for key in ("StartFileTime", "EndFileTime"))
    utc_start, utc_end = filetime_utc(start), filetime_utc(end)
    xpath = f"*[System[(EventID=5157) and TimeCreated[@SystemTime >= '{utc_start}' and @SystemTime <= '{utc_end}']]]"
    plan = dict(window, StartUtc=utc_start, EndUtc=utc_end, XPath=xpath, Channel="Security", PathType="LogName")
    actual_window = mapping(reader.get("Window"), "READER_WINDOW")
    require(set(actual_window) == set(plan) | {"ReverseDirection", "TolerateQueryErrors"} and
            all(actual_window[key] == value for key, value in plan.items()), "READER_WINDOW_BINDING")
    checked_flags(actual_window, false=("ReverseDirection", "TolerateQueryErrors"))

    diagnostic = mapping(reader.get("Diagnostic"), "READER_DIAGNOSTIC")
    checked_flags(diagnostic, true=("ReaderCreateAttempted", "ReaderCreated", "Exhausted", "Complete"),
                  false=("Truncated", "Malformed", "TotalBudgetExceeded", "ReadExceptionObserved"),
                  null=("ExceptionPhase", "PrimaryError"), empty=("CleanupErrors",))
    settings = mapping(diagnostic.get("Settings"), "READER_SETTINGS")
    for key, value in {"PerCallMaxMs": 2000, "TotalBudgetMs": 3000, "MaxAttempts": 64, "MaxRecords": 64,
                       "MaxXmlBytes": 32768, "MaxTotalXmlBytes": 524288}.items():
        integer(settings.get(key), value, value)
    checked_flags(settings, false=("AutomaticRetry", "BatchSizeChanged", "HardDeadline"))
    elapsed = integer(diagnostic.get("ElapsedMs"), 0, 2999)
    first_started = integer(diagnostic.get("FirstReadStartedElapsedMs"), 0, elapsed)
    integer(diagnostic.get("FirstReadFinishedElapsedMs"), first_started, elapsed)
    final = mapping(reader.get("Finalization"), "READER_FINALIZATION")
    integer(final.get("ObservedElapsedMs"), elapsed, 2999)
    checked_flags(final, true=("ReaderCompleteAfterExport",), false=("TotalBudgetExceeded", "HardDeadline"))

    records = diagnostic.get("Records")
    files = reader.get("Files")
    require(type(records) is list and len(records) < 64 and type(files) is list and
            len(files) == len(records) + 1, "READER_FILE_SET")
    attempts = integer(diagnostic.get("ReadAttempts"), len(records) + 1, len(records) + 1)
    timeouts = diagnostic.get("RequestedReadTimeoutMs")
    require(type(timeouts) is list and len(timeouts) == attempts, "READER_TIMEOUT_SET")
    for timeout in timeouts:
        integer(timeout, 1, 2000)
    integer(timeouts[0], min(2000, 3000 - first_started), min(2000, 3000 - first_started))

    events, record_ids, total = [], set(), 0
    for index, row in enumerate(files):
        row = mapping(row, "READER_FILE_ROW")
        name = "metadata.json" if index == len(records) else f"record-{index:03d}.xml"
        require(set(row) == {"Name", "Length", "Sha256", "Base64"} and row["Name"] == name, "READER_FILE_NAME")
        length = integer(row["Length"], 1, MAX_STDOUT if name == "metadata.json" else MAX_XML_BYTES)
        raw = b64(row["Base64"], length)
        sha256 = digest(raw)
        require(row["Sha256"] == sha256 and not raw.startswith(b"\xef\xbb\xbf"), "READER_FILE_HASH_OR_BOM")
        if name == "metadata.json":
            metadata = mapping(json_bytes(raw), "READER_METADATA")
            require(metadata.get("Schema") == "CNG_UDP_TUPLE_AUDIT_SECURITY5157_METADATA_V1" and
                    all(metadata.get(key) == reader[key] for key in ("Nonce", "SourceSha256", "CoreSourceSha256")) and
                    json.dumps(metadata.get("Diagnostic"), sort_keys=True) == json.dumps(diagnostic, sort_keys=True) and
                    json.dumps(metadata.get("Window"), sort_keys=True) == json.dumps(actual_window, sort_keys=True),
                    "READER_METADATA_BINDING")
            checked_flags(metadata, true=("GuestSavedRenderedBytes", "PostGuestGuardPassed", "SourcesUnchanged"),
                          false=("HardDeadline", "ProcessIdentityProved", "ProductionAuthorized"))
            before, after = metadata.get("GuestBefore"), metadata.get("GuestAfter")
            require(end <= guard(before) <= guard(after) and before.get("Sid") == after.get("Sid") == GUEST_SID,
                    "READER_GUEST_WINDOW")
            continue
        descriptor = mapping(records[index], "READER_XML_DESCRIPTOR")
        require(descriptor.get("Name") == name and descriptor.get("Sha256") == descriptor.get("RawSha256") == sha256,
                "READER_XML_DESCRIPTOR_BINDING")
        checked_flags(descriptor, true=("GuestReadbackVerified",), false=("Truncated",), empty=("ValidationErrors",))
        integer(descriptor.get("Length"), length, length)
        integer(descriptor.get("OriginalLength"), length, length)
        total += length
        require(total < 524288, "READER_XML_TOTAL")
        event = parse_event(raw.decode("utf-8", errors="strict"))
        require(start <= event["timestamp"] <= end and event["record_id"] not in record_ids, "READER_EVENT_WINDOW_OR_ID")
        record_ids.add(event["record_id"])
        event["index"] = index
        events.append(event)
    integer(diagnostic.get("CapturedBytes"), total, total)
    return events


def classify_case(case, binding, events):
    compare = {"pid": binding["pid"], "application": binding["application"], "direction": "%%14593",
               "local": binding["local_address"], "local_port": binding["local_port"],
               "remote": binding["remote_address"], "remote_port": binding["remote_port"],
               "filter_id": binding["filter_id"], "layer_id": binding["layer_id"], "protocol": 17}
    rows = []
    for event in events:
        in_exchange = binding["started_filetime"] <= event["timestamp"] <= binding["finished_filetime"]
        mismatches, missing = [], []
        for key, wanted in compare.items():
            actual = event[key]
            if actual is None:
                missing.append(key)
            elif (str(actual) if key in ("local", "remote") else actual) != wanted:
                mismatches.append(key)
        relation = ("Exact" if not missing else "Incomplete") if in_exchange and not mismatches else "Different"
        rows.append({"index": event["index"], "record_id": event["record_id"],
                     "timestamp_filetime": event["timestamp"], "in_exchange_window": in_exchange,
                     "mismatched_fields": mismatches, "missing_fields": missing, "relation": relation})
    exact = [row for row in rows if row["relation"] == "Exact"]
    incomplete = [row for row in rows if row["relation"] == "Incomplete"]
    if len(exact) > 1:
        code, reason = "Ambiguous", "MULTIPLE_EXACT_METADATA_ROWS"
    elif incomplete:
        code, reason = "Unavailable", "POTENTIAL_EVENT_FIELDS_UNAVAILABLE"
    elif exact:
        code, reason = "Matched", "EXACT_EVENTDATA_PID_TUPLE_AND_EXCHANGE_METADATA"
    else:
        code, reason = "Missing", "NO_EXACT_METADATA_ROW_IN_COMPLETE_READER"
    case.update(code=code, reason=reason, matches=len(exact),
                event_indices=[row["index"] for row in exact], event_record_ids=[row["record_id"] for row in exact],
                event_relations=rows, pid_and_time_metadata_matched=code == "Matched")


def correlate(guest_result, expected):
    """Return bounded evidence and explicitly unavailable results on admission errors."""
    cases = [{"invocation": i, "code": "Unavailable", "reason": "INPUT_ADMISSION_FAILED",
              "matches": 0, "event_indices": [], "event_record_ids": [], "event_relations": [],
              "pid_and_time_metadata_matched": False, "process_identity_proved": False,
              "scope_attribution_proved": False} for i in TARGETS]
    result = {"schema": "CNG_UDP_TUPLE_SECURITY5157_CORRELATION_V1", "reader_complete": False,
              "all_metadata_matched": False, "process_identity_proved": False, "scope_attribution_proved": False,
              "filter_causality_proved": False, "hard_deadline_proved": False, "production_authorized": False,
              "strict_verdict_changed": False, "no_block_proved": False, "input_authenticity_proved": False,
              "independent_host_restore_proved": False, "active_window": None, "admission_errors": [], "cases": cases}
    try:
        expected = mapping(expected, "EXPECTED")
        require(set(expected) == EXPECTED_KEYS and canonical(expected.get("nonce"), r"[a-f0-9]{32}") and
                all(canonical(expected[key], r"[A-F0-9]{64}") for key in EXPECTED_KEYS - {"nonce"}), "EXPECTED_PINS")
        guest = mapping(guest_result, "COORDINATOR")
        evidence = require_scope(guest, expected["nonce"])
        text = stdout_text(evidence, expected)
        window, probes = active_stdout(text, expected)
        require(guest.get("ActiveWindow") == window, "COORDINATOR_WINDOW_BINDING")
        result["active_window"] = window
        for case in cases:
            case["binding"], case["probe_observation"] = probes[case["invocation"]]
        reader = mapping(guest.get("Security5157"), "READER")
        events = read_security(reader, window, expected)
        checked_flags(guest, true=("Success",), null=("PrimaryError",), empty=("CleanupErrors",))
        result["reader_complete"] = True
        for case in cases:
            if case["binding"] is None:
                case["reason"] = "CONCRETE_PROBE_TUPLE_OR_EXCHANGE_UNAVAILABLE"
            else:
                classify_case(case, case["binding"], events)
        result["all_metadata_matched"] = all(case["code"] == "Matched" for case in cases)
    except (EvidenceError, UnicodeError) as error:
        result["admission_errors"].append(str(error))
    except RecursionError:
        result["admission_errors"].append("UDP_TUPLE_SECURITY5157_JSON_DEPTH")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="bounded JSON file or - for stdin")
    args = parser.parse_args(argv)
    try:
        if args.input == "-":
            raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        else:
            with Path(args.input).open("rb") as stream:
                raw = stream.read(MAX_INPUT + 1)
        require(len(raw) <= MAX_INPUT, "INPUT_BOUND")
        document = mapping(json_bytes(raw), "INPUT_DOCUMENT")
        require(set(document) == {"guest_result", "expected"}, "INPUT_DOCUMENT_KEYS")
        print(json.dumps(correlate(document["guest_result"], document["expected"]), sort_keys=True))
    except (EvidenceError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

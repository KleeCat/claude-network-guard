"""Pure-file correlation of existing Security/5157 evidence, never an activation gate.

``correlate(reader, expected)`` accepts the exact PowerShell reader result and a
list (1..30) of independently verified Probe descriptions. Each description has:
invocation, pid, created_filetime, started_filetime, finished_filetime,
app_id_utf16le_hex, filter_id, layer_id, protocol, local_address, local_port,
remote_address and remote_port. Integers must be JSON integers, not booleans or
strings. AppID is the actual bounded WFP UTF-16LE device-path blob; one terminal
NUL is accepted. This function cannot establish the authenticity of its inputs.

Only EventData.ProcessID is used. Exact PID, Application, tuple, filter/layer and
invocation-time agreement is metadata evidence. The event has no creation time
or IPv6 scope and never proves process identity, strict behavior or production
safety. CLI: python -B a750p0_security5157_correlation.py input.json
where input.json is {"reader": <reader result>, "expected": [<descriptions>]}.
The CLI only reads the input and writes its result to stdout.

Schema: https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5157
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

MAX_RECORDS = 64
MAX_XML_BYTES = 32768
MAX_TOTAL_XML_BYTES = 524288
MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_EXPECTED = 30
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
PROVIDER = "Microsoft-Windows-Security-Auditing"
PROVIDER_GUID = "{54849625-5478-4994-a5ba-3e3b0328c30d}"
EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
MAX_FILETIME = ((dt.datetime.max.replace(tzinfo=dt.timezone.utc) - EPOCH).days * 86400
                + 86399) * 10000000 + 9999999
EXPECTED_KEYS = frozenset(("invocation", "pid", "created_filetime", "started_filetime",
    "finished_filetime", "app_id_utf16le_hex", "filter_id", "layer_id", "protocol",
    "local_address", "local_port", "remote_address", "remote_port"))
EVENT_FIELDS = frozenset(("ProcessID", "Application", "Direction", "SourceAddress", "SourcePort",
                         "DestAddress", "DestPort", "Protocol", "FilterRTID", "LayerRTID"))


class EvidenceError(ValueError):
    """A malformed or unavailable input is never evidence of a matching event."""


def fail(reason: str) -> None:
    raise EvidenceError("SECURITY5157_CORRELATION_" + reason)


def integer(value, minimum=0, maximum=(1 << 64) - 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        fail("INTEGER")
    return value


def unsigned(raw: str, maximum=(1 << 64) - 1, allow_hex=False) -> int:
    if type(raw) is not str:
        fail("EVENT_INTEGER")
    if allow_hex and re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", raw):
        value = int(raw[2:], 16)
    elif re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", raw):
        value = int(raw, 10)
    else:
        fail("EVENT_INTEGER")
    return integer(value, 0, maximum)


def utc_filetime(raw: str) -> int:
    if type(raw) is not str:
        fail("UTC")
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z", raw)
    if not match:
        fail("UTC")
    fraction = match[2] or ""
    if len(fraction) > 7 and any(value != "0" for value in fraction[7:]):
        fail("UTC_PRECISION")
    fraction = fraction[:7].ljust(7, "0")
    try:
        stamp = dt.datetime.strptime(match[1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        fail("UTC")
    delta = stamp - EPOCH
    return integer((delta.days * 86400 + delta.seconds) * 10000000 + int(fraction), 1, MAX_FILETIME)


def filetime_utc(value: int) -> str:
    integer(value, 1, MAX_FILETIME)
    seconds, fraction = divmod(value, 10000000)
    stamp = EPOCH + dt.timedelta(seconds=seconds)
    return (f"{stamp.year:04d}-{stamp.month:02d}-{stamp.day:02d}T"
            f"{stamp.hour:02d}:{stamp.minute:02d}:{stamp.second:02d}.{fraction:07d}Z")


def device_path(value: str) -> str:
    # The exact Guest uses an ASCII device path. Do not conflate Unicode case
    # folding, DOS aliases, slash variants, dot segments or alternate streams.
    if (type(value) is not str or not 1 <= len(value) <= 4096 or not value.isascii()
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or "/" in value or ":" in value or not value.lower().startswith("\\device\\")):
        fail("APPLICATION_DEVICE_PATH")
    parts = value.split("\\")
    if parts[0] != "" or any(part in ("", ".", "..") for part in parts[1:]):
        fail("APPLICATION_DEVICE_PATH")
    return value.lower()


def app_id_path(raw: str) -> str:
    if type(raw) is not str or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){2,512}", raw):
        fail("APP_ID_BLOB")
    data = bytes.fromhex(raw)
    if len(data) % 2:
        fail("APP_ID_BLOB")
    try:
        text = data.decode("utf-16-le", errors="strict")
    except UnicodeError:
        fail("APP_ID_UTF16")
    if text.endswith("\0"):
        text = text[:-1]
    if "\0" in text:
        fail("APP_ID_NUL")
    return device_path(text)


def address(raw: str):
    if type(raw) is not str or not 1 <= len(raw) <= 45 or "%" in raw:
        fail("ADDRESS")
    try:
        return ipaddress.ip_address(raw)
    except ValueError:
        fail("ADDRESS")


def expected_probes(rows) -> list[dict]:
    if type(rows) is not list or not 1 <= len(rows) <= MAX_EXPECTED:
        fail("EXPECTED_LIST")
    result = []
    invocations, identities = set(), set()
    for row in rows:
        if type(row) is not dict or set(row) != EXPECTED_KEYS:
            fail("EXPECTED_SHAPE")
        out = dict(row)
        out["invocation"] = integer(row["invocation"], 0, 29)
        out["pid"] = integer(row["pid"], 1, (1 << 32) - 1)
        created = integer(row["created_filetime"], 1, MAX_FILETIME)
        start = integer(row["started_filetime"], created, MAX_FILETIME)
        end = integer(row["finished_filetime"], start, MAX_FILETIME)
        if end - start > 600000000:
            fail("EXPECTED_WINDOW")
        identity = (out["pid"], created)
        if out["invocation"] in invocations or identity in identities:
            fail("DUPLICATE_EXPECTED_IDENTITY")
        invocations.add(out["invocation"])
        identities.add(identity)
        out["application"] = app_id_path(row["app_id_utf16le_hex"])
        out["filter_id"] = integer(row["filter_id"], 1)
        out["layer_id"] = integer(row["layer_id"], 1, 65535)
        out["protocol"] = integer(row["protocol"], 0, 255)
        if out["protocol"] not in (6, 17):
            fail("EXPECTED_PROTOCOL")
        out["local"] = address(row["local_address"])
        out["remote"] = address(row["remote_address"])
        if out["local"].version != out["remote"].version:
            fail("EXPECTED_FAMILY")
        out["local_port"] = integer(row["local_port"], 1, 65535)
        out["remote_port"] = integer(row["remote_port"], 1, 65535)
        result.append(out)
    return result


def one(parent, name: str):
    found = parent.findall(NS + name)
    if len(found) != 1:
        fail("XML_SINGLE_" + name.upper())
    return found[0]


def plain_text(node) -> str:
    if len(node):
        fail("XML_NESTED_FIELD")
    text = node.text or ""
    if len(text) > 4096 or any(ord(value) < 32 or ord(value) == 127 for value in text):
        fail("XML_FIELD_TEXT")
    return text


def parse_event(raw: str) -> dict:
    if type(raw) is not str:
        fail("XML_TYPE")
    try:
        encoded = raw.encode("utf-8", errors="strict")
    except UnicodeError:
        fail("XML_UTF8")
    if not 1 <= len(encoded) <= MAX_XML_BYTES:
        fail("XML_BOUND")
    # Reject before ElementTree can expand declarations. XML's built-in escaping
    # remains allowed; neither a DTD nor user-defined entities are accepted.
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", raw, re.IGNORECASE):
        fail("XML_DECLARATION")
    try:
        root = ET.fromstring(raw)
    except (ET.ParseError, ValueError):
        fail("XML_PARSE")
    if root.tag != NS + "Event":
        fail("XML_NAMESPACE")
    system, data = one(root, "System"), one(root, "EventData")
    provider = one(system, "Provider")
    if (provider.attrib.get("Name") != PROVIDER
            or provider.attrib.get("Guid", "").lower() != PROVIDER_GUID
            or plain_text(one(system, "EventID")) != "5157"
            or plain_text(one(system, "Channel")) != "Security"
            or plain_text(one(system, "Computer")).lower() != "desktop-pkus0ng"):
        fail("XML_EVENT_IDENTITY")
    timestamp = utc_filetime(one(system, "TimeCreated").attrib.get("SystemTime"))
    record_id = integer(unsigned(plain_text(one(system, "EventRecordID"))), 1)
    fields = {}
    for node in data:
        if node.tag != NS + "Data":
            fail("XML_DATA_ELEMENT")
        name = node.attrib.get("Name")
        if not name or name in fields:
            fail("XML_DUPLICATE_FIELD")
        fields[name] = plain_text(node)
    result = {"timestamp": timestamp, "record_id": record_id, "fields": fields}
    # Missing known fields are retained as unavailable; malformed provided
    # values invalidate the observation rather than being coerced or guessed.
    result.update(pid=None, application=None, direction=None, local=None,
                  local_port=None, remote=None, remote_port=None, protocol=None,
                  filter_id=None, layer_id=None)
    for key, name, maximum, allow_hex in (
        ("pid", "ProcessID", (1 << 32) - 1, True),
        ("local_port", "SourcePort", 65535, False),
        ("remote_port", "DestPort", 65535, False),
        ("protocol", "Protocol", 255, False),
        ("filter_id", "FilterRTID", (1 << 64) - 1, False),
        ("layer_id", "LayerRTID", (1 << 64) - 1, False),
    ):
        if name in fields:
            result[key] = unsigned(fields[name], maximum, allow_hex)
    if "Application" in fields:
        result["application"] = device_path(fields["Application"])
    if "Direction" in fields:
        if fields["Direction"] not in ("%%14592", "%%14593"):
            fail("EVENT_DIRECTION")
        result["direction"] = fields["Direction"]
    for key, field in (("local", "SourceAddress"), ("remote", "DestAddress")):
        if field in fields:
            result[key] = address(fields[field])
    return result


def guard(value) -> int:
    if type(value) is not dict:
        fail("GUEST_GUARD")
    for key, expected in (("Manufacturer", "Microsoft Corporation"), ("Model", "Virtual Machine"),
        ("ComputerName", "DESKTOP-PKUS0NG"), ("Build", "26300"), ("TimeZone", "China Standard Time")):
        if type(value.get(key)) is not str or value[key] != expected:
            fail("GUEST_GUARD")
    if value.get("IsAdministrator") is not True or integer(value.get("PhysicalNICs"), 0, 0) != 0:
        fail("GUEST_GUARD")
    return utc_filetime(value.get("Utc"))


def validate_reader(reader) -> tuple[list[dict], int, int]:
    if type(reader) is not dict or reader.get("Schema") != "CNG_A750P0_EXISTING_SECURITY5157_V1":
        fail("READER_SCHEMA")
    for key in ("Complete", "Exhausted", "ReaderCreateAttempted", "ReaderCreated", "PostGuestGuardPassed"):
        if reader.get(key) is not True:
            fail("READER_" + key.upper())
    for key in ("Truncated", "TimedOut", "Malformed", "AuditPolicyChanged", "AuditEnabledByReader",
                "ProcessIdentityProved", "NoBlockProved", "ProductionAuthorized"):
        if reader.get(key) is not False:
            fail("READER_" + key.upper())
    if ("PrimaryError" not in reader or reader["PrimaryError"] is not None
            or type(reader.get("CleanupErrors")) is not list or reader["CleanupErrors"]):
        fail("READER_ERRORS")
    integer(reader.get("ElapsedMs"), 0, 2999)
    before, after = guard(reader.get("GuardBefore")), guard(reader.get("GuardAfter"))
    if after < before:
        fail("GUEST_GUARD_CLOCK")
    window = reader.get("Window")
    if type(window) is not dict:
        fail("READER_WINDOW")
    start = integer(window.get("StartFileTime"), 1, MAX_FILETIME)
    end = integer(window.get("EndFileTime"), start, MAX_FILETIME)
    if end - start > 600000000 or end > before:
        fail("READER_WINDOW")
    start_utc, end_utc = filetime_utc(start), filetime_utc(end)
    xpath = ("*[System[(EventID=5157) and TimeCreated[@SystemTime >= '" + start_utc
             + "' and @SystemTime <= '" + end_utc + "']]]")
    if window.get("StartUtc") != start_utc or window.get("EndUtc") != end_utc or window.get("XPath") != xpath:
        fail("READER_WINDOW_BINDING")
    rows = reader.get("Records")
    # The native reader caps at 64 reads; an exhausted complete query can have
    # at most 63 records, because the final null read also consumes an attempt.
    if type(rows) is not list or len(rows) >= MAX_RECORDS:
        fail("READER_RECORD_BOUND")
    if integer(reader.get("ReadAttempts"), 1, MAX_RECORDS) != len(rows) + 1:
        fail("READER_READ_COUNT")
    total = 0
    events = []
    for index, row in enumerate(rows):
        if type(row) is not dict or row.get("RawComplete") is not True or row.get("RawTruncated") is not False:
            fail("RAW_INCOMPLETE")
        raw = row.get("RawXml")
        if type(raw) is not str:
            fail("RAW_TYPE")
        try:
            encoded = raw.encode("utf-8", errors="strict")
        except UnicodeError:
            fail("RAW_UTF8")
        size = len(encoded)
        if integer(row.get("RawBytes"), 1, MAX_XML_BYTES) != size or integer(row.get("CapturedBytes"), 1, MAX_XML_BYTES) != size:
            fail("RAW_LENGTH")
        digest = hashlib.sha256(encoded).hexdigest().upper()
        if row.get("CapturedSha256") != digest or row.get("RawSha256") != digest:
            fail("RAW_HASH")
        total += size
        if total >= MAX_TOTAL_XML_BYTES:
            fail("RAW_TOTAL_BOUND")
        event = parse_event(raw)
        if row.get("WindowMatches") is not True or not start <= event["timestamp"] <= end:
            fail("RAW_WINDOW")
        event["index"] = index
        events.append(event)
    if integer(reader.get("CapturedBytes"), 0, MAX_TOTAL_XML_BYTES) != total:
        fail("RAW_TOTAL_LENGTH")
    return events, start, end


def correlate(reader: dict, expected: list[dict]) -> dict:
    """Return conservative metadata results; malformed expected inputs raise.

    Unavailable/malformed reader evidence produces Unavailable cases and an
    explicit admission error. A valid exhausted empty log produces Missing,
    never proof that no block occurred. Caller authenticity is out of scope.
    """
    probes = expected_probes(expected)
    cases = [{"invocation": row["invocation"], "code": "Unavailable", "matches": 0,
              "event_indices": [], "event_record_ids": [], "pid_and_time_metadata_matched": False,
              "process_identity_proved": False, "scope_attribution_proved": False,
              "reason": "READER_UNAVAILABLE"} for row in probes]
    result = {"schema": "CNG_A750P0_SECURITY5157_CORRELATION_V1", "reader_complete": False,
              "admission_errors": [], "cases": cases, "all_metadata_matched": False,
              "process_identity_proved": False, "production_authorized": False,
              "strict_verdict_changed": False, "no_block_proved": False,
              "input_authenticity_proved": False}
    try:
        events, start, end = validate_reader(reader)
    except EvidenceError as error:
        result["admission_errors"].append(str(error))
        return result
    result["reader_complete"] = True
    for probe, case in zip(probes, cases):
        if probe["local"].is_unspecified or probe["remote"].is_unspecified:
            case["reason"] = "WILDCARD_ADDRESS_UNAVAILABLE"
            continue
        if not start <= probe["started_filetime"] <= probe["finished_filetime"] <= end:
            case["reason"] = "PROBE_WINDOW_NOT_COVERED"
            continue
        candidates = [event for event in events if (
            event["pid"] == probe["pid"] and event["application"] == probe["application"]
            and event["direction"] == "%%14593" and event["protocol"] == probe["protocol"]
            and event["local"] == probe["local"] and event["local_port"] == probe["local_port"]
            and event["remote"] == probe["remote"] and event["remote_port"] == probe["remote_port"]
            and event["filter_id"] == probe["filter_id"] and event["layer_id"] == probe["layer_id"]
            and probe["started_filetime"] <= event["timestamp"] <= probe["finished_filetime"])]
        case["matches"] = len(candidates)
        case["event_indices"] = [event["index"] for event in candidates]
        case["event_record_ids"] = [event["record_id"] for event in candidates]
        case["code"] = "Matched" if len(candidates) == 1 else "Ambiguous" if candidates else "Missing"
        case["reason"] = "EXACT_EVENTDATA_PID_AND_TUPLE_METADATA" if len(candidates) == 1 else "CANDIDATE_COUNT"
    users = {}
    for index, case in enumerate(cases):
        for event in case["event_indices"]:
            users.setdefault(event, []).append(index)
    for indices in users.values():
        if len(indices) > 1:
            for index in indices:
                cases[index]["code"] = "Ambiguous"
                cases[index]["reason"] = "EVENT_SHARED_BY_EXPECTED_PROBES"
    for case in cases:
        case["pid_and_time_metadata_matched"] = case["code"] == "Matched"
    result["all_metadata_matched"] = all(case["code"] == "Matched" for case in cases)
    return result


def _unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help='JSON {"reader":...,"expected":[...]}; - reads stdin')
    args = parser.parse_args(argv)
    try:
        if args.input == "-":
            raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        else:
            path = Path(args.input)
            if path.stat().st_size > MAX_INPUT_BYTES:
                fail("INPUT_BOUND")
            with path.open("rb") as stream:
                raw = stream.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            fail("INPUT_BOUND")
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json,
                              parse_constant=lambda value: fail("JSON_CONSTANT"))
        if type(document) is not dict or set(document) != {"reader", "expected"}:
            fail("INPUT_SHAPE")
        print(json.dumps(correlate(document["reader"], document["expected"]), sort_keys=True))
        return 0
    except (EvidenceError, OSError, UnicodeError, json.JSONDecodeError) as error:
        print(str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
